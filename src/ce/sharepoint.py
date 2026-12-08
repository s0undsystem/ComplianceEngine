"""SharePoint evidence store, over Microsoft Graph.

SharePoint holds the artifact bytes. It is NOT the database - the YAML tree
under ``graph/`` remains the source of truth and the index. Putting the record
in SharePoint would cost the things that make the graph useful: diffing,
querying, and a git history that doubles as the tamper-evidence log.

Layout, matching the library that already exists::

    PCI DSS Audit/
      _Landing Zone/          <- the app writes here, no retention label
        01 Network Security Controls/
        ...
        12 Governance and Program Management/
        _Superseded/
      2025/                   <- sealed at year end, label applied then
      2024/

An artifact is filed ONCE, at requirement level: that is the file every
pointer, envelope and manifest entry names, and the one ``verify`` re-hashes.
The control association lives in list-item metadata, so one file can answer
many controls without being uploaded twice.

For people browsing, each requirement folder also holds one sub-folder per
sub-requirement (``01 Network Security Controls/1.2.2/``) with a copy of
every current artifact and envelope that covers it. Those are views, made
and pruned by :mod:`ce.organize` after every stored run; the canonical file
above them is the evidence, and a copy that disagrees with it is a bug, not
a second opinion.

Auth is app-only client credentials, so it runs unattended in CI. Grant the app
``Sites.Selected`` on this one site: least privilege, and unlike the Asana PAT
it cannot reach anything else in the tenant.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
import json
import os
import re
import urllib.parse
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

from .http import HttpError, Transport

GRAPH = "https://graph.microsoft.com/v1.0"
LOGIN = "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token"

TENANT_ENV = "AZURE_TENANT_ID"
CLIENT_ENV = "SHAREPOINT_CLIENT_ID"
SECRET_ENV = "SHAREPOINT_CLIENT_SECRET"
ASSERTION_ENV = "SHAREPOINT_CLIENT_ASSERTION"   # a pre-built signed JWT
AUTH_MODE_ENV = "SHAREPOINT_AUTH_MODE"          # force a mode instead of detecting

#: GitHub Actions injects these into a job that requests `id-token: write`.
GH_URL_ENV = "ACTIONS_ID_TOKEN_REQUEST_URL"
GH_TOKEN_ENV = "ACTIONS_ID_TOKEN_REQUEST_TOKEN"
#: Azure App Service / Container Apps / Functions inject these.
MI_ENDPOINT_ENV = "IDENTITY_ENDPOINT"
MI_HEADER_ENV = "IDENTITY_HEADER"

#: Audience Entra expects when trading an external OIDC token for a Graph token.
FEDERATION_AUDIENCE = "api://AzureADTokenExchange"
GRAPH_RESOURCE = "https://graph.microsoft.com"
ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
SITE_ENV = "SHAREPOINT_SITE"          # contoso.sharepoint.com:/sites/Compliance
LIBRARY_ENV = "SHAREPOINT_LIBRARY"    # display name of the document library
ROOT_ENV = "SHAREPOINT_ROOT"          # PCI DSS Audit/_Landing Zone

DEFAULT_LIBRARY = "Documents"
DEFAULT_ROOT = "PCI DSS Audit/_Landing Zone"
SUPERSEDED = "_Superseded"
#: Where the canonical copy of every artifact lives, under the landing zone.
#: Requirement folders themselves hold only the per-sub-requirement browse
#: folders, which is what an assessor opens. See ce.organize.
CANONICAL = "_Canonical"
#: The folder the assessors are given. Holds the twelve requirement folders
#: (browse copies per sub-requirement) and the task list, nothing operational.
BROWSE = "QSA Evidence"
EXPORTS = BROWSE + "/Task list"

#: List-item columns the evidence model writes. They must exist on the library
#: before the first upload: without them set_fields is a 400 ("Field 'Controls'
#: is not recognized") and find_by_digest, which reads Sha256, can never
#: deduplicate. This is the schema of the store, and it is declared here so it
#: can be provisioned rather than clicked into existence and forgotten.
COLUMNS = (
    {"name": "Controls", "description": "Control ids this artifact evidences, ;-separated",
     "text": {"allowMultipleLines": True, "maxLength": 4000}},
    {"name": "Requirement", "description": "PCI requirement number the artifact is filed under",
     "text": {}},
    {"name": "EvidenceType", "description": "QSA evidence types, ;-separated",
     "text": {"allowMultipleLines": True, "maxLength": 4000}},
    {"name": "Sha256", "description": "Digest recorded by the engine at upload; the manifest verifies against this",
     "indexed": True, "text": {"maxLength": 64}},
    {"name": "SizeBytes", "description": "Artifact size in bytes",
     "number": {"decimalPlaces": "none"}},
    {"name": "CollectedAt", "description": "When the collector ran, UTC",
     "dateTime": {"format": "dateTime"}},
    {"name": "Collector", "description": "Collector definition id that produced it",
     "text": {}},
    {"name": "SourceSystem", "description": "Source system slugs, ;-separated",
     "text": {}},
    {"name": "Status", "description": "Current until a later artifact from the same collector lands",
     "choice": {"choices": ["Current", "Superseded"], "displayAs": "dropDownMenu"}},
)

#: Requirement folder names, matching what was created in the library.
REQUIREMENT_FOLDERS = {
    "1": "01 Network Security Controls",
    "2": "02 Secure Configuration",
    "3": "03 Stored Account Data",
    "4": "04 Account Data in Transit",
    "5": "05 Malware Defenses",
    "6": "06 Secure Development and Change Control",
    "7": "07 Access by Business Need",
    "8": "08 Identification and Authentication",
    "9": "09 Physical Access",
    "10": "10 Logging and Monitoring",
    "11": "11 Security Testing",
    "12": "12 Governance and Program Management",
}

#: Characters SharePoint rejects outright, plus two it handles badly in URLs.
_ILLEGAL = re.compile(r'[":<>?/\\|*#%]')
#: Uploads above this go through a chunked session rather than a single PUT.
SIMPLE_UPLOAD_LIMIT = 4 * 1024 * 1024
CHUNK = 5 * 1024 * 1024   # must be a multiple of 320 KiB per Graph's contract


# --------------------------------------------------------------------------
# helpers that need no network
# --------------------------------------------------------------------------


def sha256_of(path: Path) -> Tuple[str, int]:
    """Digest and byte count of a file, streamed so a large PDF is not slurped."""
    digest = hashlib.sha256()
    size = 0
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(block)
            size += len(block)
    return digest.hexdigest(), size


def requirement_of(control_id: str) -> str:
    """``PCI-1.2.1.b`` -> ``1``. The folder is chosen by requirement, not control."""
    ref = control_id.split("-", 1)[-1]
    head = ref.split(".")[0]
    if head not in REQUIREMENT_FOLDERS:
        raise ValueError("no requirement folder for {!r}".format(control_id))
    return head


def folder_for(control_id: str) -> str:
    return REQUIREMENT_FOLDERS[requirement_of(control_id)]


def canonical_folder_for(control_id: str) -> str:
    """``_Canonical/01 Network Security Controls``: where the artifact itself is filed."""
    return "{}/{}".format(CANONICAL, folder_for(control_id))


def safe_name(name: str, max_len: int = 96) -> str:
    """Make a filename SharePoint will accept.

    Only one name in the 2025 corpus needed trimming, but the rule has to exist
    before a collector starts generating names automatically.
    """
    cleaned = _ILLEGAL.sub("-", (name or "").strip())
    cleaned = re.sub(r"\s+", " ", cleaned).strip(" .~")
    if not cleaned:
        cleaned = "artifact"
    stem, dot, ext = cleaned.rpartition(".")
    if not dot:
        return cleaned[:max_len]
    keep = max_len - len(ext) - 1
    return (stem[:keep].rstrip(" .") + "." + ext) if keep > 0 else cleaned[:max_len]


def _quote(path: str) -> str:
    return urllib.parse.quote(path.strip("/"), safe="/")


# --------------------------------------------------------------------------
# authentication mode
# --------------------------------------------------------------------------

AUTH_MODES = ("managed-identity", "github-oidc", "assertion", "secret")


def detect_auth_mode() -> str:
    """Which credential this runtime can actually present.

    Detection order is deliberate - strongest first, so a runtime that has a
    secret-free option never silently falls back to the secret. An explicit
    SHAREPOINT_AUTH_MODE overrides, which is what makes the choice testable.
    """
    forced = (os.environ.get(AUTH_MODE_ENV) or "").strip()
    if forced:
        if forced not in AUTH_MODES:
            raise RuntimeError("{} must be one of {}".format(
                AUTH_MODE_ENV, ", ".join(AUTH_MODES)))
        return forced
    if os.environ.get(MI_ENDPOINT_ENV):
        return "managed-identity"
    if os.environ.get(GH_URL_ENV) and os.environ.get(GH_TOKEN_ENV):
        return "github-oidc"
    if (os.environ.get(ASSERTION_ENV) or "").strip():
        return "assertion"
    return "secret"


def github_oidc_assertion(transport: Transport) -> str:
    """Mint a GitHub OIDC token to trade for a Graph token.

    Only works inside a GitHub Actions job that declares
    ``permissions: id-token: write``. There is no way to obtain one from a
    laptop, which is why a local run needs a different mode entirely.
    """
    url = os.environ.get(GH_URL_ENV)
    request_token = os.environ.get(GH_TOKEN_ENV)
    if not (url and request_token):
        raise RuntimeError(
            "github-oidc needs {} and {}, which only exist inside a GitHub "
            "Actions job with `permissions: id-token: write`.".format(
                GH_URL_ENV, GH_TOKEN_ENV))
    _s, payload, _h = transport.request(
        "GET", "{}&audience={}".format(url, urllib.parse.quote(FEDERATION_AUDIENCE)),
        headers={"Authorization": "bearer " + request_token})
    return payload["value"]


# --------------------------------------------------------------------------
# client
# --------------------------------------------------------------------------


class ConfigError(RuntimeError):
    """Configuration is absent or incomplete.

    Distinct from a transport failure on purpose: "you have not set this up"
    and "your setup is right but the call failed" send a person to completely
    different places, and `connect` is the command they troubleshoot with.
    """


class SharePointStore:
    """Read and write the evidence library."""

    def __init__(
        self,
        tenant: str,
        client_id: str,
        site: str,
        client_secret: str = "",
        library: str = DEFAULT_LIBRARY,
        root: str = DEFAULT_ROOT,
        transport: Optional[Transport] = None,
        auth_mode: Optional[str] = None,
    ):
        self.tenant = tenant
        self.client_id = client_id
        self.client_secret = client_secret
        self.auth_mode = auth_mode or detect_auth_mode()
        self.site = site
        self.library = library
        self.root = root.strip("/")
        self.transport = transport or Transport(min_interval=0.05)
        self._token: Optional[str] = None
        self._site_id: Optional[str] = None
        self._drive_id: Optional[str] = None

    # -- auth -------------------------------------------------------------

    @classmethod
    def from_env(cls, transport: Optional[Transport] = None) -> "SharePointStore":
        from .asana_pull import load_env

        load_env()
        mode = detect_auth_mode()
        required = [TENANT_ENV, CLIENT_ENV, SITE_ENV]
        if mode == "secret":
            required.append(SECRET_ENV)
        if mode == "managed-identity":
            # The identity itself supplies tenant and client, so only the
            # target site is genuinely needed.
            required = [SITE_ENV]
        missing = [v for v in required if not (os.environ.get(v) or "").strip()]
        if missing:
            raise ConfigError(
                "SharePoint is not configured for auth mode {!r}. Missing: {}. "
                "See .env.example - and note that Sites.Selected also needs a "
                "per-site grant, which admin consent alone does not "
                "give.".format(mode, ", ".join(missing))
            )
        return cls(
            # Not indexed: managed identity supplies both itself, so these are
            # legitimately absent in that mode.
            tenant=(os.environ.get(TENANT_ENV) or "").strip(),
            client_id=(os.environ.get(CLIENT_ENV) or "").strip(),
            client_secret=(os.environ.get(SECRET_ENV) or "").strip(),
            site=os.environ[SITE_ENV].strip(),
            library=(os.environ.get(LIBRARY_ENV) or DEFAULT_LIBRARY).strip(),
            root=(os.environ.get(ROOT_ENV) or DEFAULT_ROOT).strip(),
            transport=transport,
            auth_mode=mode,
        )

    def token(self) -> str:
        """A Graph access token, however this runtime is allowed to prove itself.

        Four modes, all reaching the same Graph API. Managed identity hands back
        an access token directly; the others exchange a credential at Entra's
        token endpoint. Nothing here needs a crypto library: a certificate is
        supported by having whatever holds the private key build the JWT and
        pass it in as an assertion.
        """
        if self._token:
            return self._token
        mode = self.auth_mode
        if mode == "managed-identity":
            self._token = self._token_from_managed_identity()
        else:
            if mode == "github-oidc":
                credential = {"client_assertion_type": ASSERTION_TYPE,
                              "client_assertion": github_oidc_assertion(self.transport)}
            elif mode == "assertion":
                credential = {"client_assertion_type": ASSERTION_TYPE,
                              "client_assertion": os.environ[ASSERTION_ENV].strip()}
            elif mode == "secret":
                credential = {"client_secret": self.client_secret}
            else:
                raise RuntimeError("unknown auth mode {!r}".format(mode))
            body = urllib.parse.urlencode(dict({
                "client_id": self.client_id,
                "scope": GRAPH_RESOURCE + "/.default",
                "grant_type": "client_credentials",
            }, **credential)).encode()
            _status, payload, _h = self.transport.request(
                "POST", LOGIN.format(tenant=self.tenant),
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                body=body,
            )
            self._token = payload["access_token"]
        return self._token

    def _token_from_managed_identity(self) -> str:
        endpoint = os.environ[MI_ENDPOINT_ENV].strip()
        url = "{}?resource={}&api-version=2019-08-01".format(
            endpoint, urllib.parse.quote(GRAPH_RESOURCE, safe=""))
        _s, payload, _h = self.transport.request(
            "GET", url,
            headers={"X-IDENTITY-HEADER": os.environ.get(MI_HEADER_ENV, "")})
        return payload["access_token"]

    def _call(self, method: str, path: str, body=None, ctype=None,
              expect_json: bool = True, absolute: bool = False):
        url = path if absolute else GRAPH + path
        headers = {"Authorization": "Bearer " + self.token()}
        if ctype:
            headers["Content-Type"] = ctype
        if body is not None and ctype == "application/json":
            body = json.dumps(body).encode("utf-8")
        _status, payload, _h = self.transport.request(
            method, url, headers=headers, body=body, expect_json=expect_json)
        return payload

    # -- resolution -------------------------------------------------------

    def site_id(self) -> str:
        if self._site_id is None:
            self._site_id = self._call("GET", "/sites/" + self.site)["id"]
        return self._site_id

    def drive_id(self) -> str:
        """The document library's drive. Matched by name, falling back to default."""
        if self._drive_id is None:
            drives = self._call("GET", "/sites/{}/drives".format(self.site_id()))["value"]
            wanted = self.library.casefold()
            match = next((d for d in drives if (d.get("name") or "").casefold() == wanted), None)
            if match is None:
                match = next((d for d in drives), None)
                if match is None:
                    raise RuntimeError("no document library on site {}".format(self.site))
            self._drive_id = match["id"]
        return self._drive_id

    def _item_path(self, relative: str) -> str:
        full = "{}/{}".format(self.root, relative.strip("/")) if relative else self.root
        return "/drives/{}/root:/{}".format(self.drive_id(), _quote(full))

    # -- reading ----------------------------------------------------------

    def list_drives(self) -> List[dict]:
        """Every document library on the site: name, id, web url. Read-only."""
        payload = self._call("GET", "/sites/{}/drives?$select=id,name,webUrl,driveType".format(self.site_id()))
        return [{"name": d.get("name"), "id": d.get("id"), "url": d.get("webUrl")} for d in payload.get("value") or []]

    def list_library_path(self, library_path: str) -> List[dict]:
        """Children of any folder in the library, by path from the library root
        (not the landing zone). Read-only; used to look at prior years."""
        out: List[dict] = []
        url = "/drives/{}/root:/{}:/children?$top=200".format(self.drive_id(), _quote(library_path.strip("/")))
        payload = self._call("GET", url)
        while True:
            out.extend(payload.get("value") or [])
            nxt = payload.get("@odata.nextLink")
            if not nxt:
                return out
            # Graph returns an absolute next link; _call expects a path.
            payload = self._call("GET", nxt.split("/v1.0", 1)[-1] if "/v1.0" in nxt else nxt)

    def walk_library_path(self, library_path: str, depth: int = 3) -> List[dict]:
        """Every file under a library folder, recursively, with its folder path."""
        found: List[dict] = []

        def rec(path: str, level: int):
            for child in self.list_library_path(path):
                if "folder" in child and level < depth:
                    rec(path + "/" + child["name"], level + 1)
                elif "file" in child:
                    found.append({"folder": path, "name": child.get("name"), "size": child.get("size"),
                                  "modified": child.get("lastModifiedDateTime"), "url": child.get("webUrl")})
        rec(library_path.strip("/"), 0)
        return found

    def list_folder(self, relative: str = "") -> List[dict]:
        """Children of a folder under the landing zone."""
        out: List[dict] = []
        url = self._item_path(relative) + ":/children?$top=200"
        payload = self._call("GET", url)
        while True:
            out.extend(payload.get("value") or [])
            nxt = payload.get("@odata.nextLink")
            if not nxt:
                return out
            payload = self._call("GET", nxt, absolute=True)

    def inventory(self) -> List[dict]:
        """Every canonical artifact, flattened. Files still sitting directly in
        a requirement folder (the layout before ``_Canonical``) are included so
        nothing is lost mid-migration; ``store-canonical`` moves them."""
        found: List[dict] = []
        for requirement, folder in sorted(
            REQUIREMENT_FOLDERS.items(), key=lambda kv: int(kv[0])
        ):
            children: List[dict] = []
            for path in ("{}/{}".format(CANONICAL, folder), folder):
                try:
                    children += self.list_folder(path)
                except HttpError as exc:
                    if exc.status == 404:
                        continue
                    raise
            for child in children:
                if "file" not in child:
                    continue
                found.append({
                    "requirement": requirement,
                    "folder": folder,
                    "name": child.get("name"),
                    "id": child.get("id"),
                    "size": child.get("size"),
                    "url": child.get("webUrl"),
                    "modified": child.get("lastModifiedDateTime"),
                    # Graph gives a quickXorHash by default, not sha256, so the
                    # digest we trust is always the one Compliance Engine recorded itself.
                    "hashes": (child.get("file") or {}).get("hashes", {}),
                })
        return found

    def download(self, item_id: str) -> bytes:
        return self._call(
            "GET", "/drives/{}/items/{}/content".format(self.drive_id(), item_id),
            expect_json=False,
        )

    def find_by_digest(self, digest: str) -> Optional[dict]:
        """An already-stored artifact with this sha256, if the metadata says so.

        Dedup is what turns 942 MiB of attachments into 365 MiB of artifacts,
        so an upload checks here first.
        """
        for item in self.inventory():
            fields = self.item_fields(item["id"])
            if (fields.get("Sha256") or "").lower() == digest.lower():
                return item
        return None

    def item_fields(self, item_id: str) -> dict:
        try:
            payload = self._call(
                "GET", "/drives/{}/items/{}/listItem?$expand=fields".format(
                    self.drive_id(), item_id))
        except HttpError:
            return {}
        fields = (payload.get("fields") or {}) if payload else {}
        # Present aliased columns under the name the model uses, so a reader
        # asking for Sha256 finds it whatever SharePoint called it.
        for canonical, internal in (getattr(self, "_column_alias", None) or {}).items():
            if internal in fields and canonical not in fields:
                fields[canonical] = fields[internal]
        return fields

    # -- writing ----------------------------------------------------------

    def upload(self, local: Path, control_id: str, name: Optional[str] = None) -> dict:
        """Put an artifact in its requirement folder. Returns the driveItem."""
        local = Path(local)
        self.ensure_folder(canonical_folder_for(control_id))
        target = "{}/{}".format(canonical_folder_for(control_id), safe_name(name or local.name))
        # A second run on the same day produces the same dated name. Graph
        # would replace the earlier file in place, and every pointer at the
        # earlier digest would read "altered" at the next verify. Give the
        # newcomer a time-stamped name instead; the earlier file stays as it
        # was recorded.
        try:
            self._call("GET", self._item_path(target) + "?$select=id")
            stem, dot, ext = target.rpartition(".")
            stamp = datetime.now(timezone.utc).strftime("T%H%M%SZ")
            target = "{}{}{}.{}".format(stem, stamp, dot, ext) if dot else target + stamp
        except HttpError as exc:
            if exc.status != 404:
                raise
        size = local.stat().st_size
        if size <= SIMPLE_UPLOAD_LIMIT:
            return self._call(
                "PUT", self._item_path(target) + ":/content",
                body=local.read_bytes(), ctype="application/octet-stream")
        return self._chunked_upload(local, target, size)

    def _chunked_upload(self, local: Path, target: str, size: int) -> dict:
        session = self._call(
            "POST", self._item_path(target) + ":/createUploadSession",
            body={"item": {"@microsoft.graph.conflictBehavior": "replace"}},
            ctype="application/json")
        url = session["uploadUrl"]
        with open(local, "rb") as fh:
            start = 0
            while start < size:
                block = fh.read(CHUNK)
                end = start + len(block) - 1
                _s, payload, _h = self.transport.request(
                    "PUT", url,
                    headers={
                        "Content-Length": str(len(block)),
                        "Content-Range": "bytes {}-{}/{}".format(start, end, size),
                    },
                    body=block)
                start = end + 1
                if isinstance(payload, dict) and payload.get("id"):
                    return payload
        raise RuntimeError("upload session finished without returning an item")

    def list_id(self) -> str:
        """The SharePoint list behind the document library."""
        if getattr(self, "_list_id", None) is None:
            self._list_id = self._call(
                "GET", "/drives/{}/list?$select=id".format(self.drive_id()))["id"]
        return self._list_id

    def ensure_columns(self) -> Dict[str, List[str]]:
        """Create any evidence column the library lacks. Idempotent.

        Returns ``{"present": [...], "created": [...]}``. Adding a column is a
        schema change on the list, which needs more than the Write grant the
        per-site permission usually carries - so a 403 here is turned into an
        instruction naming the columns for a site owner to add by hand.
        """
        base = "/sites/{}/lists/{}/columns".format(self.site_id(), self.list_id())
        found = self._call("GET", base).get("value") or []
        existing = {c.get("name") for c in found}
        # Internal names, which is what the engine writes to. A column typed
        # into the UI as "SHA 256" is stored as "SHA_x0020_256", and the only
        # way to see that from here is to show what is actually there.
        custom = sorted(
            "{}{}".format(c.get("name"), "" if c.get("name") == c.get("displayName")
                          else " (shown as {!r})".format(c.get("displayName")))
            for c in found
            if not c.get("readOnly") and not c.get("hidden")
            and c.get("name") not in ("Title", "ContentType", "Name"))
        # SharePoint sometimes stores a column typed as "Sha256" under the
        # internal name "_x0053_ha256". The display name is what the person
        # typed, so when the internal name is absent but a column is SHOWN
        # under the name we want, adopt it: writes and reads go through the
        # alias from here on. Fighting the encoder by recreating the column
        # was tried twice and lost twice.
        by_display = {c.get("displayName"): c.get("name") for c in found
                      if c.get("name") and c.get("displayName")}
        self._column_alias = {}
        present, created = [], []
        for column in COLUMNS:
            if column["name"] in existing:
                present.append(column["name"])
                continue
            internal = by_display.get(column["name"])
            if internal:
                self._column_alias[column["name"]] = internal
                present.append("{} (stored as {})".format(column["name"], internal))
                continue
            try:
                self._call("POST", base, body=column, ctype="application/json")
            except HttpError as exc:
                if exc.status == 403:
                    missing = [c["name"] for c in COLUMNS if c["name"] not in existing]
                    raise RuntimeError(
                        "the app may write items but not add columns. A site "
                        "owner needs to add these columns to the '{}' library "
                        "once (Library settings > Create column): {}. Custom "
                        "columns the library has now, by internal name: {}".format(
                            self.library, ", ".join(missing),
                            ", ".join(custom) or "none")) from exc
                raise
            created.append(column["name"])
        return {"present": present, "created": created}

    def superseded_folder_id(self) -> str:
        """The _Superseded folder under the landing zone, created if absent."""
        if getattr(self, "_superseded_id", None) is None:
            try:
                item = self._call("GET", self._item_path(SUPERSEDED))
            except HttpError as exc:
                if exc.status != 404:
                    raise
                item = self._call(
                    "POST", self._item_path("") + ":/children",
                    body={"name": SUPERSEDED, "folder": {},
                          "@microsoft.graph.conflictBehavior": "fail"},
                    ctype="application/json")
            self._superseded_id = item["id"]
        return self._superseded_id

    def supersede(self, item_id: str) -> dict:
        """Move a stored artifact to _Superseded and label it.

        The item keeps its id, so every pointer and manifest entry that names
        it still resolves and verify can still re-hash it. Only its place in
        the working folders and its Status change: it is history now.
        """
        moved = self._call(
            "PATCH", "/drives/{}/items/{}".format(self.drive_id(), item_id),
            body={"parentReference": {"id": self.superseded_folder_id()}},
            ctype="application/json")
        self.set_fields(item_id, {"Status": "Superseded"})
        return moved

    # -- browse copies ----------------------------------------------------

    def item(self, item_id: str) -> dict:
        """Name, size and parent of a stored item."""
        return self._call("GET", "/drives/{}/items/{}?$select=id,name,size,parentReference,webUrl".format(self.drive_id(), item_id))

    def ensure_folder(self, relative: str) -> str:
        """The folder at this path under the landing zone, created if absent."""
        try:
            return self._call("GET", self._item_path(relative) + "?$select=id")["id"]
        except HttpError as exc:
            if exc.status != 404:
                raise
        parent, _, name = relative.rpartition("/")
        return self._call(
            "POST", self._item_path(parent) + ":/children",
            body={"name": name, "folder": {}, "@microsoft.graph.conflictBehavior": "fail"},
            ctype="application/json")["id"]

    def upload_path(self, local: Path, relative: str, data: Optional[bytes] = None) -> dict:
        """Put small bytes at any path under the landing zone, creating the folder."""
        parent, _, _name = relative.rpartition("/")
        if parent:
            self.ensure_folder(parent)
        blob = data if data is not None else Path(local).read_bytes()
        return self._call("PUT", self._item_path(relative) + ":/content", body=blob, ctype="application/octet-stream")

    def move_item(self, item_id: str, folder_id: str) -> dict:
        """Move an item into a folder. The id survives, so pointers and the
        manifest still resolve; only the path (and so the webUrl) changes."""
        return self._call(
            "PATCH", "/drives/{}/items/{}".format(self.drive_id(), item_id),
            body={"parentReference": {"id": folder_id}}, ctype="application/json")

    def copy_item(self, item_id: str, folder_id: str, name: str) -> None:
        """Server-side copy into a folder. Graph runs it asynchronously; the
        copy appears within seconds and the next reconcile sees it."""
        self._call(
            "POST", "/drives/{}/items/{}/copy?@microsoft.graph.conflictBehavior=replace".format(self.drive_id(), item_id),
            body={"parentReference": {"driveId": self.drive_id(), "id": folder_id}, "name": name},
            ctype="application/json")

    def delete_item(self, item_id: str) -> None:
        self._call("DELETE", "/drives/{}/items/{}".format(self.drive_id(), item_id), expect_json=False)

    def set_fields(self, item_id: str, fields: Dict[str, object]) -> dict:
        """Write list-item metadata - this is where control association lives."""
        alias = getattr(self, "_column_alias", None) or {}
        body = {alias.get(key, key): value for key, value in fields.items()}
        return self._call(
            "PATCH",
            "/drives/{}/items/{}/listItem/fields".format(self.drive_id(), item_id),
            body=body, ctype="application/json")
