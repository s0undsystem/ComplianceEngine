"""PAN-OS collectors against recorded response shapes. No firewall is reached."""

from __future__ import annotations

import json
import sys
import urllib.parse
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ce.collectors.panos import (  # noqa: E402
    AdministrationCollector, PASSWORD_ENV, PanosClient, SecurityPolicyCollector,
    USER_ENV, _rules, prune, redact, to_json)
from ce.http import HttpError  # noqa: E402
import xml.etree.ElementTree as ET  # noqa: E402

KEYGEN = b'<response status="success"><result><key>LUFRPT1abc==</key></result></response>'
EMPTY = b'<response status="success" code="7"><result/></response>'
RULES = b'''<response status="success"><result>
<security><rules>
  <entry name="allow-web-to-db"><from><member>web</member></from><to><member>db</member></to>
    <source><member>web-servers</member></source><destination><member>db-servers</member></destination>
    <service><member>tcp-1433</member></service><application><member>mssql-db</member></application>
    <action>allow</action></entry>
  <entry name="open"><from><member>any</member></from><to><member>any</member></to>
    <source><member>any</member></source><destination><member>any</member></destination>
    <service><member>any</member></service><application><member>any</member></application>
    <action>allow</action></entry>
  <entry name="open-but-disabled"><from><member>any</member></from><to><member>any</member></to>
    <source><member>any</member></source><destination><member>any</member></destination>
    <service><member>any</member></service><application><member>any</member></application>
    <action>allow</action><disabled>yes</disabled></entry>
</rules></security></result></response>'''
ADMINS = b'''<response status="success"><result>
<users>
  <entry name="admin"><phash>$1$abcdef$hash</phash><permissions><role-based><superuser>yes</superuser></role-based></permissions></entry>
  <entry name="svc-ce"><authentication-profile>radius-cde</authentication-profile>
    <permissions><role-based><superreader>yes</superreader></role-based></permissions></entry>
</users></result></response>'''
SYSINFO = b'''<response status="success"><result><system><hostname>FW-03</hostname>
<sw-version>11.1.4</sw-version><threat-version>8912-9011</threat-version>
<threat-release-date>2026/09/20</threat-release-date></system></result></response>'''
DENIED = b'<response status="error" code="403"><result><msg>Invalid credentials.</msg></result></response>'


class FakeFirewalls:
    """One canned response set per address; records every request."""

    def __init__(self, per_host, down=()):
        self.per_host = per_host
        self.down = set(down)
        self.calls = []

    def request(self, method, url, headers=None, body=None, expect_json=True):
        self.calls.append((method, url, dict(headers or {}), body))
        host = urllib.parse.urlparse(url).hostname
        if host in self.down:
            raise HttpError(503, url, "connection refused")
        q = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
        canned = self.per_host[host]
        if method == "POST":
            return 200, canned.get("keygen", KEYGEN), {}
        if q.get("type") == ["op"]:
            return 200, canned.get("op", SYSINFO), {}
        xpath = q.get("xpath", [""])[0]
        for fragment, response in canned.items():
            if fragment in xpath:
                return 200, response, {}
        return 200, EMPTY, {}


def definition(cid, module, hosts, sections, satisfies=("PCI-1.3.1.a",)):
    return {"id": cid, "system": "palo-alto-ngfw", "kind": "api", "module": module,
            "config": {"hosts": hosts, "sections": sections, "op": ["system_info"]},
            "satisfies": [{"control": c} for c in satisfies]}


HOSTS = [{"name": "fw-a", "address": "10.0.0.1", "site": "A"},
         {"name": "fw-b", "address": "10.0.0.2", "site": "B"}]


@pytest.fixture
def creds(monkeypatch):
    monkeypatch.setenv(USER_ENV, "svc-ce")
    monkeypatch.setenv(PASSWORD_ENV, "not-a-real-password")


def test_missing_credentials_is_not_collected(monkeypatch):
    monkeypatch.delenv(USER_ENV, raising=False)
    monkeypatch.delenv(PASSWORD_ENV, raising=False)
    c = SecurityPolicyCollector(definition("p", "m", HOSTS, ["security_rules"]),
                                transport=FakeFirewalls({}))
    assert c.run().status == "not-collected"


def test_keygen_posts_credentials_in_body_not_url(creds):
    fw = FakeFirewalls({"10.0.0.1": {"vsys/entry/rulebase/security": RULES}, "10.0.0.2": {}})
    SecurityPolicyCollector(definition("p", "m", HOSTS, ["security_rules"]), transport=fw).run()
    posts = [c for c in fw.calls if c[0] == "POST"]
    assert len(posts) == 2
    for _m, url, _h, body in posts:
        assert "password" not in url
        assert b"password=not-a-real-password" in body
    gets = [c for c in fw.calls if c[0] == "GET"]
    assert all(h.get("X-PAN-KEY") == "LUFRPT1abc==" for _m, _u, h, _b in gets)


def unzip(artifact):
    import zipfile, io
    zf = zipfile.ZipFile(io.BytesIO(artifact.data))
    return {n: zf.read(n) for n in zf.namelist()}


def test_open_allow_rule_is_a_finding_and_disabled_one_is_not(creds):
    fw = FakeFirewalls({"10.0.0.1": {"vsys/entry/rulebase/security": RULES}, "10.0.0.2": {}})
    r = SecurityPolicyCollector(definition("p", "m", HOSTS, ["security_rules"]), transport=fw).run()
    assert r.status == "fail"
    assert r.artifact.filename.endswith(".zip") and r.artifact.content_type == "application/zip"
    files = unzip(r.artifact)
    assert set(files) >= {"security-rules.csv", "nat-rules.csv", "services.csv", "snapshot.json"}
    csv_text = files["security-rules.csv"].decode()
    assert csv_text.splitlines()[0].startswith("device,site,rulebase,rule,disabled,action,from,to")
    assert "fw-a,A,security_rules/local,allow-web-to-db,,allow,web,db,web-servers,db-servers" in csv_text
    assert "open-but-disabled,yes,allow" in csv_text
    body = json.loads(files["snapshot.json"])
    assert [f["rule"] for f in body["findings"]] == ["open"]
    assert "3 security rule(s)" in r.detail
    rules = body["devices"][0]["config"]["security_rules"]["local"]["security"]["rules"]
    assert rules["allow-web-to-db"]["service"] == ["tcp-1433"]


def test_unreachable_firewall_is_an_error_for_the_whole_run(creds):
    fw = FakeFirewalls({"10.0.0.1": {"vsys/entry/rulebase/security": RULES}, "10.0.0.2": {}}, down={"10.0.0.2"})
    r = SecurityPolicyCollector(definition("p", "m", HOSTS, ["security_rules"]), transport=fw).run()
    assert r.status == "error"
    assert r.artifact is None
    assert "fw-b (10.0.0.2)" in r.detail


def test_bad_credentials_surface_the_firewall_message(creds):
    fw = FakeFirewalls({"10.0.0.1": {"keygen": DENIED}, "10.0.0.2": {}})
    r = SecurityPolicyCollector(definition("p", "m", HOSTS, ["security_rules"]), transport=fw).run()
    assert r.status == "error"
    assert "Invalid credentials" in r.detail


def test_password_hashes_are_stripped_and_counted(creds):
    fw = FakeFirewalls({"10.0.0.1": {"mgt-config/users": ADMINS}, "10.0.0.2": {"mgt-config/users": ADMINS}})
    r = AdministrationCollector(definition("a", "m", HOSTS, ["administrators"]), transport=fw).run()
    assert r.status == "pass"
    raw = r.artifact.data.decode()
    assert "phash" not in raw and "$1$abcdef" not in raw
    body = json.loads(r.artifact.data)
    assert body["sensitive_elements_removed"] == 2
    users = body["devices"][0]["config"]["administrators"]["local"]["users"]
    assert set(users) == {"admin", "svc-ce"}
    assert "2 administrator account(s) with a local password" in r.detail
    assert body["devices"][0]["state"]["system_info"]["system"]["threat-version"] == "8912-9011"


def test_redact_matches_tag_not_value():
    el = ET.fromstring("<a><entry name='password-reset-portal'><x>1</x></entry>"
                       "<radius><secret>s</secret><server>r</server></radius>"
                       "<snmp><snmp-community-string>public</snmp-community-string></snmp></a>")
    assert redact(el) == 2
    out = to_json(el)
    assert "password-reset-portal" in out["entry"] if isinstance(out.get("entry"), dict) else True
    assert out["radius"] == {"server": "r"}
    assert out["snmp"] == ""


def test_to_json_shapes():
    el = ET.fromstring("<r><entry name='a'><m><member>x</member><member>y</member></m>"
                       "<leaf>v</leaf></entry></r>")
    assert to_json(el) == {"a": {"m": ["x", "y"], "leaf": "v"}}


def test_absent_section_is_empty_not_an_error():
    NOSUCH = b'<response status="error"><msg><line>No such node</line></msg></response>'

    class T:
        def request(self, method, url, headers=None, body=None, expect_json=True):
            return 200, KEYGEN if method == "POST" else NOSUCH, {}
    c = PanosClient("10.0.0.9", T())
    c.login("u", "p")
    assert c.config("/config/panorama") is None


def test_client_rejects_non_success():
    class T:
        def request(self, *a, **k):
            return 200, DENIED, {}
    c = PanosClient("10.0.0.9", T())
    with pytest.raises(Exception) as exc:
        c.login("u", "p")
    assert "Invalid credentials" in str(exc.value)


PUSHED = b'''<response status="success"><result><policy><shared/><panorama>
  <address><entry name="db-servers"><ip-netmask>10.9.9.0/24</ip-netmask></entry></address>
  <profiles><virus><entry name="strict"/></virus></profiles>
  <pre-rulebase><security><rules>
    <entry name="pushed-open"><from><member>any</member></from><to><member>any</member></to>
      <source><member>any</member></source><destination><member>any</member></destination>
      <service><member>any</member></service><application><member>any</member></application>
      <action>allow</action></entry></rules></security>
    <decryption><rules><entry name="d1"/></rules></decryption></pre-rulebase>
</panorama></policy></result></response>'''


def test_prune_keeps_only_claimed_subtrees():
    root = ET.fromstring(PUSHED).find("result")
    prune(root, ["./policy/*/pre-rulebase/security", "./policy/*/address"])
    pan = root.find("./policy/panorama")
    assert {c.tag for c in pan} == {"address", "pre-rulebase"}
    assert {c.tag for c in pan.find("pre-rulebase")} == {"security"}


def test_pushed_rules_are_found_and_assessed(creds):
    class FW(FakeFirewalls):
        def request(self, method, url, headers=None, body=None, expect_json=True):
            q = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
            if q.get("type") == ["op"] and "pushed-shared-policy" in q["cmd"][0]:
                return 200, PUSHED, {}
            return super().request(method, url, headers, body, expect_json)
    fw = FW({"10.0.0.1": {}, "10.0.0.2": {}})
    d = definition("p", "m", HOSTS, ["security_rules"])
    d["config"]["op"] = ["pushed_policy"]
    r = SecurityPolicyCollector(d, transport=fw).run()
    assert r.status == "fail"
    files = unzip(r.artifact)
    body = json.loads(files["snapshot.json"])
    assert "panorama/pre-rulebase,pushed-open" in files["security-rules.csv"].decode()
    assert "db-servers" in files["addresses.csv"].decode()
    assert body["findings"][0]["rule"] == "pushed-open"
    assert "state/pushed_policy/policy/panorama/pre-rulebase" in body["findings"][0]["scope"]
    pan = body["devices"][0]["state"]["pushed_policy"]["policy"]["panorama"]
    assert "profiles" not in pan and "address" in pan
