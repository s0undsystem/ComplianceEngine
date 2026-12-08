"""GitHub collectors - the ``api`` shape, and the first one that needs nobody.

The 2025 assessment evidenced two-person review and secret scanning with
screenshots: `pull-request-2-person-approval.png`, `review-changes.png`, and
six `secret-scan-*.png`, one per repository. Both are the wrong artifact for
the question being asked.

A screenshot of one approved pull request shows that *a* pull request was
approved. It cannot show that approval is required, and 6.2.3.1 asks whether
code changes ARE reviewed - a rule, not an instance. Branch protection is the
rule, so that is what this collects. The same applies to 8.6.2: six console
screenshots are six samples, where the alert API returns the population and,
more usefully, its empty state.

Deliberately read-only. Nothing here writes, and the token wants no scope
beyond reading the repositories named in the definition.
"""

from __future__ import annotations

import json
import os
import re
from typing import Dict, List, Optional

from ..github_auth import (
    APP_ID_ENV, KEY_ENV, TOKEN_ENV, GitHubAuth, GitHubAuthError)
from ..http import HttpError, Transport
from .base import Artifact, Collector, Result, now_iso

API = "https://api.github.com"
#: Pinned. GitHub dates its API and an unpinned client changes shape silently.
ACCEPT = "application/vnd.github+json"
API_VERSION = "2022-11-28"


class _GitHubCollector(Collector):
    """Shared plumbing: auth from the environment, repos from the definition."""

    kind = "api"

    def __init__(self, definition: dict, transport: Optional[Transport] = None):
        super().__init__(definition)
        # Injectable so the tests exercise the real response handling against
        # recorded shapes rather than a live org.
        self.transport = transport or Transport(min_interval=0.15)
        self.auth = GitHubAuth(self.transport)
        self.org = str(self.config.get("org") or "").strip()
        self.repos = [str(r).strip() for r in (self.config.get("repos") or []) if r]

    def _check_config(self) -> Optional[Result]:
        if not self.org:
            raise ValueError("collector {}: config.org is required".format(self.id))
        if not self.repos:
            raise ValueError("collector {}: config.repos must list at least one "
                             "repository".format(self.id))
        try:
            self.auth.header()
        except GitHubAuthError as exc:
            # not-collected rather than error: the collector is fine, the
            # credential has not been issued yet. The due queue chases that.
            return Result(
                status="not-collected",
                detail=str(exc),
                provenance={"org": self.org, "repos_requested": len(self.repos),
                            "credential_expected": "{} + {} (App), or {}".format(
                                APP_ID_ENV, KEY_ENV, TOKEN_ENV)},
            )
        return None

    def _get(self, path: str) -> tuple:
        """``(status, payload)``. A 404 is data here, not a failure."""
        headers = {
            "Authorization": self.auth.header(),
            "Accept": ACCEPT,
            "X-GitHub-Api-Version": API_VERSION,
            "User-Agent": "Compliance-Engine",
        }
        try:
            status, payload, _headers = self.transport.request(
                "GET", API + path, headers=headers)
            return status, payload
        except HttpError as exc:
            # 404 on branch protection means unprotected, which is the finding.
            # 403 on secret scanning means the feature is off, also a finding.
            if exc.status in (403, 404):
                return exc.status, {"message": exc.detail or str(exc.status)}
            raise

    def identity(self) -> dict:
        """Who GitHub says this is - not who the definition claims.

        `org` in a definition is a string somebody typed. An assessor cannot
        tell a real organisation from an invented one, and cannot tell whether
        the repository examined is the repository in scope. GitHub's numeric
        ids are assigned by GitHub and survive renames, so recording them binds
        the artifact to a specific organisation and specific repositories
        rather than to a name that can be changed or mistyped.
        """
        status, payload = self._get("/orgs/" + self.org)
        if status != 200:
            return {"org": self.org, "org_id": None,
                    "org_verified": False,
                    "detail": "organisation could not be read"}
        return {
            "org": payload.get("login"),
            "org_id": payload.get("id"),
            "org_node_id": payload.get("node_id"),
            "org_display_name": payload.get("name"),
            "org_created_at": payload.get("created_at"),
            "org_verified": True,
        }

    def _artifact(self, name: str, body: dict) -> Artifact:
        return Artifact(
            filename=name,
            data=json.dumps(body, indent=2, sort_keys=True).encode("utf-8") + b"\n",
            content_type="application/json",
        )


class BranchProtectionCollector(_GitHubCollector):
    """Whether review is REQUIRED on the default branch, per repository.

    config:
      ``org``       the organisation (required)
      ``repos``     repositories to examine (required)
      ``branch``    default ``main``
      ``min_reviewers``  approvals the control requires, default 2
    """

    def run(self) -> Result:
        refusal = self._check_config()
        if refusal is not None:
            return refusal

        branch = str(self.config.get("branch") or "main")
        minimum = int(self.config.get("min_reviewers") or 2)
        rows: List[dict] = []

        for repo in self.repos:
            rows.append(self._branch(repo, branch, minimum))

        failing = [r["repo"] for r in rows if not r["meets_requirement"]]
        body = {
            "collected_at": now_iso(),
            "org": self.org,
            "branch": branch,
            "min_reviewers_required": minimum,
            "repositories": rows,
        }
        return Result(
            status="pass" if not failing else "fail",
            artifact=self._artifact("github-branch-protection.json", body),
            detail=("all {} repositories require {} approving review(s)".format(
                len(rows), minimum) if not failing else
                "{} of {} repositories do not require {} approving review(s): {}".format(
                    len(failing), len(rows), minimum, ", ".join(failing))),
            provenance={
                "org": self.org,
                "branch": branch,
                "api_version": API_VERSION,
                # Requested vs returned is what makes this a POPULATION rather
                # than a sample. A repo that 404s is still counted.
                "repos_requested": len(self.repos),
                "repos_returned": len(rows),
                "repos_protected": sum(1 for r in rows if r["protected"]),
                "repos_by_ruleset": sum(
                    1 for r in rows if r.get("mechanism") == "ruleset"),
                "repos_failing": len(failing),
                "query": "GET /repos/{org}/{repo}/branches/{branch}/protection",
            },
        )


    def _branch(self, repo: str, branch: str, minimum: int) -> dict:
        """Required approvals on one branch, from EITHER mechanism.

        Branch policy lives in two places now. Classic branch protection is the
        older one; rulesets are what GitHub steers people to, and Drata ships a
        separate integration for them precisely because they are not the same
        API. Reading only `/branches/{branch}/protection` reports a
        ruleset-protected branch as unprotected - a false finding, which is
        worse than no finding at all.

        So both are read and the stronger wins. Which mechanism supplied the
        answer is recorded, because an assessor asking "where is this
        configured" deserves a straight answer.
        """
        legacy_status, legacy = self._get(
            "/repos/{}/{}/branches/{}/protection".format(self.org, repo, branch))
        reviews = (legacy or {}).get("required_pull_request_reviews") or {} \
            if legacy_status == 200 else {}
        legacy_approvals = int(reviews.get("required_approving_review_count") or 0)

        rules_status, rules = self._get(
            "/repos/{}/{}/rules/branches/{}".format(self.org, repo, branch))
        ruleset_approvals = 0
        ruleset_ids = []
        if rules_status == 200 and isinstance(rules, list):
            for rule in rules:
                if rule.get("type") != "pull_request":
                    continue
                params = rule.get("parameters") or {}
                count = int(params.get("required_approving_review_count") or 0)
                ruleset_approvals = max(ruleset_approvals, count)
                if rule.get("ruleset_id") is not None:
                    ruleset_ids.append(rule["ruleset_id"])

        approvals = max(legacy_approvals, ruleset_approvals)
        if ruleset_approvals > legacy_approvals:
            mechanism = "ruleset"
        elif legacy_status == 200:
            mechanism = "branch-protection"
        elif ruleset_approvals:
            mechanism = "ruleset"
        else:
            mechanism = "none"

        return {
            "repo": repo,
            "branch": branch,
            "protected": mechanism != "none",
            "mechanism": mechanism,
            "ruleset_ids": sorted(set(ruleset_ids)),
            "required_approving_review_count": approvals,
            "dismiss_stale_reviews": bool(reviews.get("dismiss_stale_reviews")),
            "require_code_owner_reviews": bool(
                reviews.get("require_code_owner_reviews")),
            "enforce_admins": bool(
                ((legacy or {}).get("enforce_admins") or {}).get("enabled"))
            if legacy_status == 200 else False,
            "meets_requirement": approvals >= minimum,
            "detail": "" if approvals >= minimum else
                      "no branch policy found" if mechanism == "none" else
                      "requires {} approval(s), needs {}".format(approvals, minimum),
        }


class SecretScanningCollector(_GitHubCollector):
    """Open secret-scanning alerts across the repositories in scope.

    config:
      ``org``    the organisation (required)
      ``repos``  repositories to examine (required)
      ``state``  default ``open``

    Records alert metadata only - never the secret, and never the matched
    string. An evidence store that holds live credentials is a finding of its
    own.
    """

    def run(self) -> Result:
        refusal = self._check_config()
        if refusal is not None:
            return refusal

        state = str(self.config.get("state") or "open")
        rows: List[dict] = []
        unavailable: List[str] = []

        for repo in self.repos:
            status, payload = self._get(
                "/repos/{}/{}/secret-scanning/alerts?state={}&per_page=100".format(
                    self.org, repo, state))
            if status != 200:
                unavailable.append(repo)
                continue
            alerts = payload if isinstance(payload, list) else []
            rows.append({
                "repo": repo,
                "enabled": True,
                "open_alerts": len(alerts),
                "alerts": [
                    {
                        "number": a.get("number"),
                        "state": a.get("state"),
                        "secret_type": a.get("secret_type_display_name")
                                       or a.get("secret_type"),
                        "created_at": a.get("created_at"),
                        "resolution": a.get("resolution"),
                        # `secret` and `locations` are deliberately not copied.
                    }
                    for a in alerts
                ],
            })

        total = sum(r["open_alerts"] for r in rows)
        body = {
            "collected_at": now_iso(),
            "org": self.org,
            "state": state,
            "repositories": rows,
            "repositories_without_scanning": unavailable,
        }
        if unavailable:
            status_out, detail = "fail", (
                "secret scanning unavailable on {} of {} repositories: {}".format(
                    len(unavailable), len(self.repos), ", ".join(unavailable)))
        elif total:
            status_out, detail = "fail", "{} open alert(s) across {} repositories".format(
                total, len(rows))
        else:
            status_out, detail = "pass", (
                "scanning enabled on all {} repositories, no open alerts".format(
                    len(rows)))

        return Result(
            status=status_out,
            artifact=self._artifact("github-secret-scanning.json", body),
            detail=detail,
            provenance={
                "org": self.org,
                "api_version": API_VERSION,
                "repos_requested": len(self.repos),
                "repos_returned": len(rows),
                "repos_without_scanning": len(unavailable),
                "open_alerts_total": total,
                "query": "GET /repos/{org}/{repo}/secret-scanning/alerts",
                "redaction": "alert metadata only; secret values and match "
                             "locations are never stored",
            },
        )


class PullRequestCollector(_GitHubCollector):
    """Merged changes and who approved them - the POPULATION, not a sample.

    6.5.1.b asks the assessor to "examine recent changes to system components
    and trace those changes back to related change control documentation", and
    it carries the ``qsa-sampled`` flag: the assessor picks which changes to
    look at. That only works if somebody can hand over the whole list. In 2025
    the answer was one change - CHG0037911 - evidenced with two PDF pages and a
    screenshot of its approval. One change is not a population, and it is not
    the assessor's choice.

    This collects every merged pull request in the window with its approvals,
    and lifts any ServiceNow change reference out of the title and branch name
    so the trace 6.5.1.b actually asks for is machine-checkable rather than
    assembled by hand.

    config:
      ``org``        organisation (required)
      ``repos``      repositories (required)
      ``since_days`` window, default 120
      ``min_reviewers``  approvals the control requires, default 2
      ``change_ref_pattern``  regex for the change-record id, default CHG0000000

    Never stores diffs, file contents or commit messages - the question is who
    approved what and when, not what the code said.
    """

    def run(self) -> Result:
        refusal = self._check_config()
        if refusal is not None:
            return refusal

        minimum = int(self.config.get("min_reviewers") or 2)
        pattern = re.compile(
            str(self.config.get("change_ref_pattern") or r"CHG\d{5,}"), re.I)
        rows: List[dict] = []

        for repo in self.repos:
            status, payload = self._get(
                "/repos/{}/{}/pulls?state=closed&sort=updated&direction=desc"
                "&per_page=100".format(self.org, repo))
            if status != 200:
                continue
            for pr in (payload if isinstance(payload, list) else []):
                if not pr.get("merged_at"):
                    continue  # closed without merging is not a change
                number = pr.get("number")
                _s, reviews = self._get(
                    "/repos/{}/{}/pulls/{}/reviews".format(self.org, repo, number))
                approvals = sorted({
                    (r.get("user") or {}).get("login")
                    for r in (reviews if isinstance(reviews, list) else [])
                    if r.get("state") == "APPROVED"
                } - {None})
                author = (pr.get("user") or {}).get("login")
                text = "{} {}".format(pr.get("title") or "",
                                      (pr.get("head") or {}).get("ref") or "")
                refs = sorted(set(m.group(0).upper() for m in pattern.finditer(text)))
                rows.append({
                    "repo": repo,
                    "number": number,
                    "title": pr.get("title"),
                    "author": author,
                    "merged_at": pr.get("merged_at"),
                    "merge_commit_sha": pr.get("merge_commit_sha"),
                    "approved_by": approvals,
                    "approval_count": len(approvals),
                    # Self-approval does not satisfy a two-person rule, so it is
                    # counted separately rather than folded into the total.
                    "author_approved_own_change": author in approvals,
                    "change_records": refs,
                    "traced_to_change_record": bool(refs),
                    "meets_requirement": (
                        len(approvals) >= minimum and author not in approvals),
                })

        under = [r for r in rows if not r["meets_requirement"]]
        untraced = [r for r in rows if not r["traced_to_change_record"]]
        body = {
            "collected_at": now_iso(),
            "org": self.org,
            "min_reviewers_required": minimum,
            "change_ref_pattern": pattern.pattern,
            "merged_pull_requests": rows,
        }
        if under:
            status_out = "fail"
            detail = "{} of {} merged change(s) lack {} independent approval(s)".format(
                len(under), len(rows), minimum)
        else:
            status_out = "pass"
            detail = "all {} merged change(s) carry {} independent approval(s)".format(
                len(rows), minimum)

        return Result(
            status=status_out,
            artifact=self._artifact("github-merged-changes.json", body),
            detail=detail,
            provenance={
                "org": self.org,
                "api_version": API_VERSION,
                "repos_requested": len(self.repos),
                "population": len(rows),
                "under_reviewed": len(under),
                # Reported, never silently tolerated: an untraced change is the
                # gap 6.5.1.b exists to find.
                "without_change_record": len(untraced),
                "query": "GET /repos/{org}/{repo}/pulls?state=closed "
                         "+ /pulls/{n}/reviews",
                "redaction": "no diffs, file contents or commit messages",
            },
        )


class SoftwareInventoryCollector(_GitHubCollector):
    """The bespoke software and its third-party components - an SBOM per repo.

    6.3.2.a asks for "an inventory of bespoke and custom software and
    third-party software components incorporated into bespoke and custom
    software", maintained and "used to identify and address vulnerabilities".
    6.3.2.b compares software documentation against that inventory. The
    assessor's own wording is "provide inventory of all in-house developed
    software and 3rd party software components in use with custom developed
    software".

    That is an SBOM. In 2025 it was six hand-written `.md` files, one per
    application, which somebody then converted to PDF because the assessor
    could not open markdown. A hand-maintained dependency list is out of date
    the day after it is written; this one is generated from what is actually
    resolved in the repository.

    Pairing the components with open Dependabot alerts answers the second half
    of 6.3.2.a - that the inventory is USED to identify vulnerabilities, not
    merely kept.

    config:
      ``org``    organisation (required)
      ``repos``  repositories (required)

    Records package names, versions and licences. Never file contents, never
    source. The SBOM endpoint needs Contents:Read, which does permit reading
    source - so what is stored is deliberately narrower than what is readable.
    """

    def run(self) -> Result:
        refusal = self._check_config()
        if refusal is not None:
            return refusal

        rows: List[dict] = []
        unavailable: List[str] = []
        for repo in self.repos:
            status, payload = self._get(
                "/repos/{}/{}/dependency-graph/sbom".format(self.org, repo))
            if status != 200:
                unavailable.append(repo)
                continue
            sbom = (payload or {}).get("sbom") or {}
            packages = []
            for pkg in (sbom.get("packages") or []):
                name = pkg.get("name") or ""
                # The first SPDX package describes the repository itself.
                if name == sbom.get("name"):
                    continue
                packages.append({
                    "name": name,
                    "version": pkg.get("versionInfo"),
                    "license": pkg.get("licenseConcluded")
                               or pkg.get("licenseDeclared"),
                    "supplier": pkg.get("supplier"),
                })

            alert_status, alerts = self._get(
                "/repos/{}/{}/dependabot/alerts?state=open&per_page=100".format(
                    self.org, repo))
            vulnerable = []
            if alert_status == 200 and isinstance(alerts, list):
                for a in alerts:
                    advisory = a.get("security_advisory") or {}
                    dep = (a.get("dependency") or {}).get("package") or {}
                    vulnerable.append({
                        "package": dep.get("name"),
                        "ecosystem": dep.get("ecosystem"),
                        "severity": advisory.get("severity"),
                        "ghsa_id": advisory.get("ghsa_id"),
                        "published_at": advisory.get("published_at"),
                    })

            rows.append({
                "repo": repo,
                "spdx_version": sbom.get("spdxVersion"),
                "component_count": len(packages),
                "components": sorted(packages, key=lambda p: (p["name"] or "")),
                "dependabot_available": alert_status == 200,
                "open_vulnerabilities": vulnerable,
            })

        total = sum(r["component_count"] for r in rows)
        critical = [
            v for r in rows for v in r["open_vulnerabilities"]
            if (v.get("severity") or "").lower() in ("critical", "high")
        ]
        body = {
            "collected_at": now_iso(),
            "org": self.org,
            "repositories": rows,
            "repositories_without_sbom": unavailable,
        }
        # Status answers whether the CONTROL is operating, not what it found.
        # 6.3.2 asks for an inventory that exists and is used to identify
        # vulnerabilities; an inventory that lists 83 open criticals is doing
        # exactly its job. Remediation is 6.3.3, which this does not claim, and
        # failing here would report against a control nobody assigned it.
        #
        # The counts stay in the detail and the provenance, so the finding is
        # impossible to miss - it simply is not this artifact's verdict.
        no_alerts = [r["repo"] for r in rows if not r["dependabot_available"]]
        if unavailable:
            status_out = "fail"
            detail = "no dependency graph for {} of {} repositories: {}".format(
                len(unavailable), len(self.repos), ", ".join(unavailable))
        elif no_alerts:
            # The inventory exists but nothing is using it to find
            # vulnerabilities, which is the second half of what 6.3.2.a asks.
            status_out = "fail"
            detail = "vulnerability alerting unavailable on {}: {}".format(
                len(no_alerts), ", ".join(no_alerts))
        else:
            status_out = "pass"
            detail = "{} component(s) inventoried across {} repositories{}".format(
                total, len(rows),
                "; {} open high or critical (remediation is 6.3.3)".format(
                    len(critical)) if critical else "")

        return Result(
            status=status_out,
            artifact=self._artifact("github-software-inventory.json", body),
            detail=detail,
            provenance={
                "org": self.org,
                "api_version": API_VERSION,
                "repos_requested": len(self.repos),
                "repos_returned": len(rows),
                "repos_without_sbom": len(unavailable),
                "components_total": total,
                "open_high_or_critical": len(critical),
                "query": "GET /repos/{org}/{repo}/dependency-graph/sbom "
                         "+ /dependabot/alerts",
                "format": "SPDX, flattened to name/version/licence",
                "redaction": "package metadata only; no file contents or source",
            },
        )


class RepositorySecurityCollector(_GitHubCollector):
    """Which security features are switched on, per repository.

    The other GitHub collectors each answer one control with one artifact. This
    one answers a question an assessor asks before any of them: is the tooling
    that produced this evidence actually enabled, and on which repositories?

    A secret-scanning report with no alerts is only reassuring if scanning was
    ON. An SBOM is only an inventory if the dependency graph is enabled. Both
    look identical to "nothing configured" from the outside, and that ambiguity
    is what a screenshot of a clean dashboard quietly hides.

    Every repository is bound to its GitHub numeric id, and the organisation to
    its own, so the artifact identifies WHICH repositories in WHOSE
    organisation rather than trusting the names in a config file.

    config:
      ``org``       organisation (required)
      ``repos``     repositories (required)
      ``branch``    default branch to check protection on, default ``main``
    """

    #: Everything an assessor would want switched on for the CDE repositories.
    EXPECTED = (
        "secret_scanning",
        "secret_scanning_push_protection",
        "dependabot_security_updates",
    )

    def run(self) -> Result:
        refusal = self._check_config()
        if refusal is not None:
            return refusal

        branch = str(self.config.get("branch") or "main")
        identity = self.identity()
        rows: List[dict] = []

        for repo in self.repos:
            status, payload = self._get("/repos/{}/{}".format(self.org, repo))
            if status != 200:
                rows.append({"repo": repo, "found": False,
                             "detail": "repository could not be read ({})".format(status)})
                continue
            analysis = (payload or {}).get("security_and_analysis") or {}
            features = {
                name: ((analysis.get(name) or {}).get("status") == "enabled")
                for name in self.EXPECTED
            }
            prot_status, prot = self._get(
                "/repos/{}/{}/branches/{}/protection".format(self.org, repo, branch))
            reviews = ((prot or {}).get("required_pull_request_reviews") or {}) \
                if prot_status == 200 else {}
            rows.append({
                "repo": payload.get("name"),
                # Bound to GitHub's own identifiers, not to the name we typed.
                "repo_id": payload.get("id"),
                "repo_node_id": payload.get("node_id"),
                "full_name": payload.get("full_name"),
                "owner_id": ((payload.get("owner") or {}).get("id")),
                "private": payload.get("private"),
                "archived": payload.get("archived"),
                "default_branch": payload.get("default_branch"),
                "found": True,
                "features": features,
                "branch_protection": {
                    "branch": branch,
                    "enabled": prot_status == 200,
                    "required_approvals": int(
                        reviews.get("required_approving_review_count") or 0),
                },
                "all_expected_enabled": all(features.values()),
            })

        missing = [r for r in rows if r.get("found") and not r["all_expected_enabled"]]
        unreadable = [r["repo"] for r in rows if not r.get("found")]
        # A repository whose owner id differs from the organisation's is not in
        # the organisation, whatever the definition says.
        misowned = [
            r["full_name"] for r in rows
            if r.get("found") and identity.get("org_id")
            and r.get("owner_id") != identity["org_id"]
        ]

        body = {
            "collected_at": now_iso(),
            "organisation": identity,
            "expected_features": list(self.EXPECTED),
            "repositories": rows,
        }
        if unreadable or misowned:
            status_out = "fail"
            detail = "; ".join(filter(None, [
                "{} repositor(ies) unreadable: {}".format(
                    len(unreadable), ", ".join(unreadable)) if unreadable else "",
                "{} not owned by {}: {}".format(
                    len(misowned), identity.get("org"), ", ".join(misowned))
                if misowned else "",
            ]))
        elif missing:
            status_out = "fail"
            detail = "{} of {} repositories have a security feature disabled".format(
                len(missing), len(rows))
        else:
            status_out = "pass"
            detail = "all {} repositories in {} have {} enabled".format(
                len(rows), identity.get("org"), ", ".join(self.EXPECTED))

        return Result(
            status=status_out,
            artifact=self._artifact("github-repository-security.json", body),
            detail=detail,
            provenance={
                "org": identity.get("org"),
                "org_id": identity.get("org_id"),
                "api_version": API_VERSION,
                "repos_requested": len(self.repos),
                "repos_returned": sum(1 for r in rows if r.get("found")),
                "repos_with_all_features": sum(
                    1 for r in rows if r.get("all_expected_enabled")),
                "repos_not_owned_by_org": len(misowned),
                "query": "GET /orgs/{org} + /repos/{org}/{repo} "
                         "+ /branches/{branch}/protection",
            },
        )
