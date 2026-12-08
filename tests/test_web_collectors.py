"""GitHub and SSL Labs collectors, against recorded response shapes.

Neither test reaches a live service. The transport is injected, which is the
whole reason http.Transport takes one - a collector can be exercised in full
without an org, a token, or a three-minute TLS assessment.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ce.collectors.github import (  # noqa: E402
    BranchProtectionCollector, PullRequestCollector, SecretScanningCollector,
    RepositorySecurityCollector, SoftwareInventoryCollector, TOKEN_ENV)
from ce.collectors.ssl_labs import EMAIL_ENV, SslLabsCollector  # noqa: E402
from ce.http import HttpError  # noqa: E402


class FakeTransport:
    """Returns a canned response per URL substring, and records what was asked."""

    def __init__(self, routes):
        self.routes = routes
        self.calls = []

    def request(self, method, url, headers=None, body=None, expect_json=True):
        self.calls.append((method, url, dict(headers or {})))
        for fragment, response in self.routes.items():
            if fragment in url:
                if isinstance(response, HttpError):
                    raise response
                return 200, response, {}
        raise HttpError(404, url, "no route")


def protection(count):
    return {
        "required_pull_request_reviews": {
            "required_approving_review_count": count,
            "dismiss_stale_reviews": True,
            "require_code_owner_reviews": False,
        },
        "enforce_admins": {"enabled": True},
        "required_status_checks": {"strict": True},
    }


def definition(collector_id, module, config):
    return {"id": collector_id, "system": "github", "kind": "api",
            "module": module, "config": config,
            "satisfies": [{"control": "PCI-6.5.1.b"}]}


# -- GitHub: branch protection ---------------------------------------------


def test_branch_protection_passes_when_every_repo_requires_two(monkeypatch):
    monkeypatch.setenv(TOKEN_ENV, "t")
    transport = FakeTransport({"/alpha/branches": protection(2),
                               "/beta/branches": protection(3)})
    c = BranchProtectionCollector(
        definition("g", "x", {"org": "acme", "repos": ["alpha", "beta"]}), transport)
    result = c.run()

    assert result.status == "pass"
    assert result.provenance["repos_requested"] == 2
    assert result.provenance["repos_returned"] == 2
    assert result.provenance["repos_failing"] == 0


def test_one_repo_below_the_threshold_fails_and_is_named(monkeypatch):
    monkeypatch.setenv(TOKEN_ENV, "t")
    transport = FakeTransport({"/alpha/branches": protection(2),
                               "/beta/branches": protection(1)})
    c = BranchProtectionCollector(
        definition("g", "x", {"org": "acme", "repos": ["alpha", "beta"]}), transport)
    result = c.run()

    assert result.status == "fail"
    assert "beta" in result.detail
    body = json.loads(result.artifact.data)
    beta = next(r for r in body["repositories"] if r["repo"] == "beta")
    assert beta["meets_requirement"] is False


def test_an_unprotected_branch_is_a_finding_not_an_error(monkeypatch):
    """A 404 means no protection at all, which is the strongest finding here."""
    monkeypatch.setenv(TOKEN_ENV, "t")
    transport = FakeTransport({"/alpha/branches": HttpError(404, "u", "Branch not protected")})
    c = BranchProtectionCollector(
        definition("g", "x", {"org": "acme", "repos": ["alpha"]}), transport)
    result = c.run()

    assert result.status == "fail"
    body = json.loads(result.artifact.data)
    assert body["repositories"][0]["protected"] is False
    # still counted: the population is what was asked for, not what answered
    assert result.provenance["repos_returned"] == 1


def test_missing_token_is_not_collected_rather_than_error(monkeypatch):
    monkeypatch.delenv(TOKEN_ENV, raising=False)
    c = BranchProtectionCollector(
        definition("g", "x", {"org": "acme", "repos": ["alpha"]}), FakeTransport({}))
    result = c.run()

    assert result.status == "not-collected"
    assert TOKEN_ENV in result.detail


def test_the_api_version_is_pinned_on_every_call(monkeypatch):
    monkeypatch.setenv(TOKEN_ENV, "t")
    transport = FakeTransport({"/alpha/branches": protection(2)})
    BranchProtectionCollector(
        definition("g", "x", {"org": "acme", "repos": ["alpha"]}), transport).run()

    _method, _url, headers = transport.calls[0]
    assert headers["X-GitHub-Api-Version"]


# -- GitHub: secret scanning ------------------------------------------------


def test_no_open_alerts_passes_and_proves_the_empty_state(monkeypatch):
    monkeypatch.setenv(TOKEN_ENV, "t")
    transport = FakeTransport({"/alpha/secret-scanning": [],
                               "/beta/secret-scanning": []})
    c = SecretScanningCollector(
        definition("s", "x", {"org": "acme", "repos": ["alpha", "beta"]}), transport)
    result = c.run()

    assert result.status == "pass"
    assert result.provenance["open_alerts_total"] == 0
    assert result.provenance["repos_returned"] == 2


def test_secret_values_are_never_written_to_the_artifact(monkeypatch):
    monkeypatch.setenv(TOKEN_ENV, "t")
    alert = {"number": 3, "state": "open", "secret_type": "aws_access_key_id",
             "secret_type_display_name": "AWS Access Key ID",
             "created_at": "2026-01-02T00:00:00Z",
             "secret": "AKIAIOSFODNN7EXAMPLE",
             "locations_url": "https://api.github.com/x/locations"}
    transport = FakeTransport({"/alpha/secret-scanning": [alert]})
    c = SecretScanningCollector(
        definition("s", "x", {"org": "acme", "repos": ["alpha"]}), transport)
    result = c.run()

    assert result.status == "fail"
    raw = result.artifact.data.decode()
    assert "AKIAIOSFODNN7EXAMPLE" not in raw
    assert "locations_url" not in raw
    assert "AWS Access Key ID" in raw


def test_scanning_switched_off_is_reported_per_repo(monkeypatch):
    monkeypatch.setenv(TOKEN_ENV, "t")
    transport = FakeTransport({"/alpha/secret-scanning": [],
                               "/beta/secret-scanning": HttpError(403, "u", "disabled")})
    c = SecretScanningCollector(
        definition("s", "x", {"org": "acme", "repos": ["alpha", "beta"]}), transport)
    result = c.run()

    assert result.status == "fail"
    body = json.loads(result.artifact.data)
    assert body["repositories_without_scanning"] == ["beta"]


# -- SSL Labs ---------------------------------------------------------------


def endpoint(grade, protocols=(("TLS", "1.3"), ("TLS", "1.2"))):
    return {"ipAddress": "203.0.113.10", "grade": grade, "hasWarnings": False,
            "details": {"protocols": [{"name": n, "version": v} for n, v in protocols]}}


def assessment(grade="A", protocols=(("TLS", "1.3"), ("TLS", "1.2"))):
    return {"status": "READY", "host": "pay.example.org",
            "endpoints": [endpoint(grade, protocols)],
            "certs": [{"subject": "CN=pay.example.org", "issuerSubject": "CN=CA",
                       "notBefore": 1_700_000_000_000,
                       "notAfter": 1_800_000_000_000, "keyAlg": "RSA",
                       "keySize": 2048, "sigAlg": "SHA256withRSA"}]}


def ssl_def(hosts):
    return {"id": "ssl", "system": "ssl-labs", "kind": "api",
            "module": "x", "config": {"hosts": hosts},
            "satisfies": [{"control": "PCI-4.2.1.b"}]}


def test_a_good_grade_on_every_host_passes(monkeypatch):
    monkeypatch.setenv(EMAIL_ENV, "grc@example.org")
    transport = FakeTransport({"/analyze": assessment("A+")})
    result = SslLabsCollector(ssl_def(["a.example.org", "b.example.org"]),
                              transport, sleep=lambda s: None).run()

    assert result.status == "pass"
    assert result.provenance["hosts_requested"] == 2
    assert result.provenance["hosts_failing"] == 0


def test_a_weak_grade_fails_and_says_which_host(monkeypatch):
    monkeypatch.setenv(EMAIL_ENV, "grc@example.org")
    transport = FakeTransport({"/analyze": assessment("B")})
    result = SslLabsCollector(ssl_def(["weak.example.org"]),
                              transport, sleep=lambda s: None).run()

    assert result.status == "fail"
    assert "weak.example.org" in result.detail


def test_a_prohibited_protocol_fails_even_on_a_good_grade(monkeypatch):
    """An A grade does not license TLS 1.0 being reachable."""
    monkeypatch.setenv(EMAIL_ENV, "grc@example.org")
    transport = FakeTransport({"/analyze": assessment(
        "A", (("TLS", "1.2"), ("TLS", "1.0")))})
    result = SslLabsCollector(ssl_def(["old.example.org"]),
                              transport, sleep=lambda s: None).run()

    assert result.status == "fail"
    body = json.loads(result.artifact.data)
    assert body["hosts"][0]["endpoints"][0]["prohibited_protocols"] == ["TLS 1.0"]


def test_it_polls_until_the_assessment_is_ready(monkeypatch):
    monkeypatch.setenv(EMAIL_ENV, "grc@example.org")

    class Polling(FakeTransport):
        def __init__(self):
            super().__init__({})
            self.n = 0

        def request(self, method, url, headers=None, body=None, expect_json=True):
            self.calls.append((method, url, dict(headers or {})))
            self.n += 1
            if self.n < 3:
                return 200, {"status": "IN_PROGRESS"}, {}
            return 200, assessment("A"), {}

    transport = Polling()
    result = SslLabsCollector(ssl_def(["slow.example.org"]),
                              transport, sleep=lambda s: None).run()

    assert result.status == "pass"
    assert transport.n == 3


def test_the_certificate_inventory_falls_out_of_the_same_call(monkeypatch):
    """4.2.1.1.b wants an inventory of trusted keys - this generates it."""
    monkeypatch.setenv(EMAIL_ENV, "grc@example.org")
    transport = FakeTransport({"/analyze": assessment("A")})
    result = SslLabsCollector(ssl_def(["a.example.org"]),
                              transport, sleep=lambda s: None).run()

    cert = json.loads(result.artifact.data)["hosts"][0]["certs"][0]
    assert cert["key_alg"] == "RSA" and cert["key_size"] == 2048
    # Epoch milliseconds are rendered, not passed through - an assessor
    # reading the artifact must be able to see the date.
    assert cert["not_after"].startswith("2027-")
    assert isinstance(cert["days_until_expiry"], int)


def test_missing_registration_is_not_collected(monkeypatch):
    monkeypatch.delenv(EMAIL_ENV, raising=False)
    result = SslLabsCollector(ssl_def(["a.example.org"]), FakeTransport({})).run()

    assert result.status == "not-collected"
    assert EMAIL_ENV in result.detail


def test_the_registered_address_is_sent_as_a_header(monkeypatch):
    monkeypatch.setenv(EMAIL_ENV, "grc@example.org")
    transport = FakeTransport({"/analyze": assessment("A")})
    SslLabsCollector(ssl_def(["a.example.org"]), transport, sleep=lambda s: None).run()

    _method, _url, headers = transport.calls[0]
    assert headers["email"] == "grc@example.org"


def test_no_hosts_configured_raises_rather_than_passing_vacuously(monkeypatch):
    monkeypatch.setenv(EMAIL_ENV, "grc@example.org")
    with pytest.raises(ValueError):
        SslLabsCollector(ssl_def([]), FakeTransport({})).run()


# -- GitHub: merged changes -------------------------------------------------


def pull(number, title, author, branch="feature/x", merged=True):
    return {"number": number, "title": title, "user": {"login": author},
            "merged_at": "2026-02-01T00:00:00Z" if merged else None,
            "merge_commit_sha": "abc123", "head": {"ref": branch}}


def review(login, state="APPROVED"):
    return {"user": {"login": login}, "state": state}


def test_two_independent_approvals_pass(monkeypatch):
    monkeypatch.setenv(TOKEN_ENV, "t")
    transport = FakeTransport({
        "/pulls?state=closed": [pull(7, "CHG0037911 GiftPortal release", "dev1")],
        "/pulls/7/reviews": [review("dev2"), review("dev3")],
    })
    result = PullRequestCollector(
        definition("p", "x", {"org": "acme", "repos": ["alpha"]}), transport).run()

    assert result.status == "pass"
    assert result.provenance["population"] == 1
    assert result.provenance["without_change_record"] == 0


def test_self_approval_does_not_count_toward_two_person_review(monkeypatch):
    """An author approving their own change is one person, not two."""
    monkeypatch.setenv(TOKEN_ENV, "t")
    transport = FakeTransport({
        "/pulls?state=closed": [pull(8, "CHG0000123 fix", "dev1")],
        "/pulls/8/reviews": [review("dev1"), review("dev2")],
    })
    result = PullRequestCollector(
        definition("p", "x", {"org": "acme", "repos": ["alpha"]}), transport).run()

    assert result.status == "fail"
    row = json.loads(result.artifact.data)["merged_pull_requests"][0]
    assert row["author_approved_own_change"] is True
    assert row["meets_requirement"] is False


def test_a_change_with_no_change_record_is_reported(monkeypatch):
    """6.5.1.b is a traceability control - an untraced change is the finding."""
    monkeypatch.setenv(TOKEN_ENV, "t")
    transport = FakeTransport({
        "/pulls?state=closed": [pull(9, "quick fix", "dev1", branch="hotfix")],
        "/pulls/9/reviews": [review("dev2"), review("dev3")],
    })
    result = PullRequestCollector(
        definition("p", "x", {"org": "acme", "repos": ["alpha"]}), transport).run()

    assert result.provenance["without_change_record"] == 1
    row = json.loads(result.artifact.data)["merged_pull_requests"][0]
    assert row["traced_to_change_record"] is False


def test_a_change_record_is_lifted_from_the_title(monkeypatch):
    monkeypatch.setenv(TOKEN_ENV, "t")
    transport = FakeTransport({
        "/pulls?state=closed": [pull(10, "CHG0037911 GiftPortal", "dev1")],
        "/pulls/10/reviews": [review("dev2"), review("dev3")],
    })
    result = PullRequestCollector(
        definition("p", "x", {"org": "acme", "repos": ["alpha"]}), transport).run()

    row = json.loads(result.artifact.data)["merged_pull_requests"][0]
    assert row["change_records"] == ["CHG0037911"]


def test_closed_but_unmerged_pulls_are_not_changes(monkeypatch):
    monkeypatch.setenv(TOKEN_ENV, "t")
    transport = FakeTransport({
        "/pulls?state=closed": [pull(11, "abandoned", "dev1", merged=False)],
    })
    result = PullRequestCollector(
        definition("p", "x", {"org": "acme", "repos": ["alpha"]}), transport).run()

    assert result.provenance["population"] == 0


def test_no_code_or_commit_content_reaches_the_artifact(monkeypatch):
    monkeypatch.setenv(TOKEN_ENV, "t")
    pr = pull(12, "CHG0000999 change", "dev1")
    pr["body"] = "SECRET_IN_DESCRIPTION"
    pr["diff_url"] = "https://example/diff"
    transport = FakeTransport({
        "/pulls?state=closed": [pr],
        "/pulls/12/reviews": [review("dev2"), review("dev3")],
    })
    result = PullRequestCollector(
        definition("p", "x", {"org": "acme", "repos": ["alpha"]}), transport).run()

    raw = result.artifact.data.decode()
    assert "SECRET_IN_DESCRIPTION" not in raw
    assert "diff_url" not in raw


# -- GitHub: software inventory (SBOM) --------------------------------------


def sbom(repo, packages):
    return {"sbom": {"spdxVersion": "SPDX-2.3", "name": repo,
                     "packages": [{"name": repo}] + packages}}


def pkg(name, version, lic="MIT"):
    return {"name": name, "versionInfo": version, "licenseConcluded": lic,
            "supplier": "NOASSERTION"}


def test_the_inventory_is_generated_per_repository(monkeypatch):
    monkeypatch.setenv(TOKEN_ENV, "t")
    transport = FakeTransport({
        "/alpha/dependency-graph/sbom": sbom("alpha", [pkg("npm:react", "18.2.0")]),
        "/alpha/dependabot/alerts": [],
    })
    result = SoftwareInventoryCollector(
        definition("i", "x", {"org": "acme", "repos": ["alpha"]}), transport).run()

    assert result.status == "pass"
    assert result.provenance["components_total"] == 1
    row = json.loads(result.artifact.data)["repositories"][0]
    assert row["components"][0]["name"] == "npm:react"
    assert row["components"][0]["version"] == "18.2.0"


def test_the_repository_itself_is_not_counted_as_a_component(monkeypatch):
    """SPDX lists the repo as its own first package; it is not a dependency."""
    monkeypatch.setenv(TOKEN_ENV, "t")
    transport = FakeTransport({
        "/alpha/dependency-graph/sbom": sbom("alpha", [pkg("npm:left-pad", "1.3.0")]),
        "/alpha/dependabot/alerts": [],
    })
    result = SoftwareInventoryCollector(
        definition("i", "x", {"org": "acme", "repos": ["alpha"]}), transport).run()

    names = [c["name"] for c in
             json.loads(result.artifact.data)["repositories"][0]["components"]]
    assert names == ["npm:left-pad"]


def test_an_open_critical_is_reported_without_failing_the_inventory(monkeypatch):
    """Status answers whether the CONTROL operates, not what it found.

    6.3.2 asks for an inventory that exists and is used to identify
    vulnerabilities. An inventory listing open criticals is doing its job.
    Remediation is 6.3.3, which this collector does not claim.
    """
    monkeypatch.setenv(TOKEN_ENV, "t")
    transport = FakeTransport({
        "/alpha/dependency-graph/sbom": sbom("alpha", [pkg("npm:lodash", "4.17.11")]),
        "/alpha/dependabot/alerts": [{
            "security_advisory": {"severity": "critical", "ghsa_id": "GHSA-x",
                                  "published_at": "2026-01-01T00:00:00Z"},
            "dependency": {"package": {"name": "npm:lodash", "ecosystem": "npm"}}}],
    })
    result = SoftwareInventoryCollector(
        definition("i", "x", {"org": "acme", "repos": ["alpha"]}), transport).run()

    assert result.status == "pass"
    # Impossible to miss, just not this artifact's verdict.
    assert result.provenance["open_high_or_critical"] == 1
    assert "6.3.3" in result.detail


def test_an_inventory_nobody_scans_does_fail(monkeypatch):
    """The second half of 6.3.2.a: the inventory must be USED."""
    monkeypatch.setenv(TOKEN_ENV, "t")
    transport = FakeTransport({
        "/alpha/dependency-graph/sbom": sbom("alpha", [pkg("npm:react", "18.2.0")]),
        "/alpha/dependabot/alerts": HttpError(403, "u", "disabled"),
    })
    result = SoftwareInventoryCollector(
        definition("i", "x", {"org": "acme", "repos": ["alpha"]}), transport).run()

    assert result.status == "fail"
    assert "alerting unavailable" in result.detail


def test_a_repo_without_a_dependency_graph_is_reported(monkeypatch):
    monkeypatch.setenv(TOKEN_ENV, "t")
    transport = FakeTransport({
        "/alpha/dependency-graph/sbom": sbom("alpha", [pkg("npm:react", "18.2.0")]),
        "/alpha/dependabot/alerts": [],
        "/beta/dependency-graph/sbom": HttpError(403, "u", "disabled"),
    })
    result = SoftwareInventoryCollector(
        definition("i", "x", {"org": "acme", "repos": ["alpha", "beta"]}), transport)
    out = result.run()

    assert out.status == "fail"
    assert json.loads(out.artifact.data)["repositories_without_sbom"] == ["beta"]


def test_no_file_contents_reach_the_artifact(monkeypatch):
    """Contents:Read can read source. What is stored must be narrower."""
    monkeypatch.setenv(TOKEN_ENV, "t")
    payload = sbom("alpha", [pkg("npm:react", "18.2.0")])
    payload["sbom"]["packages"][1]["sourceInfo"] = "SECRET_SOURCE_BLOB"
    payload["sbom"]["packages"][1]["copyrightText"] = "SECRET_COPYRIGHT"
    transport = FakeTransport({"/alpha/dependency-graph/sbom": payload,
                               "/alpha/dependabot/alerts": []})
    result = SoftwareInventoryCollector(
        definition("i", "x", {"org": "acme", "repos": ["alpha"]}), transport).run()

    raw = result.artifact.data.decode()
    assert "SECRET_SOURCE_BLOB" not in raw
    assert "SECRET_COPYRIGHT" not in raw


# -- GitHub: repository security posture ------------------------------------

ORG = {"login": "acme", "id": 4242, "node_id": "O_x", "name": "Acme, Inc.",
       "created_at": "2024-01-01T00:00:00Z"}


def repo_record(name, rid, owner_id=4242, scanning=True, push=True, dependabot=True):
    on = lambda b: {"status": "enabled" if b else "disabled"}  # noqa: E731
    return {"name": name, "id": rid, "node_id": "R_" + str(rid),
            "full_name": "acme/" + name, "owner": {"id": owner_id},
            "private": True, "archived": False, "default_branch": "main",
            "security_and_analysis": {
                "secret_scanning": on(scanning),
                "secret_scanning_push_protection": on(push),
                "dependabot_security_updates": on(dependabot)}}


def test_the_artifact_is_bound_to_githubs_own_identifiers(monkeypatch):
    """A name in a config file proves nothing. The numeric ids come from GitHub."""
    monkeypatch.setenv(TOKEN_ENV, "t")
    transport = FakeTransport({
        "/orgs/acme": ORG,
        "/repos/acme/alpha/branches": protection(2),
        "/repos/acme/alpha": repo_record("alpha", 11)})
    result = RepositorySecurityCollector(
        definition("r", "x", {"org": "acme", "repos": ["alpha"]}), transport).run()

    body = json.loads(result.artifact.data)
    assert body["organisation"]["org_id"] == 4242
    assert body["organisation"]["org_display_name"] == "Acme, Inc."
    assert body["repositories"][0]["repo_id"] == 11
    assert result.provenance["org_id"] == 4242


def test_a_disabled_feature_fails(monkeypatch):
    monkeypatch.setenv(TOKEN_ENV, "t")
    transport = FakeTransport({
        "/orgs/acme": ORG,
        "/repos/acme/alpha/branches": protection(2),
        "/repos/acme/alpha": repo_record("alpha", 11, push=False)})
    result = RepositorySecurityCollector(
        definition("r", "x", {"org": "acme", "repos": ["alpha"]}), transport).run()

    assert result.status == "fail"
    assert result.provenance["repos_with_all_features"] == 0


def test_a_repo_owned_by_someone_else_is_a_failure(monkeypatch):
    """It is not in the organisation, whatever the definition claims."""
    monkeypatch.setenv(TOKEN_ENV, "t")
    transport = FakeTransport({
        "/orgs/acme": ORG,
        "/repos/acme/alpha/branches": protection(2),
        "/repos/acme/alpha": repo_record("alpha", 11, owner_id=9999)})
    result = RepositorySecurityCollector(
        definition("r", "x", {"org": "acme", "repos": ["alpha"]}), transport).run()

    assert result.status == "fail"
    assert result.provenance["repos_not_owned_by_org"] == 1
    assert "not owned by acme" in result.detail


def test_all_features_on_every_repo_passes(monkeypatch):
    monkeypatch.setenv(TOKEN_ENV, "t")
    transport = FakeTransport({
        "/orgs/acme": ORG,
        "/repos/acme/alpha/branches": protection(2),
        "/repos/acme/alpha": repo_record("alpha", 11),
        "/repos/acme/beta/branches": protection(2),
        "/repos/acme/beta": repo_record("beta", 12)})
    result = RepositorySecurityCollector(
        definition("r", "x", {"org": "acme", "repos": ["alpha", "beta"]}), transport).run()

    assert result.status == "pass"
    assert result.provenance["repos_with_all_features"] == 2


def test_the_envelope_carries_the_payload_digest_and_the_org_id(monkeypatch):
    monkeypatch.setenv(TOKEN_ENV, "t")
    transport = FakeTransport({
        "/orgs/acme": ORG,
        "/repos/acme/alpha/branches": protection(2),
        "/repos/acme/alpha": repo_record("alpha", 11)})
    c = RepositorySecurityCollector(
        definition("r", "x", {"org": "acme", "repos": ["alpha"]}), transport)
    result = c.run()
    envelope = json.loads(c.envelope(result, identity="ci", tool_version="t").data)

    assert envelope["payload_sha256"] == result.artifact.sha256
    assert envelope["org_id"] == 4242
    assert envelope["satisfies"] == ["PCI-6.5.1.b"]


# -- branch policy: rulesets as well as classic protection ------------------


def pr_rule(count, ruleset_id=7):
    return {"type": "pull_request", "ruleset_id": ruleset_id,
            "parameters": {"required_approving_review_count": count}}


def test_a_ruleset_protected_branch_is_not_reported_as_unprotected(monkeypatch):
    """The bug this exists to prevent: legacy 404 + ruleset present.

    Reading only /branches/{b}/protection would call this unprotected, which is
    a false finding - worse than no finding.
    """
    monkeypatch.setenv(TOKEN_ENV, "t")
    transport = FakeTransport({"/alpha/rules/branches/main": [pr_rule(2)]})
    result = BranchProtectionCollector(
        definition("g", "x", {"org": "acme", "repos": ["alpha"]}), transport).run()

    assert result.status == "pass"
    row = json.loads(result.artifact.data)["repositories"][0]
    assert row["protected"] is True
    assert row["mechanism"] == "ruleset"
    assert row["ruleset_ids"] == [7]


def test_the_stronger_of_the_two_mechanisms_wins(monkeypatch):
    monkeypatch.setenv(TOKEN_ENV, "t")
    transport = FakeTransport({
        "/alpha/branches/main/protection": protection(1),
        "/alpha/rules/branches/main": [pr_rule(3)]})
    result = BranchProtectionCollector(
        definition("g", "x", {"org": "acme", "repos": ["alpha"]}), transport).run()

    row = json.loads(result.artifact.data)["repositories"][0]
    assert row["required_approving_review_count"] == 3
    assert row["mechanism"] == "ruleset"
    assert result.status == "pass"


def test_neither_mechanism_is_still_a_finding(monkeypatch):
    monkeypatch.setenv(TOKEN_ENV, "t")
    result = BranchProtectionCollector(
        definition("g", "x", {"org": "acme", "repos": ["alpha"]}),
        FakeTransport({})).run()

    row = json.loads(result.artifact.data)["repositories"][0]
    assert row["mechanism"] == "none"
    assert row["meets_requirement"] is False
    assert result.status == "fail"


def test_non_pull_request_rules_do_not_count_as_review(monkeypatch):
    """A ruleset can require signed commits and no reviews at all."""
    monkeypatch.setenv(TOKEN_ENV, "t")
    transport = FakeTransport({
        "/alpha/rules/branches/main": [{"type": "required_signatures"}]})
    result = BranchProtectionCollector(
        definition("g", "x", {"org": "acme", "repos": ["alpha"]}), transport).run()

    assert result.status == "fail"
    assert json.loads(result.artifact.data)["repositories"][0]["mechanism"] == "none"
