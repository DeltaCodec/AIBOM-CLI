"""Tests for the OSV lookup, using responses shaped like the real API."""
from unittest.mock import MagicMock

import pytest

from aibom.cache import DiskCache
from aibom.compliance import cve
from aibom.scanner.deps import Dependency

DETAIL = {
    "id": "GHSA-1", "aliases": ["CVE-2024-1"], "details": "bad",
    "database_specific": {"severity": "HIGH"},
    "affected": [
        {"package": {"name": "demo", "ecosystem": "PyPI"}, "ranges": [
            {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.10"}]},
            {"type": "ECOSYSTEM", "events": [{"introduced": "1.11"}, {"fixed": "2.0"}]},
            {"type": "GIT", "events": [{"fixed": "74ea7cf7a6a27a4eeb2ae24e162bcc942a6706d5"}]},
        ]},
        {"package": {"name": "other", "ecosystem": "PyPI"},
         "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "1.5"}]}]},
    ],
}


@pytest.fixture(autouse=True)
def isolated_cache(tmp_path, monkeypatch):
    monkeypatch.setattr("aibom.cache._ROOT", tmp_path)
    monkeypatch.setattr(cve, "osv_cache", DiskCache("osv", 60))
    monkeypatch.setattr(cve, "vuln_cache", DiskCache("vulns", 60))
    monkeypatch.setattr(cve, "_RETRY_WAIT", 0)


def response(payload):
    return MagicMock(json=MagicMock(return_value=payload))


def test_fix_version_comes_from_vulnerability_detail(monkeypatch):
    monkeypatch.setattr(cve.requests, "post", lambda *a, **k: response(
        {"results": [{"vulns": [{"id": "GHSA-1", "modified": "2024-01-01T00:00:00Z"}]}]}))
    monkeypatch.setattr(cve.requests, "get", lambda *a, **k: response(DETAIL))
    dep = Dependency("Demo", "1.9")
    cve.scan_cves_direct([dep])
    detail = cve.enrich_cves([dep])["Demo"][0]
    assert detail.fix_versions == ["1.10", "2.0"]
    assert detail.suggestion == "Upgrade to 1.10"
    assert dep.vulnerabilities[0]["fix_versions"] == ["1.10", "2.0"]
    assert dep.cve_status == "checked"


def test_network_failure_is_not_reported_as_clean(monkeypatch):
    monkeypatch.setattr(cve.requests, "post", MagicMock(side_effect=cve.requests.ConnectionError))
    deps = [Dependency("demo", "1.0"), Dependency("loose", "unknown")]
    cve.scan_cves_direct(deps)
    assert [d.cve_status for d in deps] == ["failed", "unresolved"]


def test_missing_detail_does_not_claim_no_fix(monkeypatch):
    monkeypatch.setattr(cve.requests, "get", MagicMock(side_effect=cve.requests.ConnectionError))
    dep = Dependency("demo", "1.0", vulnerabilities=[{"id": "GHSA-1"}])
    suggestion = cve.enrich_cves([dep])["demo"][0].suggestion
    assert "unknown" in suggestion and "No fix" not in suggestion


def test_a_busy_server_is_asked_again(monkeypatch):
    monkeypatch.setattr(cve, "_RETRY_WAIT", 0)
    answers = iter([cve.requests.ConnectionError(), cve.requests.Timeout(), response(DETAIL)])

    def get(*a, **k):
        answer = next(answers)
        if isinstance(answer, Exception):
            raise answer
        return answer
    monkeypatch.setattr(cve, "known_exploited", lambda: set())
    monkeypatch.setattr(cve.requests, "get", get)
    dep = Dependency("demo", "1.9", vulnerabilities=[{"id": "GHSA-1"}])
    found = cve.enrich_cves([dep])
    assert found["demo"][0].severity == "HIGH" and cve.without_details(found) == 0


def test_flaws_without_details_are_counted(monkeypatch):
    monkeypatch.setattr(cve, "_RETRY_WAIT", 0)
    monkeypatch.setattr(cve.requests, "get", MagicMock(side_effect=cve.requests.ConnectionError))
    assert cve.without_details(cve.enrich_cves([Dependency("demo", "1.0", vulnerabilities=[{"id": "GHSA-1"}])])) == 1


def test_advised_version_is_itself_clean(monkeypatch):
    """1.10 fixes the first flaw and has another, fixed in 2.0."""
    other = {"id": "GHSA-9", "database_specific": {"severity": "HIGH"}, "affected": [
        {"package": {"name": "demo", "ecosystem": "PyPI"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.10"}, {"fixed": "2.0"}]}]}]}
    monkeypatch.setattr(cve, "_osv_query", lambda q: [["GHSA-9"] if q[0]["version"] == "1.10" else []])
    monkeypatch.setattr(cve.requests, "get", lambda *a, **k: response(other))
    assert cve.clean_version("demo", "PyPI", "1.10") == ("2.0", 0)
    from aibom.compliance.priorities import check_upgrades
    action = {"kind": "upgrade", "package": "demo", "npm": False, "to": "1.10", "versions": ["1.9"], "files": ["requirements.txt"],
              "command": "demo>=1.10", "bigJump": False}
    check_upgrades([action])
    assert (action["to"], action["command"], action["bigJump"], action["left"]) == ("2.0", "demo>=2.0", True, 0)


def test_result_pages_are_followed(monkeypatch):
    pages = iter([
        {"results": [{"vulns": [{"id": "A"}], "next_page_token": "t"}, {}]},
        {"results": [{"vulns": [{"id": "B"}]}]},
    ])
    monkeypatch.setattr(cve.requests, "post", lambda *a, **k: response(next(pages)))
    deps = [Dependency("x", "1"), Dependency("y", "1")]
    cve.scan_cves_direct(deps)
    assert [v["id"] for v in deps[0].vulnerabilities] == ["A", "B"]
    assert deps[1].cve_status == "checked" and not deps[1].vulnerabilities


def test_last_affected_is_not_reported_as_no_patch():
    text = cve._make_suggestion("1.0", [], ["2.6.0"])
    assert "2.6.0" in text and cve.has_no_fix(text) and "No fix available" not in text


def test_same_flaw_under_two_ids_counts_once(monkeypatch):
    ghsa = {**DETAIL, "aliases": ["CVE-2024-1", "PYSEC-1"]}
    pysec = {"id": "PYSEC-1", "aliases": ["CVE-2024-1"], "details": "same", "affected": [],
             "database_specific": {"severity": "LOW"}}
    monkeypatch.setattr(cve.requests, "get", lambda url, **k: response(pysec if "PYSEC" in url else ghsa))
    dep = Dependency("demo", "1.9", vulnerabilities=[{"id": "PYSEC-1"}, {"id": "GHSA-1"}])
    detail, = cve.enrich_cves([dep])["demo"]
    assert (detail.vuln_id, detail.severity, detail.fix_versions) == ("GHSA-1", "HIGH", ["1.10", "2.0"])
    assert "PYSEC-1" in detail.aliases and [v["id"] for v in dep.vulnerabilities] == ["GHSA-1"]


def test_npm_package(monkeypatch):
    sent = []
    detail = {"id": "GHSA-2", "database_specific": {"severity": "HIGH"}, "affected": [
        {"package": {"name": "@a/b", "ecosystem": "npm"},
         "ranges": [{"type": "SEMVER", "events": [{"fixed": "2.0.0-rc.10"}, {"fixed": "1.10.0"}]}]}]}
    monkeypatch.setattr(cve.requests, "post", lambda url, json, **k: (
        sent.append(json), response({"results": [{"vulns": [{"id": "GHSA-2"}]}]}))[1])
    monkeypatch.setattr(cve.requests, "get", lambda *a, **k: response(detail))
    dep = Dependency("npm:@a/b", "1.9.0")
    cve.scan_cves_direct([dep])
    assert sent[0]["queries"][0]["package"] == {"name": "@a/b", "ecosystem": "npm"}
    assert cve.enrich_cves([dep])["npm:@a/b"][0].suggestion == "Upgrade to 1.10.0"


def test_version_order():
    ordered = ["1.0.0-beta.9", "1.0.0-beta.10", "1.0.0", "1.2", "1.10", "2.0.0rc1", "2.0.0", "2.0.0.post1"]
    assert sorted(reversed(ordered), key=cve._version_key) == ordered
    assert cve._version_key("74ea7cf") is None


@pytest.mark.parametrize("fix,advice", [
    ("0.24.dev0", "0.24"), ("2.0.0-rc.1", "2.0.0"), ("2.0rc1", "2.0"), ("2.0.post1", "2.0.post1"), ("2.0.1", "2.0.1"),
])
def test_test_versions_are_not_advised(fix, advice):
    assert cve._make_suggestion("0.1.0", [fix]) == f"Upgrade to {advice}"


def test_flaws_used_in_real_attacks(monkeypatch):
    kev = {"vulnerabilities": [{"cveID": "CVE-2024-1"}]}
    monkeypatch.setattr(cve.requests, "get", lambda url, **k: response(kev if "kev" in url else DETAIL))
    dep = Dependency("demo", "1.9", vulnerabilities=[{"id": "GHSA-1"}])
    assert cve.enrich_cves([dep])["demo"][0].exploited
    monkeypatch.setattr(cve.vuln_cache, "get", lambda key: None)
    monkeypatch.setattr(cve.requests, "get", MagicMock(side_effect=cve.requests.ConnectionError))
    assert cve.known_exploited() is None
    assert cve._make_suggestion("5.0.0-beta.25", ["5.0.0-beta.30"]) == "Upgrade to 5.0.0-beta.30"
