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
