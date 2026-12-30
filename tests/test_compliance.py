"""Tests for compliance verdict logic."""
import pytest

from aibom.compliance.verdict import evaluate


def _verdict(bom: dict) -> str:
    return evaluate(bom).overall


class TestVerdict:
    def test_all_green_is_compliant(self, minimal_bom):
        assert _verdict(minimal_bom) == "COMPLIANT"

    def test_license_outside_the_list_is_to_review(self, minimal_bom):
        minimal_bom["summary"]["nonCompliantLicenses"] = 1
        assert _verdict(minimal_bom) == "NEEDS ATTENTION"
        minimal_bom["summary"]["licensePolicy"] = "strict"
        assert _verdict(minimal_bom) == "ACTION REQUIRED"

    def test_license_of_a_development_tool_is_not_a_finding(self, minimal_bom):
        minimal_bom["summary"].update(nonCompliantLicenses=2, nonCompliantLicensesDev=2)
        assert _verdict(minimal_bom) == "COMPLIANT"

    def test_serious_flaw_without_a_fix_is_to_review(self, bom_with_cve):
        assert _verdict(bom_with_cve) == "NEEDS ATTENTION"

    def test_critical_flaw_with_a_fix_is_action_required(self, bom_with_cve):
        cve, = bom_with_cve["cvesByPackage"]["transformers==4.30.0"]
        cve["suggestion"] = "Upgrade to 4.36.0"
        assert _verdict(bom_with_cve) == "NEEDS ATTENTION"
        cve["severity"] = "CRITICAL"
        assert _verdict(bom_with_cve) == "ACTION REQUIRED"
        cve["priority"] = "record"
        assert _verdict(bom_with_cve) == "COMPLIANT"

    def test_moderate_cve_is_needs_attention(self, minimal_bom):
        bom = dict(minimal_bom)
        bom["summary"] = dict(minimal_bom["summary"], totalCVEs=1,
                               cveSeverityCounts={"MEDIUM": 1})
        bom["cvesByPackage"] = {
            "requests==2.28.0": [{
                "vulnId": "GHSA-test", "cveId": None, "aliases": [],
                "severity": "MEDIUM", "cvssScore": None, "cvssVector": None,
                "installedVersion": "2.28.0", "fixVersions": ["2.29.0"],
                "suggestion": "Upgrade to 2.29.0",
                "description": "", "published": None, "modified": None,
            }]
        }
        assert _verdict(bom) == "NEEDS ATTENTION"

    def test_gdpr_flag_is_needs_attention(self, minimal_bom):
        bom = dict(minimal_bom)
        bom["gdprFlags"] = [{"dataset": "Reddit", "riskLevel": "HIGH",
                              "reason": "web scrape", "source": "inferred",
                              "regulation": "GDPR", "requiresDPA": True}]
        assert _verdict(bom) == "NEEDS ATTENTION"

    def test_tampered_model_is_action_required(self, minimal_bom):
        bom = dict(minimal_bom)
        bom["elements"] = [{
            "type": "ai_model", "name": "test-model",
            "tamperDetected": True,
            "checksums": [{"algorithm": "SHA256", "checksumValue": "abc123"}],
        }]
        assert _verdict(bom) == "ACTION REQUIRED"

    def test_model_without_baseline_is_not_a_finding(self, minimal_bom):
        bom = dict(minimal_bom)
        bom["elements"] = [{
            "type": "ai_model", "name": "test-model",
            "tamperDetected": None,
            "checksums": [{"algorithm": "SHA256", "checksumValue": "abc123"}],
        }]
        assert _verdict(bom) == "COMPLIANT"

    def test_review_required_dataset_is_needs_attention(self, minimal_bom):
        bom = dict(minimal_bom)
        bom["elements"] = [{"type": "dataset", "name": "internal-data", "reviewRequired": True}]
        assert _verdict(bom) == "NEEDS ATTENTION"


class TestNotVerified:
    """A check that did not run must never produce COMPLIANT."""

    @pytest.mark.parametrize("reason", ["failed", "unresolved", "not_checked"])
    def test_unchecked_cves(self, minimal_bom, reason):
        minimal_bom["summary"]["cveNotChecked"] = {reason: 2}
        assert _verdict(minimal_bom) == "NOT VERIFIED"

    def test_unknown_license(self, minimal_bom):
        minimal_bom["summary"]["unknownLicenses"] = 1
        assert _verdict(minimal_bom) == "NOT VERIFIED"

    def test_unreadable_manifest(self, minimal_bom):
        minimal_bom["scanIssues"] = ["pyproject.toml: could not be read"]
        assert _verdict(minimal_bom) == "NOT VERIFIED"

    @pytest.mark.parametrize("status,expected", [
        ("safe", "COMPLIANT"), ("safetensors", "COMPLIANT"),
        ("skipped", "NOT VERIFIED"), ("unverified", "NOT VERIFIED"),
        ("unsafe", "ACTION REQUIRED"),
    ])
    def test_pickle_status(self, minimal_bom, status, expected):
        minimal_bom["elements"] = [{
            "type": "ai_model", "name": "m", "inspection": {"pickleSafe": status},
        }]
        assert _verdict(minimal_bom) == expected

    def test_findings_still_mention_unchecked_packages(self, bom_with_cve):
        bom_with_cve["summary"]["cveNotChecked"] = {"failed": 1}
        verdict = evaluate(bom_with_cve)
        assert verdict.overall == "NEEDS ATTENTION"
        assert any("1 package not checked" in r.text for r in verdict.rows)
