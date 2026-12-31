"""Compliance verdict for a BOM — the single source used by the CLI, dashboard and exit code."""
from __future__ import annotations

from dataclasses import dataclass

from .priorities import ACT, RECORD, REVIEW, SOON, priority_of

COMPLIANT = "COMPLIANT"
NOT_VERIFIED = "NOT VERIFIED"
NEEDS_ATTENTION = "NEEDS ATTENTION"
ACTION_REQUIRED = "ACTION REQUIRED"

# Row status → overall verdict, worst first. "unverified" means the check did not
# (fully) run, so the row can be neither approved nor rejected.
_VERDICTS = (
    ("red", ACTION_REQUIRED),
    ("amber", NEEDS_ATTENTION),
    ("unverified", NOT_VERIFIED),
)

# `scan --fail-on` threshold → verdicts that make the command fail
FAIL_ON = {
    "action-required": {ACTION_REQUIRED},
    "needs-attention": {ACTION_REQUIRED, NEEDS_ATTENTION},
    "not-verified": {ACTION_REQUIRED, NEEDS_ATTENTION, NOT_VERIFIED},
}

_UNCHECKED_REASONS = {
    "failed": "lookup failed",
    "unresolved": "no exact version",
    "not_checked": "check skipped",
}


@dataclass
class Row:
    label: str
    status: str    # "green" | "amber" | "red" | "unverified"
    text: str


@dataclass
class Verdict:
    rows: list[Row]
    overall: str


def evaluate(bom: dict) -> Verdict:
    rows = [_licenses(bom), _vulnerabilities(bom), _privacy(bom), _datasets(bom), _models(bom)]
    if bom.get("llmApiCalls") or bom.get("aiNotAnalyzed") or bom.get("aiReview"):
        rows.append(_llm_apis(bom))
    if bom.get("lgpd"):
        rows.append(_lgpd(bom["lgpd"]))
    issues = bom.get("scanIssues") or []
    if issues:
        rows.insert(0, Row("Coverage", "unverified",
                           f"{_n(len(issues), 'item')} could not be analyzed"))
    statuses = {r.status for r in rows}
    overall = next((v for status, v in _VERDICTS if status in statuses), COMPLIANT)
    return Verdict(rows, overall)


def _n(count: int, noun: str) -> str:
    return f"{count} {noun}{'' if count == 1 else 's'}"


def _licenses(bom: dict) -> Row:
    """A license outside the list needs a decision, which is rarely "stop everything"."""
    s = bom.get("summary", {})
    bad = s.get("nonCompliantLicenses", 0) - s.get("nonCompliantLicensesDev", 0)
    unknown = s.get("unknownLicenses", 0)
    if bad:
        strict = s.get("licensePolicy") == "strict"
        return Row("Licenses", "red" if strict else "amber",
                   f"{_n(bad, 'package')} with a license {'not allowed' if strict else 'to review'}")
    if unknown:
        return Row("Licenses", "unverified", f"{_n(unknown, 'package')} with unknown license")
    return Row("Licenses", "green", "All compliant")


def _vulnerabilities(bom: dict) -> Row:
    s = bom.get("summary", {})
    count = {ACT: 0, SOON: 0, REVIEW: 0, RECORD: 0}
    for cves in bom.get("cvesByPackage", {}).values():
        for c in cves:
            count[priority_of(c)] += 1
    not_checked = {k: n for k, n in s.get("cveNotChecked", {}).items() if n}
    unchecked = sum(not_checked.values())
    reasons = ", ".join(_UNCHECKED_REASONS.get(k, k) for k in not_checked)

    parts = [f"{count[ACT]} to fix now"] if count[ACT] else []
    parts += [f"{count[SOON]} to fix soon"] if count[SOON] else []
    parts += [f"{count[REVIEW]} to review"] if count[REVIEW] else []
    parts += [f"{count[RECORD]} minor or in development tools"] if count[RECORD] else []
    parts += [f"{_n(unchecked, 'package')} not checked ({reasons})"] if unchecked else []
    status = ("red" if count[ACT] else "amber" if count[SOON] or count[REVIEW] else
              "unverified" if unchecked else "green")
    return Row("Vulnerabilities", status, "; ".join(parts) or "None found")


def _privacy(bom: dict) -> Row:
    # What a third-party model was trained on is information, not a finding about the project
    flags = [f for f in bom.get("gdprFlags", []) if f.get("origin") != "model_training"]
    files = bom.get("personalData", [])
    # Files covered by the LGPD declaration are judged by its own rules
    declared = {f["path"].rpartition("/")[2] for f in files if f.get("declaredBy")}
    files = [f for f in files if not f.get("declaredBy")]
    flags = [f for f in flags if str(f.get("dataset", "")).rpartition("/")[2] not in declared]
    parts = []
    with_personal = [f for f in files if f.get("personalColumns")]
    if with_personal:
        sensitive = sum(1 for f in with_personal if any(c["sensitive"] for c in f["personalColumns"]))
        in_git = sum(1 for f in with_personal if f.get("trackedByGit"))
        extra = [f"{sensitive} with sensitive data"] if sensitive else []
        extra += [f"{in_git} committed to git"] if in_git else []
        parts.append(f"{_n(len(with_personal), 'data file')} with personal data"
                     + (f" ({', '.join(extra)})" if extra else ""))
    unread = sum(1 for f in files if f.get("status") == "not_analyzed")
    free_text = sum(1 for f in files if f.get("freeTextColumns") and not f.get("personalColumns"))
    unchecked = [f"{_n(unread, 'data file')} not analyzed"] if unread else []
    unchecked += [f"{_n(free_text, 'data file')} with free text to review"] if free_text else []
    if not flags:
        if parts:
            return Row("Privacy", "amber", "; ".join(parts + unchecked))
        if unchecked:
            return Row("Privacy", "unverified", "; ".join(unchecked))
        if declared:
            return Row("Privacy", "green", f"{_n(len(declared), 'data file')} covered by the LGPD "
                                           "declaration, see LGPD")
        return Row("Privacy", "green", "No flags")
    high = [f for f in flags if f.get("riskLevel") == "HIGH"]
    shown = high or flags
    names = ", ".join(f.get("dataset", "?") for f in shown[:3]) + (", ..." if len(shown) > 3 else "")
    label = "flagged HIGH risk" if high else "flagged"
    parts.append(f"{_n(len(shown), 'dataset')} {label} ({names})")
    return Row("Privacy", "amber", "; ".join(parts + unchecked))


def _llm_apis(bom: dict) -> Row:
    """Calling an LLM is not a finding; what the code puts in the call may be."""
    calls = bom.get("llmApiCalls", [])

    def names(selected: list[dict]) -> str:
        return ", ".join(sorted({c["provider"] for c in selected}))

    external = [c for c in calls if c["provider"] != "local model" and not c.get("declaredBy")]
    personal = [c for c in external if c["content"] == "personal"]
    unknown = [c for c in external if c["content"] == "undetermined"]
    people = [c for c in external if c["content"] == "user_content"]
    ignored = bom.get("summary", {}).get("userInput") == "ignore"
    flows = (bom.get("aiReview") or {}).get("flows", [])
    unread = bom.get("aiNotAnalyzed", [])
    if personal:
        said = {"typed": "text", "message": "messages", "file": "files", "voice": "voice", "page": "open page"}
        fields = {said.get(f["field"], f["field"]) if f.get("category") == "user_content" else f["field"] for c in personal for f in c["personalFields"]}
        sensitive = any(f["sensitive"] for c in personal for f in c["personalFields"])
        kind = "personal data, some sensitive," if sensitive else "personal data"
        return Row("LLM APIs", "amber", f"{kind} may be sent to {names(personal)} "
                                        f"({', '.join(sorted(fields)[:4])})")
    if flows:
        proven = sum(f["supported"] for f in flows)
        return Row("LLM APIs", "amber",
                   f"personal data may be sent to {names(flows)}, according to a language model "
                   f"({proven} of {len(flows)} with evidence in the code)")
    if people and not ignored:
        return Row("LLM APIs", "amber", f"what people type, say or upload is sent to {names(people)}; "
                                        "it may hold personal data")
    if unknown:
        return Row("LLM APIs", "unverified",
                   f"content of {_n(len(unknown), 'call')} to {names(unknown)} not determined")
    if unread:
        return Row("LLM APIs", "unverified",
                   f"{_n(len(unread), 'file')} using AI, what they send was not determined")
    covered = [c for c in calls if c.get("declaredBy")]
    if covered:
        return Row("LLM APIs", "green", f"{_n(len(covered), 'call')} to {names(covered)} covered by "
                                        "the LGPD declaration, see LGPD")
    if people:
        return Row("LLM APIs", "green", f"what people send goes to {names(people)}; not reviewed, by configuration "
                                        "(user_input: ignore)")
    return Row("LLM APIs", "green", "Only fixed text in the calls that were found")


def _lgpd(lgpd: dict) -> Row:
    """What the project declares about the LGPD, checked against the scan."""
    count = {s: sum(1 for f in lgpd["findings"] if f["status"] == s)
             for s in ("contradiction", "confirm", "pending")}
    parts = [_n(count["contradiction"], "contradiction")] if count["contradiction"] else []
    parts += [f"{count['confirm']} to confirm"] if count["confirm"] else []
    parts += [f"{count['pending']} unanswered"] if count["pending"] else []
    if not parts:
        return Row("LGPD", "green", "Declaration complete in the points checked (not legal advice)")
    return Row("LGPD", "red" if count["contradiction"] else "amber", ", ".join(parts))


def _datasets(bom: dict) -> Row:
    review = sum(1 for e in bom.get("elements", [])
                 if e.get("type") == "dataset" and e.get("reviewRequired"))
    if review:
        return Row("Datasets", "amber", f"{_n(review, 'dataset')} to review manually")
    return Row("Datasets", "green", "All documented")


def _models(bom: dict) -> Row:
    models = [e for e in bom.get("elements", []) if e.get("type") == "ai_model"]
    if not models:
        return Row("Models", "green", "No models scanned")

    def pickle_status(e: dict) -> str | None:
        return (e.get("inspection") or {}).get("pickleSafe")

    tampered = sum(1 for e in models if e.get("tamperDetected") is True)
    unsafe = sum(1 for e in models if pickle_status(e) == "unsafe")
    unscanned = sum(1 for e in models if pickle_status(e) in ("skipped", "unverified"))
    problems = []
    if tampered:
        problems.append(f"{_n(tampered, 'model')} TAMPERED")
    if unsafe:
        problems.append(f"{_n(unsafe, 'model')} with UNSAFE pickle")
    if problems:
        return Row("Models", "red", ", ".join(problems))
    if unscanned:
        return Row("Models", "unverified",
                   f"{_n(unscanned, 'model')} with pickle content that could not be cleared")
    no_baseline = sum(1 for e in models if e.get("tamperDetected") is None and e.get("checksums"))
    if no_baseline:
        # No expected_hash configured: nothing to compare against, which is not a finding.
        return Row("Models", "green", f"{no_baseline} without integrity baseline")
    if all(e.get("usage") for e in models):
        return Row("Models", "green", "Listed by name, files not checked")
    return Row("Models", "green", "No problems found")
