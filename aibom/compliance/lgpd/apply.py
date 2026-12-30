"""Applies a declaration to a BOM: matches files and calls, runs the rules."""
from __future__ import annotations

from datetime import date
from fnmatch import fnmatch
from pathlib import PurePosixPath
from typing import Any

from .catalog import CATALOG_DATE
from .declaration import Declaration, normalize, read_declaration
from .rules import Facts, evaluate_rules, same_party


def apply_declaration(
    bom: dict, section: Any, today: date | None = None, sdk_uses: list | None = None,
) -> None:
    """Add the `lgpd` section to *bom* and mark the findings the declaration covers.

    sdk_uses: providers seen in files whose calls were not followed.
    """
    d = read_declaration(section)
    dismissed = _dismiss(bom, d)

    files = {t.name: [] for t in d.treatments}
    missing: dict[str, list[str]] = {}
    known = bom.get("personalData", [])
    for t in d.treatments:
        for pattern in t.files:
            matches = [f for f in known if _matches(f["path"], pattern)]
            files[t.name] += [f for f in matches if f not in files[t.name]]
            if not matches:
                missing.setdefault(t.name, []).append(pattern)
        for f in files[t.name]:
            f["declaredBy"] = t.name

    calls = [c for c in bom.get("llmApiCalls", []) if c["provider"] != "local model"]
    for c in calls:
        shared = [t.name for t in d.treatments for s in t.sharing if same_party(s.who, c["provider"])]
        if shared:
            c["declaredBy"] = shared[0]
        elif c["content"] != "personal" and any(
                same_party(who, c["provider"]) for who in d.no_personal_data):
            c["declaredBy"] = "apis_sem_dados_pessoais"

    seen: dict[str, list[str]] = {}
    for use in sdk_uses or []:
        if use.provider != "local model" and all(c["provider"] != use.provider for c in calls):
            seen.setdefault(use.provider, []).append(use.file)

    facts = Facts(
        seen_only=seen,
        files=files, missing=missing, calls=calls, today=today or date.today(),
        undeclared_files=[f for f in known if f["personalColumns"] and "declaredBy" not in f],
    )
    bom["lgpd"] = {
        "catalogDate": CATALOG_DATE,
        "role": d.role,
        "treatments": [t.name for t in d.treatments],
        "dismissed": dismissed,
        "findings": [f.to_dict() for f in evaluate_rules(d, facts)],
    }


def _matches(path: str, pattern: str) -> bool:
    pattern = pattern.replace("\\", "/").removeprefix("./")
    return path == pattern or fnmatch(path, pattern) or PurePosixPath(path).is_relative_to(
        pattern.rstrip("/"))


def _dismiss(bom: dict, d: Declaration) -> list[dict]:
    """Drop fields a person reviewed as not personal, keeping a record of the reason."""
    reasons = {normalize(name): (name, reason) for name, reason in d.dismissed.items()}
    used: dict[str, int] = {}

    def keep(name: str) -> bool:
        key = normalize(name)
        if key in reasons:
            used[key] = used.get(key, 0) + 1
            return False
        return True

    for f in bom.get("personalData", []):
        f["personalColumns"] = [c for c in f["personalColumns"] if keep(c["column"])]
    for c in bom.get("llmApiCalls", []):
        before = c["personalFields"]
        c["personalFields"] = [f for f in before if keep(f["field"])]
        if before and not c["personalFields"]:
            c["content"] = "undetermined"
    return [{"field": name, "reason": reason, "occurrences": used.get(key, 0)}
            for key, (name, reason) in reasons.items()]
