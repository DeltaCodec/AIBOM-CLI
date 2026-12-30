"""Decides what comes first: how urgent each vulnerability is, and a short list of actions."""
from __future__ import annotations

import re

import requests

from .cve import _version_key, clean_version

ACT = "act"            # exploited in real attacks, or critical, fixable and in code that ships
SOON = "soon"          # serious and fixable, in a package the project chose
REVIEW = "review"      # a person has to look: no fix, brought in by another package, moderate
RECORD = "record"      # development tools and low severity

_SERIOUS = ("CRITICAL", "HIGH")
MAX_ACTIONS = 5


def cve_priority(
    severity: str, suggestion: str, direct: bool, dev: bool,
    imported: bool = True, exploited: bool = False, disputed: bool = False,
) -> str:
    if dev or severity == "LOW" and not exploited:
        return RECORD
    if exploited:
        return ACT
    if severity in _SERIOUS and direct and suggestion.startswith("Upgrade to"):
        # "HIGH" covers from remote code execution to a slow regular expression
        return ACT if severity == "CRITICAL" and imported and not disputed else SOON
    return REVIEW


def priority_of(cve: dict) -> str:
    """Priority of a vulnerability in a BOM; those written before priorities existed say nothing
    about the package, so it is taken as chosen and shipped."""
    return cve.get("priority") or cve_priority(
        cve.get("severity", "UNKNOWN"), cve.get("suggestion", ""), direct=True, dev=False)


def first_actions(bom: dict) -> list[dict]:
    """The few things to do first, most urgent first: {level, kind, ...what the report needs}."""
    actions = _models(bom) + _lgpd(bom) + _upgrades(bom) + _personal_data(bom) + _unpatched(bom)
    order = {ACT: 0, SOON: 1, REVIEW: 2}
    actions.sort(key=lambda a: order[a["level"]])      # stable: keeps the order above
    return actions[:MAX_ACTIONS]


def check_upgrades(actions: list[dict]) -> None:
    """Point each upgrade to a version that is itself free of serious flaws, and say how many are left if none is."""
    for a in actions:
        if a["kind"] != "upgrade" or not a["to"]:
            continue
        npm = a.get("npm", False)
        try:
            to, left = clean_version(a["package"], "npm" if npm else "PyPI", a["to"])
        except (requests.RequestException, ValueError):
            a["unchecked"] = True
            continue
        a["left"] = left
        if to != a["to"]:
            a["to"] = to
            a["command"] = _command(("npm:" if npm else "") + a["package"], to, a["files"][0] if a["files"] else "")
            a["bigJump"] = any(_big_jump(v, to) for v in a["versions"])


def _models(bom: dict) -> list[dict]:
    out = []
    for e in bom.get("elements", []):
        if e.get("type") != "ai_model":
            continue
        inspection = e.get("inspection") or {}
        what = {"name": e["name"], "path": e.get("filePath") or e["name"]}
        if inspection.get("pickleSafe") == "unsafe":
            out.append({"level": ACT, "kind": "unsafe_model", **what, "threats": inspection["pickleThreats"][:3]})
        if e.get("tamperDetected"):
            out.append({"level": ACT, "kind": "tampered_model", **what})
    return out


def _lgpd(bom: dict) -> list[dict]:
    return [{"level": ACT, "kind": "lgpd", "treatment": f["treatment"], "message": f["message"],
             "article": f["article"]}
            for f in (bom.get("lgpd") or {}).get("findings", []) if f["status"] == "contradiction"]


def _upgrades(bom: dict) -> list[dict]:
    """One action per package, to the version that fixes everything pressing in it."""
    chosen = {e["name"] for e in bom.get("elements", []) if e.get("direct", True)}
    where = {(e["name"], e.get("versionInfo")): e.get("declaredIn") or []
             for e in bom.get("elements", []) if e.get("SPDXID", "").startswith("SPDXRef-Dep-")}
    found: dict[str, dict] = {}
    for pinned, cves in bom.get("cvesByPackage", {}).items():
        pressing = [c for c in cves if priority_of(c) in (ACT, SOON)]
        if not pressing:
            continue
        name, _, version = pinned.rpartition("==")
        targets = [c["suggestion"].removeprefix("Upgrade to ") for c in pressing
                   if c["suggestion"].startswith("Upgrade to")]
        target = max(targets, key=lambda v: _version_key(v) or ()) if targets else None
        files = where.get((name, version), [])
        # The same package in several versions is one thing to do
        a = found.setdefault(name, {
            "level": SOON, "kind": "upgrade", "package": name.removeprefix("npm:"), "npm": name.startswith("npm:"), "versions": [],
            "direct": name in chosen or not chosen, "to": target, "flaws": 0, "critical": 0, "exploited": 0, "files": [], "summary": "",
            "command": _command(name, target, files[0] if files else "") if target else None})
        a["versions"].append(version)
        a["files"] += [f for f in files if f not in a["files"]]
        a["flaws"] += len(pressing)
        a["critical"] += sum(c["severity"] == "CRITICAL" for c in pressing)
        a["exploited"] += sum(bool(c.get("exploited")) for c in pressing)
        if any(priority_of(c) == ACT for c in pressing):
            a["level"] = ACT
        if target and (_version_key(target) or ()) > (_version_key(a["to"] or "") or ()):
            a["to"], a["command"] = target, _command(name, target, files[0] if files else "")
        worst = max(pressing, key=lambda c: (bool(c.get("exploited")), c["severity"] == "CRITICAL",
                                             c.get("cvssScore") or 0))
        a["summary"] = a["summary"] or worst.get("summary") or _first_sentence(worst.get("description", ""))
    for a in found.values():
        a["bigJump"] = bool(a["to"]) and any(_big_jump(v, a["to"]) for v in a["versions"])
    return sorted(found.values(), key=lambda a: (-a["exploited"], -a["critical"], -a["flaws"], a["package"]))


def _first_sentence(text: str) -> str:
    """What the flaw is, without the headings and markup advisories start with."""
    for line in text.splitlines():
        line = re.sub(r"[`*]|\[([^\]]*)\]\([^)]*\)", r"\1", line).strip()
        if len(line) < 40 or line.startswith(("#", "=", "-", ">", "|")):
            continue
        sentence = re.split(r"(?<=[a-z)])\.\s", line)[0].rstrip(".")
        return sentence if len(sentence) <= 160 else sentence[:157].rsplit(" ", 1)[0] + "..."
    return ""


def _personal_data(bom: dict) -> list[dict]:
    out = []
    sent: dict[str, dict] = {}
    for c in bom.get("llmApiCalls", []):
        if c["content"] == "personal" and c["provider"] != "local model" and not c.get("declaredBy"):
            entry = sent.setdefault(c["provider"], {"fields": {}, "where": f"{c['file']}:{c['line']}"})
            entry["fields"].update({f["field"]: f["sensitive"] for f in c["personalFields"]})
    for provider, entry in sorted(sent.items(), key=lambda s: -sum(s[1]["fields"].values())):
        fields = sorted(entry["fields"], key=lambda f: not entry["fields"][f])
        out.append({"level": REVIEW, "kind": "personal_sent", "provider": provider, "fields": fields[:4],
                    "where": entry["where"], "sensitive": any(entry["fields"].values())})
    if bom.get("summary", {}).get("userInput") != "ignore":
        people = [c for c in bom.get("llmApiCalls", []) if c["content"] == "user_content" and not c.get("declaredBy")
                  and c["provider"] not in ({"local model"} | set(sent))]
        if people:
            origins = sorted((o for c in people for o in c["userContent"]), key=lambda o: not o["proven"])
            out.append({"level": REVIEW, "kind": "user_content", "origins": list(dict.fromkeys(
                            o["kind"] for o in origins)), "proven": origins[0]["proven"], "linked": any(o.get("linked", True) for o in origins),
                        "aboutHealth": bool(bom.get("summary", {}).get("aboutHealth")),
                        "from": origins[0]["where"],
                        "providers": list(dict.fromkeys(c["provider"] for c in people)),
                        "where": f"{people[0]['file']}:{people[0]['line']}"})
    # The same company seen by both: the fields followed in the code are the better evidence
    seen: dict[str, dict] = {}
    for f in (bom.get("aiReview") or {}).get("flows", []):
        if f["provider"] not in sent:
            a = seen.setdefault(f["provider"], {
                "level": REVIEW, "kind": "personal_sent", "provider": f["provider"], "fields": [],
                "where": f["where"], "sensitive": False, "supported": f["supported"], "by": "language model"})
            if f["supported"] == a["supported"]:
                a["fields"] += [c for c in f["categories"] if c not in a["fields"]]
                a["sensitive"] = a["sensitive"] or f["sensitive"]
    out += sorted(seen.values(), key=lambda a: (not a["supported"], not a["sensitive"]))
    in_git = [f["path"] for f in bom.get("personalData", []) if f["personalColumns"]
              and f.get("trackedByGit") and not f.get("declaredBy")]
    if in_git:
        out.append({"level": REVIEW, "kind": "personal_in_git", "files": in_git[:2], "count": len(in_git)})
    return out


def _unpatched(bom: dict) -> list[dict]:
    names = sorted({pinned for pinned, cves in bom.get("cvesByPackage", {}).items() for c in cves
                    if priority_of(c) == REVIEW and c.get("severity") in _SERIOUS})
    return [{"level": REVIEW, "kind": "indirect", "count": len(names), "packages": names[:3]}] if names else []


def _big_jump(old: str, new: str) -> bool:
    """Whether the major version changes, or the minor one before 1.0."""
    a, b = _version_key(old), _version_key(new)
    if not a or not b:
        return False
    return a[1] != b[1] or (a[1] == 0 and a[2] != b[2])


def _command(name: str, target: str, declared_in: str) -> str:
    """How to upgrade with the tool that wrote the file; lock files are not edited by hand."""
    file = declared_in.rpartition("/")[2]
    if name.startswith("npm:"):
        package = f"{name.removeprefix('npm:')}@{target}"
        return {"yarn.lock": "yarn add ", "pnpm-lock.yaml": "pnpm add "}.get(file, "npm install ") + package
    tool = {"uv.lock": "uv add", "poetry.lock": "poetry add", "pdm.lock": "pdm add",
            "Pipfile.lock": "pipenv install"}.get(file)
    return f'{tool} "{name}>={target}"' if tool else f"{name}>={target}"
