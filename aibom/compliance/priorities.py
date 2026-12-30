"""Decides what comes first: how urgent each vulnerability is, and a short list of actions."""
from __future__ import annotations

from .cve import _version_key

ACT = "act"            # serious, fixable now, in a package the project chose and ships
REVIEW = "review"      # a person has to look: no fix, brought in by another package, moderate
RECORD = "record"      # development tools and low severity

_SERIOUS = ("CRITICAL", "HIGH")
MAX_ACTIONS = 5


def cve_priority(severity: str, suggestion: str, direct: bool, dev: bool) -> str:
    if dev or severity == "LOW":
        return RECORD
    if severity in _SERIOUS and direct and suggestion.startswith("Upgrade to"):
        return ACT
    return REVIEW


def priority_of(cve: dict) -> str:
    """Priority of a vulnerability in a BOM; those written before priorities existed say nothing
    about the package, so it is taken as chosen and shipped."""
    return cve.get("priority") or cve_priority(
        cve.get("severity", "UNKNOWN"), cve.get("suggestion", ""), direct=True, dev=False)


def first_actions(bom: dict) -> list[dict]:
    """The few things to do first, most urgent first: {level, title, detail, how}."""
    actions = _models(bom) + _lgpd(bom) + _upgrades(bom) + _personal_data(bom) + _unpatched(bom)
    actions.sort(key=lambda a: a["level"] != ACT)      # stable: keeps the order above
    return actions[:MAX_ACTIONS]


def _action(level: str, title: str, detail: str, how: str) -> dict:
    return {"level": level, "title": title, "detail": detail, "how": how}


def _models(bom: dict) -> list[dict]:
    out = []
    for e in bom.get("elements", []):
        if e.get("type") != "ai_model":
            continue
        inspection = e.get("inspection") or {}
        if inspection.get("pickleSafe") == "unsafe":
            out.append(_action(
                ACT, f"Do not load {e['name']}",
                "the file can run code when opened: " + ", ".join(inspection["pickleThreats"][:3]),
                f"remove {e.get('filePath') or e['name']}, or get it in safetensors format"))
        if e.get("tamperDetected"):
            out.append(_action(ACT, f"Do not use {e['name']}", "its content does not match the expected hash",
                               "download it again from the source and compare"))
    return out


def _lgpd(bom: dict) -> list[dict]:
    return [_action(ACT, f"LGPD: {f['treatment'] or 'declaração'}", f"{f['message']} ({f['article']})",
                    "fix the project or the lgpd section of aibom.yaml")
            for f in (bom.get("lgpd") or {}).get("findings", []) if f["status"] == "contradiction"]


def _upgrades(bom: dict) -> list[dict]:
    """One action per package, to the version that fixes everything urgent in it."""
    where = {(e["name"], e.get("versionInfo")): e.get("declaredIn") or []
             for e in bom.get("elements", []) if e.get("SPDXID", "").startswith("SPDXRef-Dep-")}
    found = []
    for pinned, cves in bom.get("cvesByPackage", {}).items():
        urgent = [c for c in cves if priority_of(c) == ACT]
        if not urgent:
            continue
        name, _, version = pinned.rpartition("==")
        targets = [c["suggestion"].removeprefix("Upgrade to ") for c in urgent]
        target = max(targets, key=lambda v: _version_key(v) or ())
        critical = sum(c["severity"] == "CRITICAL" for c in urgent)
        package = name.removeprefix("npm:")
        flaws = f"{len(urgent)} serious known flaw{'s' if len(urgent) > 1 else ''}"
        files = ", ".join(where.get((name, version), [])[:2])
        found.append((critical, len(urgent), _action(
            ACT, f"Upgrade {package} from {version} to {target}",
            flaws + (f", {critical} critical" if critical else "")
            + (". A big version jump: the code may need changes" if _big_jump(version, target) else ""),
            _command(name, target, where.get((name, version), [""])[0]) + (f"  in {files}" if files else ""))))
    found.sort(key=lambda f: (-f[0], -f[1], f[2]["title"]))
    return [action for *_, action in found]


def _command(name: str, target: str, declared_in: str) -> str:
    """How to upgrade with the tool that wrote the file; lock files are not edited by hand."""
    file = declared_in.rpartition("/")[2]
    if name.startswith("npm:"):
        package = f"{name.removeprefix('npm:')}@{target}"
        return {"yarn.lock": "yarn add ", "pnpm-lock.yaml": "pnpm add "}.get(file, "npm install ") + package
    tool = {"uv.lock": "uv add", "poetry.lock": "poetry add", "pdm.lock": "pdm add",
            "Pipfile.lock": "pipenv install"}.get(file)
    return f'{tool} "{name}>={target}"' if tool else f"{name}>={target}"


def _big_jump(old: str, new: str) -> bool:
    """Whether the major version changes, or the minor one before 1.0."""
    a, b = _version_key(old), _version_key(new)
    if not a or not b:
        return False
    return a[1] != b[1] or (a[1] == 0 and a[2] != b[2])


def _personal_data(bom: dict) -> list[dict]:
    out = []
    sent: dict[str, dict] = {}
    for c in bom.get("llmApiCalls", []):
        if c["content"] == "personal" and c["provider"] != "local model" and not c.get("declaredBy"):
            entry = sent.setdefault(c["provider"], {"fields": {}, "where": f"{c['file']}:{c['line']}"})
            entry["fields"].update({f["field"]: f["sensitive"] for f in c["personalFields"]})
    for provider, entry in sorted(sent.items(), key=lambda s: -sum(s[1]["fields"].values())):
        fields = sorted(entry["fields"], key=lambda f: not entry["fields"][f])
        out.append(_action(REVIEW, f"Check the personal data sent to {provider}", ", ".join(fields[:4]),
                           f"see {entry['where']}; remove what is not needed, or declare it"))
    in_git = [f["path"] for f in bom.get("personalData", []) if f["personalColumns"]
              and f.get("trackedByGit") and not f.get("declaredBy")]
    if in_git:
        out.append(_action(REVIEW, "Check personal data committed to git",
                           ", ".join(in_git[:2]) + (f" and {len(in_git) - 2} more" if len(in_git) > 2 else ""),
                           "if it is about real people, remove it from the repository and its history"))
    return out


def _unpatched(bom: dict) -> list[dict]:
    names = sorted({pinned for pinned, cves in bom.get("cvesByPackage", {}).items() for c in cves
                    if priority_of(c) == REVIEW and c.get("severity") in _SERIOUS})
    if not names:
        return []
    return [_action(REVIEW, f"Review {len(names)} package{'s' if len(names) > 1 else ''} with serious flaws "
                            "that are not a direct upgrade",
                    ", ".join(names[:3]) + (", ..." if len(names) > 3 else ""),
                    "they have no confirmed fix, or another package brings them in: upgrade that one")]
