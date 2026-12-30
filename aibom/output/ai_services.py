"""Lists the AI services a project depends on as components of its supply chain."""
from __future__ import annotations

import re

from aibom.scanner.llm_apis import LOCAL, UNKNOWN, SdkUse, country_of
from aibom.scanner.vendor_resolver import resolve_model_id

_TEST_FILE = re.compile(
    r"(?:^|/)(?:tests?|__tests__|e2e|specs?|__mocks__|mocks|fixtures)/"
    r"|(?:^|/)test_[^/]*$|[._-](?:test|spec|e2e)\.\w+$")


def add_ai_services(bom: dict, sdk_uses: list[SdkUse]) -> None:
    """Add one element per provider and model to *bom*, from its LLM API calls.

    Runs after the LGPD declaration is applied, so that dismissed fields do not count.
    """
    groups: dict[tuple[str, str | None], list[dict]] = {}
    for call in bom.get("llmApiCalls", []):
        groups.setdefault((call["provider"], call["model"]), []).append(call)

    services = [_from_calls(provider, model, calls) for (provider, model), calls in groups.items()]
    called = {provider for provider, _ in groups}
    imported: dict[str, list[SdkUse]] = {}
    for use in sdk_uses:
        # Tests name providers the project may never use, so an import there is not enough
        if use.provider not in called and not _TEST_FILE.search(use.file):
            imported.setdefault(use.provider, []).append(use)
    services += [_from_imports(provider, uses) for provider, uses in imported.items()]

    services.sort(key=lambda s: (s["provider"], s["model"] or ""))
    used: set[str] = set()
    for s in services:
        base = "SPDXRef-Service-" + re.sub(r"[^A-Za-z0-9.]+", "-", s["name"]).strip("-")
        spdx_id, n = base, 2
        while spdx_id in used:
            spdx_id, n = f"{base}-{n}", n + 1
        used.add(spdx_id)
        bom["elements"].append({"SPDXID": spdx_id, "type": "ai_service", **s})
    bom["summary"]["totalAiServices"] = len(services)
    bom["summary"]["aiSuppliers"] = sorted(
        {s["provider"] for s in services if not s["testOnly"]} - {LOCAL, UNKNOWN})


def _service(provider: str, model: str | None) -> dict:
    resolved = resolve_model_id(model) if model else None
    known = bool(resolved and resolved.resolved)
    return {
        "name": f"{provider}: {model}" if model else provider,
        "provider": provider,
        "providerCountry": country_of(provider),
        "hosted": provider != LOCAL,
        "model": model,
        "modelProvider": resolved.model_provider if known else None,
        # None: not enough in the code to tell
        "versionPinned": (not resolved.floating_alias) if known else None,
    }


def _from_calls(provider: str, model: str | None, calls: list[dict]) -> dict:
    contents = {c["content"] for c in calls}
    fields = {f["field"]: f for c in calls for f in c["personalFields"]}
    return _service(provider, model) | {
        "evidence": "call",
        "testOnly": all(_TEST_FILE.search(c["file"]) for c in calls),
        "detectedIn": list(dict.fromkeys(f"{c['file']}:{c['line']}" for c in calls)),
        "regions": sorted({c["region"] for c in calls if c["region"]}),
        "personalData": ("found" if "personal" in contents else
                         "undetermined" if "undetermined" in contents else "none found"),
        "personalFields": sorted(fields),
        "sensitiveData": any(f["sensitive"] for f in fields.values()),
    }


def _from_imports(provider: str, uses: list[SdkUse]) -> dict:
    return _service(provider, None) | {
        "evidence": "library or address: " + ", ".join(sorted({u.evidence for u in uses})[:3]),
        "detectedIn": sorted({u.file for u in uses}),
        "testOnly": False,
        "regions": [], "personalData": "undetermined", "personalFields": [], "sensitiveData": False,
    }
