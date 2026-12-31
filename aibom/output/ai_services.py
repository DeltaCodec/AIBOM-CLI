"""Lists the AI services a project depends on as components of its supply chain."""
from __future__ import annotations

import re

from aibom.scanner.ai_traces import TEST_FILE as _TEST_FILE
from aibom.scanner.llm_apis import LOCAL, UNKNOWN, SdkUse, country_of
from aibom.scanner.vendor_resolver import resolve_model_id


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

    _add_review(services, (bom.get("aiReview") or {}).get("flows", []))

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


def count_user_content_as_personal(bom: dict) -> None:
    """`user_input: personal`: what people send is personal data in this project, as in a clinic."""
    for c in bom.get("llmApiCalls", []):
        if c["content"] == "user_content":
            c["content"] = "personal"
            c["personalFields"] = [
                {"field": o["kind"], "category": "user_content", "label": "content sent by people",
                 "sensitive": False, "source": "", "seenAt": o["where"]} for o in c["userContent"]]


def _add_review(services: list[dict], flows: list[dict]) -> None:
    """Complete the services with the data a language model saw going to them."""
    for flow in flows:
        if not flow["supported"]:
            continue       # a person has to confirm it first
        if not any(s["provider"] == flow["provider"] and not s["testOnly"] for s in services):
            services.append(_service(flow["provider"], None) | {
                "evidence": "language model", "detectedIn": [flow["call"]], "testOnly": False,
                "regions": [], "personalData": "found", "personalFields": [], "sensitiveData": False})
        for s in services:
            if s["provider"] == flow["provider"] and not s["testOnly"]:
                s["personalData"] = "found"
                s["personalCategories"] = list(dict.fromkeys(s["personalCategories"] + flow["categories"]))
                s["sensitiveData"] = s["sensitiveData"] or flow["sensitive"]


def _service(provider: str, model: str | None) -> dict:
    resolved = resolve_model_id(model) if model else None
    known = bool(resolved and resolved.resolved)
    return {
        "name": f"{provider}: {model}" if model else provider,
        "provider": provider,
        "providerCountry": country_of(provider),
        "hosted": provider != LOCAL,
        "model": model,
        "personalCategories": [],     # seen by the language model of --ai-review
        "modelProvider": resolved.model_provider if known else None,
        # None: not enough in the code to tell
        "versionPinned": (not resolved.floating_alias) if known else None,
    }


def _from_calls(provider: str, model: str | None, calls: list[dict]) -> dict:
    contents = {c["content"] for c in calls}
    # A patient_id that only looks up a record is not sent: the call says so in its content
    fields = {f["field"]: f for c in calls if c["content"] == "personal" for f in c["personalFields"]}
    return _service(provider, model) | {
        "evidence": "call",
        "testOnly": all(_TEST_FILE.search(c["file"]) for c in calls),
        "detectedIn": list(dict.fromkeys(f"{c['file']}:{c['line']}" for c in calls)),
        "regions": sorted({c["region"] for c in calls if c["region"]}),
        "userContent": _origins(calls),
        "personalData": ("found" if "personal" in contents else
                         "possible" if "user_content" in contents else
                         "undetermined" if "undetermined" in contents else "none found"),
        "personalFields": sorted(fields),
        "sensitiveData": any(f["sensitive"] for f in fields.values()),
    }


def _origins(calls: list[dict]) -> list[dict]:
    """What people send to the service, by kind, with the best evidence of each."""
    best: dict[str, dict] = {}
    for o in (o for c in calls if not _TEST_FILE.search(c["file"]) for o in c.get("userContent", [])):
        if o["kind"] not in best or o["proven"] and not best[o["kind"]]["proven"]:
            best[o["kind"]] = o
    return sorted(best.values(), key=lambda o: (not o["proven"], o["kind"]))


def _from_imports(provider: str, uses: list[SdkUse]) -> dict:
    return _service(provider, None) | {
        "evidence": "library or address: " + ", ".join(sorted({u.evidence for u in uses})[:3]),
        "detectedIn": sorted({u.file for u in uses}),
        "testOnly": False,
        "regions": [], "personalData": "undetermined", "personalFields": [], "sensitiveData": False,
    }
