"""The result of a scan as one HTML file, which opens without a server and without the internet."""
from __future__ import annotations

import base64
import json
import re
from datetime import datetime
from pathlib import Path

from aibom.compliance.verdict import evaluate
from aibom.messages import lgpd_text, page, verdict_text
from aibom.report import describe, gaps, text
from aibom.scanner.ai_review import redact
from aibom.scanner.llm_apis import LOCAL, UNKNOWN
from aibom.scanner.origins import TEST_FILE

_HERE = Path(__file__).parent
_ASSETS = _HERE / "assets"
_SENT = ("personal", "user_content")
_MAX_FLOWS = 40
_SAFE_COMMAND = re.compile(r"[\w@./=<>+ :\"'-]+")
LANGS = ("pt", "en")

# (Portuguese, English), by what the model does; otherwise the name of the file is used
_GENERIC = {"route", "index", "main", "page", "handler", "init", "server", "layout", "app", "src", "api", "lib", "utils", "manifest"}
_BY_MODEL = (
    (r"dall-?e|imagen|flux|stable-diffusion|gpt-image|image-", ("Criação de imagem", "Image creation")),
    (r"whisper|transcri|nova-\d", ("Transcrição de áudio", "Audio transcription")),
    (r"tts|eleven", ("Voz gerada", "Generated speech")),
    (r"embed", ("Busca nos textos", "Text search")),
)
_COMPANY_OF = {"US": ("empresa dos Estados Unidos", "a US company"), "CN": ("empresa da China", "a Chinese company"),
               "FR": ("empresa da França", "a French company"), "CA": ("empresa do Canadá", "a Canadian company"),
               "BR": ("empresa do Brasil", "a Brazilian company"), "GB": ("empresa do Reino Unido", "a UK company")}
_COUNTRY = {"US": ("Estados Unidos", "United States"), "CN": ("China", "China"), "FR": ("França", "France"),
            "CA": ("Canadá", "Canada"), "BR": ("Brasil", "Brazil"), "GB": ("Reino Unido", "United Kingdom")}


def render(bom: dict, lang: str = "en", project: Path | None = None) -> str:
    """The page. *project* is where the code is, to show the lines of each path; without it, no code is included."""
    data = json.dumps(build(bom, lang, project), ensure_ascii=False, separators=(",", ":"))
    out = (_HERE / "template.html").read_text(encoding="utf-8").replace("%%SCRIPT%%", (_HERE / "panel.js").read_text(encoding="utf-8"))
    used = {p["name"] for p in json.loads(data)["providers"]}
    for name, value in {
        "FONT_TEXT": _font("schibsted-grotesk"), "FONT_CODE": _font("spline-sans-mono"),
        "BRANDS": json.dumps({k: v for k, v in _asset("brands").items() if k in used}), "FLAGS": json.dumps(_asset("flags")),
        "DATA": data,
    }.items():
        # Names of files and packages come from the project: nothing in them may end the script
        safe = value if name.startswith("FONT") else value.replace("<", "\\u003c").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
        out = out.replace(f"%%{name}%%", safe, 1)
    return out


def _font(name: str) -> str:
    return "data:font/woff2;base64," + base64.b64encode((_ASSETS / f"{name}.woff2").read_bytes()).decode()


def _asset(name: str) -> dict:
    return json.loads((_ASSETS / f"{name}.json").read_text(encoding="utf-8"))


def build(bom: dict, lang: str = "en", project: Path | None = None) -> dict:
    """What the page shows, in both languages."""
    providers, flows = _flows(bom, project)
    rows = {row.label: row.status for row in evaluate(bom).rows}
    name = bom.get("name", "").removeprefix("AI-BOM: ").removesuffix(" v0.0.0") or "—"
    return {
        "project": name, "created": bom.get("createdAt", "")[:16], "lang": lang, "providers": providers, "flows": flows[:_MAX_FLOWS],
        "more": max(0, len(flows) - _MAX_FLOWS), "userInput": bom.get("summary", {}).get("userInput", "review"),
        "health": bool(bom.get("summary", {}).get("aboutHealth")), "verdict": evaluate(bom).overall, "packages": _packages(bom),
        "flawsUnchecked": rows.get("Vulnerabilities") == "unverified", "incomplete": "unverified" in rows.values(),
        "text": {x: _text(bom, x, name, providers, flows) for x in LANGS},
    }


# ── who receives what ─────────────────────────────────────────────────────────

def _flows(bom: dict, project: Path | None) -> tuple[list[dict], list[dict]]:
    calls = [c for c in bom.get("llmApiCalls", []) if not TEST_FILE.search(c["file"])]
    services = [e for e in bom.get("elements", []) if e.get("type") == "ai_service" and not e.get("testOnly")]
    names = list(dict.fromkeys([*(c["provider"] for c in calls if c["content"] in _SENT), *(e["provider"] for e in services),
                                *(c["provider"] for c in calls)]))
    names.sort(key=lambda n: (n == LOCAL, n == UNKNOWN))
    known = {e["provider"]: e.get("providerCountry") for e in services} | {c["provider"]: c.get("providerCountry") for c in calls}
    providers = [{"name": n, "country": known.get(n), "local": n == LOCAL,
                  "label": [{LOCAL: "Modelo local", UNKNOWN: "Não identificado"}.get(n, n), {LOCAL: "Local model", UNKNOWN: "Unidentified"}.get(n, n)],
                  "place": list(_COUNTRY.get(known.get(n), ("", "")))} for n in names]
    flows = []
    for i, n in enumerate(names):
        mine = [c for c in calls if c["provider"] == n]
        sent = [c for c in mine if c["content"] in _SENT]
        for c in sent:
            origins = c.get("userContent", []) if c["content"] == "user_content" else []
            state = "personal" if c["content"] == "personal" else "proven" if any(o["proven"] for o in origins) else (
                "likely" if any(o.get("linked", True) for o in origins) else "unlinked")
            flows.append({
                "provider": i, "file": c["file"], "line": c["line"], "model": c.get("model") or "", "state": state,
                "kinds": list(dict.fromkeys(o["kind"] for o in origins)), "name": _flow_name(c),
                "fields": [f["field"] for f in c["personalFields"]][:6] if state == "personal" else [],
                "sensitive": any(f["sensitive"] for f in c["personalFields"]) if state == "personal" else False,
                "from": list(dict.fromkeys(o["where"] for o in origins if o["proven"] or state != "proven"))[:3],
            })
        if not sent:
            where = [f"{c['file']}:{c['line']}" for c in mine] or [w for e in services if e["provider"] == n for w in e.get("detectedIn", [])]
            if not where:
                continue
            fixed = bool(mine) and all(c["content"] == "fixed" for c in mine)
            file, _, line = where[0].rpartition(":")
            flows.append({"provider": i, "file": file or where[0], "line": int(line) if line.isdigit() and file else None,
                          "model": next((c["model"] for c in mine if c.get("model")), ""), "state": "fixed" if fixed else "unknown",
                          "kinds": [] if fixed else ["unknown"], "fields": [], "sensitive": False, "from": [], "places": len(where),
                          "name": _flow_name(mine[0]) if mine else ["Uso no projeto", "Use in the project"]})
    order = {"personal": 0, "proven": 1, "likely": 2, "unlinked": 3, "unknown": 4, "fixed": 5}
    flows.sort(key=lambda f: order[f["state"]])
    for f in flows[:_MAX_FLOWS]:
        f["code"] = _code(f, project, bom.get("createdAt", "")) if project else []
    return providers, flows


def _flow_name(call: dict) -> list[str]:
    model = (call.get("model") or "").lower()
    for pattern, names in _BY_MODEL:
        if model and re.search(pattern, model):
            return list(names)
    parts = [p for p in re.split(r"[/\\]", re.sub(r"\.\w+$", "", call["file"])) if p]
    stem = next((p for p in reversed(parts) if p.lower().strip("+_[]().") not in _GENERIC), None)
    if stem is None:
        return [Path(call["file"]).name] * 2
    words = re.sub(r"(?<=[a-z0-9])(?=[A-Z])|[_\-.]+", " ", stem).strip().lower().strip("+[]() ")
    return [words[:1].upper() + words[1:]] * 2


def _code(flow: dict, project: Path, created: str) -> list[dict]:
    """The lines where the content comes in and goes out, if the files are as they were in the scan."""
    marks: dict[str, dict[int, str]] = {}
    for where in flow["from"]:
        file, _, line = where.rpartition(":")
        if line.isdigit():
            marks.setdefault(file, {})[int(line)] = "in"
    if flow["line"]:
        marks.setdefault(flow["file"], {}).setdefault(flow["line"], "out")
    blocks = []
    root = project.resolve()
    for file, lines in marks.items():
        path = (root / file).resolve()
        try:
            if not path.is_relative_to(root) or not path.is_file() or path.suffix == ".ipynb" or path.stat().st_size > 1_000_000:
                continue
            if created and path.stat().st_mtime > datetime.fromisoformat(created.replace("Z", "+00:00")).timestamp() + 1:
                continue                 # changed since the scan: the numbers may point elsewhere
            source = redact(path.read_text(encoding="utf-8", errors="replace")).expandtabs(2).splitlines()
        except (OSError, ValueError):
            continue
        shown = sorted({n for line, kind in lines.items() for n in range(line - 1, line + (5 if kind == "out" else 2)) if 0 < n <= len(source)})
        if shown and max(lines) <= len(source):
            indent = min((len(source[n - 1]) - len(source[n - 1].lstrip()) for n in shown if source[n - 1].strip()), default=0)
            blocks.append({"file": file, "lines": [[n, source[n - 1][indent:][:160], lines.get(n, "")] for n in shown]})
    return blocks


# ── texts ─────────────────────────────────────────────────────────────────────

def _text(bom: dict, lang: str, name: str, providers: list[dict], flows: list[dict]) -> dict:
    pt = lang == "pt"
    actions = []
    for a in bom.get("firstActions", []):
        item = describe(a, lang)
        lines = [x.strip() for x in item.how.split("\n") if x.strip()]
        command = a.get("command") or ""
        if command and lines:
            lines = [re.sub(r"^\((.*)\)$", r"\1", lines[0].removeprefix(command).strip()), *lines[1:]]
        flow = next((i for i, f in enumerate(flows) if f"{f['file']}:{f['line']}" == a.get("where")), None)
        if flow is None and a["kind"] in ("user_content", "personal_sent"):
            wanted = a.get("providers") or [a.get("provider")]
            flow = next((i for i, f in enumerate(flows) if providers[f["provider"]]["name"] in wanted), None)
        actions.append({
            "id": re.sub(r"\W+", "-", describe(a, "en").title.lower())[:60], "level": item.level, "when": text(item.level, lang), "title": item.title,
            "why": item.why, "notes": [x for x in lines if x], "command": command if _SAFE_COMMAND.fullmatch(command) else "",
            "flow": flow if flow is not None and flow < _MAX_FLOWS else None, "packages": a["kind"] == "indirect"})
    kinds = {e.get("type") for e in bom.get("elements", [])}
    empty = {x for x, kind in (("Models", "ai_model"), ("Datasets", "dataset")) if kind not in kinds}
    lgpd = bom.get("lgpd") or {}
    status = {"contradiction": "Contradiction", "confirm": "To confirm", "pending": "Pending"}
    models = [m for m in bom.get("elements", []) if m.get("type") == "ai_model" and not m.get("isTrainingScript")]
    integrity = {True: "TAMPERED", False: "OK"}
    return {
        "headline": _headline(name, providers, flows, pt), "verdict": text(evaluate(bom).overall, lang).capitalize(), "actions": actions,
        "gaps": gaps(bom, lang), "checks": [[row.status, page(row.label, lang), verdict_text(row.text, lang)]
                                             for row in evaluate(bom).rows if row.label not in empty],
        "declared": bool(lgpd), "lgpd": [[f["status"], page(status[f["status"]], lang), f["treatment"] or "", lgpd_text(f["message"], lang),
                                           f["article"], "; ".join(f["evidence"][:4])] for f in lgpd.get("findings", [])],
        "files": [[f["path"], ", ".join(c["column"] for c in f["personalColumns"][:8]), any(c["sensitive"] for c in f["personalColumns"]),
                   f.get("trackedByGit") is True] for f in bom.get("personalData", []) if f["personalColumns"]],
        "flags": [[f.get("dataset", "—"), f.get("regulation", "GDPR"), page(f.get("riskLevel", "UNKNOWN"), lang)
                   if f.get("riskLevel") in ("HIGH", "MEDIUM", "LOW") else "—"] for f in bom.get("gdprFlags", [])],
        "models": [[m.get("name", "—"), page(integrity.get(m.get("tamperDetected"), "NOT VERIFIED"), lang), m.get("tamperDetected") is True]
                   for m in models],
    }


def _headline(name: str, providers: list[dict], flows: list[dict], pt: bool) -> list[list]:
    """[[text, marked]]: what the project does with people's content, in one sentence."""
    i = 0 if pt else 1
    outside = [f for f in flows if not providers[f["provider"]]["local"]]
    sent = [f for f in outside if f["state"] in ("personal", "proven", "likely")]
    together = [f for f in outside if f["state"] == "unlinked"]

    def companies(some: list[dict]) -> list[list]:
        found = list(dict.fromkeys(f["provider"] for f in some))
        if len(found) > 3:
            return [[f"{len(found)} empresas de IA" if pt else f"{len(found)} AI companies", True]]
        out: list[list] = []
        for n, p in enumerate(found):
            if n:
                out.append([(" e " if pt else " and ") if n == len(found) - 1 else ", ", False])
            if providers[p]["name"] == UNKNOWN:
                out.append(["uma empresa de IA que não identifiquei" if pt else "an AI company that was not identified", True])
            else:
                out += [["o " if providers[p]["name"] == "Google" else "a ", False]] if pt else []
                out.append([re.sub(r" \(.*\)", "", providers[p]["name"]), True])
        only = providers[found[0]]["country"] if len(found) == 1 else None
        return out + ([[", " + _COMPANY_OF[only][i], False]] if only in _COMPANY_OF else [])

    def content(some: list[dict]) -> list[list]:
        kinds = list(dict.fromkeys(k for f in some for k in f["kinds"]))
        fields = list(dict.fromkeys(x for f in some for x in f["fields"]))[:3]
        words = {"typed": (["o que as pessoas ", "digitam"], ["what people ", "type"]), "message": (["as ", "mensagens"], ["the ", "messages"]),
                 "file": (["os ", "arquivos"], ["the ", "files"]), "voice": (["a ", "voz"], ["the ", "voice"]),
                 "page": (["o conteúdo da ", "página aberta"], ["the ", "open page"])}
        parts = [[[words[k][i][0], False], [words[k][i][1], True]] for k in kinds if k in words] + [[[f, True]] for f in fields]
        out: list[list] = []
        for n, p in enumerate(parts[:4]):
            if n:
                out.append([(" e " if pt else " and ") if n == len(parts[:4]) - 1 else ", ", False])
            out += p
        return out

    start = [[("O " if pt else "") + name, False]]
    if sent:
        sure = any(f["state"] != "likely" for f in sent)
        sent = [f for f in sent if f["state"] != "likely"] if sure else sent
        verb = (" envia " if pt else " sends ") if sure else (" provavelmente envia " if pt else " probably sends ")
        return [*start, [verb, False], *content(sent), [" para " if pt else " to ", False], *companies(sent), [".", False]]
    if together:
        return [*start, [" recebe " if pt else " receives ", False], *content(together), [" e usa " if pt else " and uses ", False], *companies(together),
                [". Não vi se uma coisa vai para a outra." if pt else ". Whether one goes to the other was not seen.", False]]
    unknown = [f for f in outside if f["state"] == "unknown"]
    if unknown:
        return [*start, [" usa " if pt else " uses ", False], *companies(unknown),
                [". Não sei que dados são enviados." if pt else ". What data is sent is unknown.", False]]
    if outside:
        return [*start, [" usa " if pt else " uses ", False], *companies(outside),
                [". Não vi dado pessoal nas chamadas." if pt else ". No personal data was seen in the calls.", False]]
    if flows:
        return [*start, [" usa um " if pt else " uses a ", False], ["modelo local" if pt else "local model", True],
                [". Os dados não saem para um fornecedor." if pt else ". The data does not go to a provider.", False]]
    return [["Não há sinal de uso de IA no código do " if pt else "There is no sign of AI use in the code of ", False], [name, True], [".", False]]


def _packages(bom: dict) -> list[list]:
    """[name, version, [critical, high, medium, low], license, needs review]"""
    flaws: dict[tuple[str, str], list[int]] = {}
    for key, found in bom.get("cvesByPackage", {}).items():
        name, _, version = key.partition("==")
        count = flaws.setdefault((name, version), [0, 0, 0, 0])
        for f in found:
            count[{"CRITICAL": 0, "HIGH": 1, "MODERATE": 2, "MEDIUM": 2}.get(str(f.get("severity") or "").upper(), 3)] += 1
    out = [[e.get("name", "—").removeprefix("npm:"), e.get("versionInfo") or "", flaws.get((e.get("name", ""), e.get("versionInfo") or ""), [0] * 4),
            e.get("licenseConcluded") or "", e.get("complianceStatus") == "non-compliant"]
           for e in bom.get("elements", []) if e.get("SPDXID", "").startswith("SPDXRef-Dep-")]
    return sorted(out, key=lambda p: (-sum(p[2]), not p[4], p[0].lower()))


__all__ = ["LANGS", "build", "render"]
