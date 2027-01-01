"""The result of a scan as one HTML file, which opens without a server and without the internet."""
from __future__ import annotations

import base64
import json
import re
from datetime import date, datetime
from pathlib import Path

from aibom import pieces
from aibom.compliance.lgpd.catalog import country_name
from aibom.compliance.verdict import evaluate
from aibom.messages import lgpd_text, page, verdict_text
from aibom.report import advisory, describe, flaws_by_package, gaps, text
from aibom.scanner import family
from aibom.scanner.ai_review import redact
from aibom.scanner.llm_apis import LOCAL, UNKNOWN, country_of
from aibom.scanner.origins import TEST_FILE
from aibom.scanner.published_places import PUBLISHED
from aibom.scanner.vendor_resolver import resolve_model_id

_HERE = Path(__file__).parent
_ASSETS = _HERE / "assets"
_SENT = ("personal", "user_content")
_MAX_FLOWS = 40
_MAX_MODELS = 200
SAFE_COMMAND = re.compile(r"[\w@./=<>+ :\"'-]+")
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


# Data that a name in the code stands for, in plain words
_DATA = {
    "health": ("dados de saúde", "health data"), "biometric": ("dados biométricos", "biometric data"), "race": ("raça ou etnia", "race or ethnicity"),
    "religion": ("religião", "religion"), "politics": ("opinião política", "political opinion"), "sex_life": ("vida sexual", "sex life"),
    "document": ("número de documento", "id number"), "person_document": ("currículo ou documento pessoal", "a résumé or personal document"),
    "name": ("nome", "name"), "contact": ("dados de contato", "contact details"), "address": ("endereço ou localização", "address or location"),
    "birth": ("idade", "age"), "online_id": ("identificador da pessoa", "an online identifier"),
    "financial": ("dados financeiros", "financial data"), "employment": ("dados de trabalho ou estudo", "work or education"),
    "demographic": ("dados demográficos", "demographic data"),
}
# Scripts and samples come after the product itself
_INTERNAL = re.compile(r"(?i)(?:^|/)(?:scripts?|examples?|samples?|docs?|bench(?:marks?)?|notebooks?|handouts?|\w+_handout|playground)/|\.ipynb$|(?:^|/)(?:test_|teste_)")


def render(bom: dict, lang: str = "en", project: Path | None = None) -> str:
    """The page. *project* is where the code is, to show the lines of each path; without it, no code is included."""
    data = json.dumps(build(bom, lang, project), ensure_ascii=False, separators=(",", ":"))
    out = (_HERE / "template.html").read_text(encoding="utf-8").replace("%%SCRIPT%%", (_HERE / "panel.js").read_text(encoding="utf-8"))
    shown = json.loads(data)
    used = {p["name"] for p in shown["providers"]} | {m["training"]["maker"]["name"] for m in shown["models"] if m["training"]}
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
        "models": _models(bom, providers), "more": max(0, len(flows) - _MAX_FLOWS), "calls": sum(len(f["at"]) for f in flows), "userInput": bom.get("summary", {}).get("userInput", "review"),
        "answered": any(f["category"] == "user_content" for c in bom.get("llmApiCalls", []) for f in c["personalFields"]),
        "health": bool(bom.get("summary", {}).get("aboutHealth")), "verdict": evaluate(bom).overall, "packages": _packages(bom),
        "flawsUnchecked": rows.get("Vulnerabilities") == "unverified", "incomplete": "unverified" in rows.values(),
        "text": {x: _text(bom, x, name, providers, flows) for x in LANGS},
    }


# ── who receives what ─────────────────────────────────────────────────────────

def _flows(bom: dict, project: Path | None) -> tuple[list[dict], list[dict]]:
    # The only company of the project stands in for the one that a call does not name, and then the path is never certain
    calls = [c | {"provider": c["likelyProvider"], "guessed": True} if c.get("likelyProvider") not in (None, LOCAL) else c
             for c in bom.get("llmApiCalls", []) if not TEST_FILE.search(c["file"])]
    services = [e for e in bom.get("elements", []) if e.get("type") == "ai_service" and not e.get("testOnly")]
    if any(c.get("guessed") for c in calls):
        services = [e for e in services if e["provider"] != UNKNOWN]      # it is the same one
    names = list(dict.fromkeys([*(c["provider"] for c in calls if c["content"] in _SENT), *(e["provider"] for e in services),
                                *(c["provider"] for c in calls)]))
    names.sort(key=lambda n: (n == LOCAL, n == UNKNOWN))
    known = {e["provider"]: e.get("providerCountry") for e in services} | {c["provider"]: c.get("providerCountry") for c in calls if not c.get("guessed")}
    providers = [{"name": n, "country": known.get(n), "local": n == LOCAL,
                  "label": [{LOCAL: "Modelo local", UNKNOWN: "Não identificado"}.get(n, n), {LOCAL: "Local model", UNKNOWN: "Unidentified"}.get(n, n)],
                  "place": list(_COUNTRY.get(known.get(n), ("", ""))), "published": _published(n)} for n in names]
    flows = []
    for i, n in enumerate(names):
        mine = [c for c in calls if c["provider"] == n]
        merged: dict[tuple, dict] = {}
        for c in mine:
            if c["content"] in _SENT:
                f = _sent(c, i)
                same = merged.setdefault((f["file"], f["state"] in ("personal", "proven"), f["state"] == "unlinked"), f)
                if same is not f:
                    _merge(same, f)
        flows += merged.values()
        if not merged:
            where = [f"{c['file']}:{c['line']}" for c in mine] + [w for e in services if e["provider"] == n for w in e.get("detectedIn", [])]
            where = sorted(dict.fromkeys(where), key=lambda w: bool(_INTERNAL.search(w)))       # the product before its scripts
            if not where:
                continue
            fixed = bool(mine) and all(c["content"] == "fixed" for c in mine)
            file, _, line = where[0].rpartition(":")
            file, line = (file, int(line)) if file and line.isdigit() else (where[0], None)
            here = [w for w in where if w == file or w.startswith(file + ":")]
            flows.append({"provider": i, "file": file, "line": line, "at": here, "models": [c["model"] for c in mine if c.get("model")][:1],
                          "regions": [[c["region"], *_place(c.get("regionCountry"))] for c in mine if c.get("region")][:1],
                          "state": "fixed" if fixed else "unknown", "kinds": [] if fixed else ["unknown"], "fields": [], "sensitive": False,
                          "from": [], "name": _flow_name(mine[0]) if mine else ["Uso no projeto", "Use in the project"]})
    order = {"personal": 0, "proven": 0, "likely": 1, "unlinked": 2, "unknown": 3, "fixed": 4}
    for f in flows:
        f["internal"] = bool(_INTERNAL.search(f["file"]))
    flows.sort(key=lambda f: (f["internal"], order[f["state"]]))
    for f in flows[:_MAX_FLOWS]:
        f["code"] = _code(f, project, bom.get("createdAt", "")) if project else []
    return providers, flows


def _sent(c: dict, provider: int) -> dict:
    """One call that sends something, as a path of the page."""
    origins = c.get("userContent", [])
    # With `user_input: personal` the content itself counts as personal, and there is no field to name
    named = [f for f in c["personalFields"] if f["category"] != "user_content"]
    personal = c["content"] == "personal" and bool(named or not origins)
    state = "personal" if personal else "proven" if any(o["proven"] for o in origins) else (
        "likely" if any(o.get("linked", True) for o in origins) else "unlinked")
    if state in ("personal", "proven"):
        origins = [o for o in origins if o["proven"]]
        state = "likely" if c.get("guessed") else state
    return {
        "provider": provider, "file": c["file"], "line": c["line"], "at": [f"{c['file']}:{c['line']}"], "models": [c["model"]] if c.get("model") else [],
        "regions": [[c["region"], *_place(c.get("regionCountry"))]] if c.get("region") else [], "state": state, "kinds": list(dict.fromkeys(o["kind"] for o in origins)), "name": _flow_name(c),
        "fields": [[f["field"], *_DATA.get(f["category"], (f["label"], f["label"]))] for f in named] if personal else [],
        "sensitive": personal and any(f["sensitive"] for f in named), "from": list(dict.fromkeys(o["where"] for o in origins)),
    }


_ENGLISH = {"IE": "Ireland", "DE": "Germany", "NL": "Netherlands", "BE": "Belgium", "IT": "Italy", "ES": "Spain", "SE": "Sweden", "FI": "Finland",
            "PL": "Poland", "CH": "Switzerland", "JP": "Japan", "KR": "South Korea", "SG": "Singapore", "IN": "India", "AU": "Australia", "CL": "Chile", "MX": "Mexico"}


def _published(provider: str) -> dict | None:
    """What the company itself publishes about the place, with the page and the day it was read."""
    p = PUBLISHED.get(provider)
    return None if p is None else {
        "kind": p.kind_on(date.today()), "in": list(_place(p.processed)), "stored": list(_place(p.stored)) if p.stored else None,
        "note": list(p.note), "url": p.url, "read": [f"{p.read[8:]}/{p.read[5:7]}/{p.read[:4]}", p.read], "old": (date.today() - date.fromisoformat(p.read)).days > 180}


def _place(code: str | None) -> tuple[str, str]:
    if code == "global":
        return "vários países", "several countries"
    return ("União Europeia", "European Union") if code == "EU" else _COUNTRY.get(code or "", (country_name(code or ""), _ENGLISH.get(code or "", code or "")))


def _merge(kept: dict, other: dict) -> None:
    """Calls of the same file to the same company are one path."""
    for key in ("at", "models", "regions", "kinds", "fields", "from"):
        kept[key] += [x for x in other[key] if x not in kept[key]]
    kept["sensitive"] |= other["sensitive"]
    if other["state"] == "personal":
        kept["state"] = "personal"
    if other["name"] != kept["name"]:
        kept["name"] = _flow_name({"file": kept["file"]})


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
    for where in flow["from"][:3]:
        file, _, line = where.rpartition(":")
        if line.isdigit():
            marks.setdefault(file, {})[int(line)] = "in"
    for where in flow["at"][:3] if flow["line"] else ():
        marks.setdefault(flow["file"], {}).setdefault(int(where.rpartition(":")[2]), "out")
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
        flow = next((i for i, f in enumerate(flows) if a.get("where") in f["at"]), None)
        if flow is None and a["kind"] in ("user_content", "personal_sent"):
            wanted = a.get("providers") or [a.get("provider")]
            flow = next((i for i, f in enumerate(flows) if providers[f["provider"]]["name"] in wanted), None)
        actions.append({
            "id": re.sub(r"\W+", "-", describe(a, "en").title.lower())[:60], "level": item.level, "when": text(item.level, lang), "title": item.title,
            "why": item.why, "notes": [x for x in lines if x], "command": command if SAFE_COMMAND.fullmatch(command) else "",
            "flow": flow if flow is not None and flow < _MAX_FLOWS else None, "packages": a["kind"] == "indirect"})
    kinds = {e.get("type") for e in bom.get("elements", [])}
    empty = {x for x, kind in (("Models", "ai_model"), ("Datasets", "dataset")) if kind not in kinds}
    lgpd = bom.get("lgpd") or {}
    status = {"contradiction": "Contradiction", "confirm": "To confirm", "pending": "Pending"}
    models = [m for m in bom.get("elements", []) if m.get("type") == "ai_model" and not m.get("isTrainingScript")]
    integrity = {True: "TAMPERED", False: "OK"}
    return {
        "headline": _headline(name, providers, flows, pt, bom.get("aiNotAnalyzed", []), _offered(bom)), "also": _also(providers, flows, pt), "verdict": text(evaluate(bom).overall, lang).capitalize(), "actions": actions,
        "gaps": gaps(bom, lang), "checks": [[row.status, page(row.label, lang), verdict_text(row.text, lang)]
                                             for row in evaluate(bom).rows if row.label not in empty],
        "pieces": pieces.groups(bom, lang), "declared": bool(lgpd), "lgpd": [[f["status"], page(status[f["status"]], lang), f["treatment"] or "", lgpd_text(f["message"], lang),
                                           f["article"], "; ".join(f["evidence"][:4])] for f in lgpd.get("findings", [])],
        "files": [[f["path"], ", ".join(c["column"] for c in f["personalColumns"][:8]), any(c["sensitive"] for c in f["personalColumns"]),
                   f.get("trackedByGit") is True] for f in bom.get("personalData", []) if f["personalColumns"]],
        "flags": [[f.get("dataset", "—"), f.get("regulation", "GDPR"), page(f.get("riskLevel", "UNKNOWN"), lang)
                   if f.get("riskLevel") in ("HIGH", "MEDIUM", "LOW") else "—"] for f in bom.get("gdprFlags", [])],
        # Files of models, with their integrity. The ones known by name are in the AI tab
        "models": [[m.get("name", "—"), page(integrity.get(m.get("tamperDetected"), "NOT VERIFIED"), lang), m.get("tamperDetected") is True]
                   for m in models if not m.get("usage")],
    }


def _outside(providers: list[dict], flows: list[dict]) -> list[dict]:
    """The paths that leave for a company. Scripts and samples count only when there is nothing else."""
    outside = [f for f in flows if not providers[f["provider"]]["local"]]
    return [f for f in outside if not f["internal"]] or outside


def _joined(parts: list[list[list]], pt: bool) -> list[list]:
    out: list[list] = []
    for n, part in enumerate(parts):
        if n:
            out.append([(" e " if pt else " and ") if n == len(parts) - 1 else ", ", False])
        out += part
    return out


def _companies(providers: list[dict], found: list[int], pt: bool) -> list[list]:
    """The companies of *found*, by name up to three."""
    if len(found) > 3:
        return [[f"{len(found)} empresas de IA" if pt else f"{len(found)} AI companies", True]]
    parts = []
    for p in sorted(found, key=lambda p: providers[p]["name"] == UNKNOWN):
        name = providers[p]["name"]
        if name == UNKNOWN:
            parts.append([["uma IA que não identifiquei" if pt else "an AI that was not identified", True]])
        else:
            article = [["o " if name == "Google" else "a ", False]] if pt else []
            parts.append([*article, [re.sub(r" \(.*\)", "", name), True]])
    return _joined(parts, pt)


def _content(flows: list[dict], pt: bool) -> list[list]:
    """What is sent: the kinds of content, and then the personal data that was seen in it."""
    kinds = {k for f in flows for k in f["kinds"]}
    words = [(("typed", "message"), ["o que as pessoas ", "escrevem"], ["what people ", "write"]) if {"typed", "message"} <= kinds else
             (("typed",), ["o que as pessoas ", "digitam"], ["what people ", "type"]) if "typed" in kinds else
             (("message",), ["as ", "mensagens"], ["the ", "messages"]),
             (("file",), ["os ", "arquivos"], ["the ", "files"]), (("voice",), ["a ", "voz"], ["the ", "voice"]),
             (("page",), ["o conteúdo da ", "página aberta"], ["the ", "open page"])]
    parts = [[[w[0], False], [w[1], True]] for some, *both in words if set(some) & kinds for w in [both[not pt]]]
    data = [[[d, True]] for d in list(dict.fromkeys(x[1 if pt else 2] for f in flows for x in f["fields"]))[:3]]
    if parts and data:
        return [*_joined(parts, pt), [", incluindo " if pt else ", including ", False], *_joined(data, pt), [",", False]]
    return _joined(parts or data, pt)


def _by(flows: list[dict]) -> list[int]:
    return list(dict.fromkeys(f["provider"] for f in flows))


def _options(providers: list[dict], flows: list[dict], some: list[dict]) -> list[int]:
    """The companies to choose from, when what is sent goes to one that the code does not name."""
    if any(providers[f["provider"]]["name"] != UNKNOWN for f in some):
        return []
    found = [p for p in _by(flows) if providers[p]["name"] != UNKNOWN and not providers[p]["local"]]
    return found if len(found) > 1 else []


def _one_of(providers: list[dict], found: list[int], pt: bool) -> list[list]:
    names = [re.sub(r" \(.*\)", "", providers[p]["name"]) for p in found]
    more = len(names) - 3
    parts = [[[n, True]] for n in names[:3]] + ([[[f"mais {more}" if pt else f"{more} more", True]]] if more > 0 else [])
    out = _joined(parts, pt)
    if len(parts) > 1 and more <= 0:
        out[-2] = [" ou " if pt else " or ", False]
    return [["uma IA que depende da configuração: " if pt else "an AI that depends on the settings: ", False], *out]


# Who is behind the best known accounts of Hugging Face, for the logo and the flag
_MAKERS = {"huggingfacetb": "Hugging Face", "huggingfacem4": "Hugging Face", "qwen": "Alibaba (Qwen)", "google": "Google", "openai": "OpenAI", "mistralai": "Mistral AI", "deepseek-ai": "DeepSeek",
           "nvidia": "NVIDIA", "microsoft": "Microsoft (Azure OpenAI)", "coherelabs": "Cohere", "stabilityai": "Stability AI", "moonshotai": "Moonshot AI", "zai-org": "Zhipu AI",
           "minimaxai": "MiniMax", "xai-org": "xAI", "tencent": "Tencent (Hunyuan)", "baidu": "Baidu (Qianfan)", "bytedance": "ByteDance (Doubao)", "amazon": "AWS (Bedrock)"}


def _maker(model: str) -> dict:
    name = _MAKERS.get(model.partition("/")[0].lower(), "")
    code = country_of(name) if name else None
    return {"name": name or model.partition("/")[0], "country": code, "place": list(_COUNTRY.get(code or "", ("", "")))}


def _training(model: dict) -> dict | None:
    """What a model of Hugging Face and those it was made from say of their training, from the oldest to the one of the project."""
    line = model.get("trainingLine")
    if not isinstance(line, dict) or not line.get("models"):
        return None
    members, rows, seen = {m["model"]: m for m in line["models"]}, [], set()

    def add(name: str, side: bool) -> None:
        if name in seen or name not in members:
            return
        seen.add(name)
        m = members[name]
        for i, origin in enumerate(m.get("madeFrom") or {}):
            add(origin, side or i > 0)                         # the first origin goes on with the line, the others join it here
        url = str(m.get("summary") or "")
        rows.append({"model": name, "side": side, "state": m["state"], "datasets": [str(d) for d in (*m.get("datasets", []), *m.get("citedInText", []))], "copy": bool(m.get("copy")),
                     "summary": url if url.startswith(("https://", "http://")) else ""})
    add(line["models"][0]["model"], False)
    texts = [family.brief(line, "pt"), family.brief(line, "en")]
    return {"text": [t[0] for t in texts], "title": [t[1] for t in texts], "rows": rows, "maker": _maker(line["models"][0]["model"])}


def _models(bom: dict, providers: list[dict]) -> list[dict]:
    """Each model of the project and the company that runs it, when the code shows which one."""
    places = {p["name"]: i for i, p in enumerate(providers)}
    called = {c["model"]: c["provider"] for c in bom.get("llmApiCalls", []) if c.get("model") and c["provider"] != UNKNOWN}
    out = []
    for m in bom.get("elements", []):
        if m.get("type") != "ai_model" or m.get("isTrainingScript"):
            continue
        name = m.get("name", "—")
        by_name = resolve_model_id(name).model_provider          # "gpt-4o" is of OpenAI: true only if the project uses OpenAI
        company = called.get(name) or (by_name if by_name in places and "/" not in name else LOCAL if m.get("modelSource") == "ollama" else None)
        out.append({"name": name, "used": m.get("usage") != "option", "at": m.get("writtenAt") or m.get("filePath", ""), "usedAt": m.get("usedAt", ""),
                    "provider": places.get(company), "source": "hub" if m.get("modelSource") == "huggingface" else "local" if company == LOCAL else "", "training": _training(m),
                    "license": "" if m.get("licenseConcluded") in (None, "NOASSERTION", "UNKNOWN") else str(m["licenseConcluded"])[:60]})
    return sorted(out, key=lambda m: not m["used"])[:_MAX_MODELS]


def sentence(bom: dict, name: str, lang: str) -> tuple[list[list], list[list], str]:
    """The headline of the page and what it leaves out, for the terminal: [[text, marked]].
    The last one is "sends", "unknown" or "nothing"."""
    providers, flows = _flows(bom, None)
    headline, also = _headline(name, providers, flows, lang == "pt", bom.get("aiNotAnalyzed", []), _offered(bom)), _also(providers, flows, lang == "pt")
    told = any(word in words for words, _ in headline for word in ("saúde", "health"))
    if not told and bom.get("summary", {}).get("aboutHealth") and any(f["state"] in ("personal", "proven", "likely", "unlinked") for f in _outside(providers, flows)):
        also = [["Pode ter dado de saúde. " if lang == "pt" else "It may hold health data. ", False], *also]
    states = {f["state"] for f in _outside(providers, flows)}
    return headline, also, "sends" if states & {"personal", "proven", "likely", "unlinked"} else "unknown" if "unknown" in states or bom.get("aiNotAnalyzed") else "nothing"


def _offered(bom: dict) -> list[str]:
    return [s["name"] for s in bom.get("mcpServers", []) if s["role"] == "offers"]


def _headline(name: str, providers: list[dict], flows: list[dict], pt: bool, unread: list[str], offers: list[str] | None = None) -> list[list]:
    """[[text, marked]]: what the project does with people's content, in one sentence. Only what was seen."""
    outside = _outside(providers, flows)
    sure = [f for f in outside if f["state"] in ("personal", "proven")]
    likely = [f for f in outside if f["state"] == "likely"]
    together = [f for f in outside if f["state"] == "unlinked"]
    unknown = [f for f in outside if f["state"] == "unknown"]

    def companies(some: list[dict]) -> list[list]:
        options = _options(providers, outside, some)
        if options:
            return _one_of(providers, options, pt)
        found = _by(some)
        only = providers[found[0]]["country"] if len(found) == 1 else None
        return _companies(providers, found, pt) + ([[", " + _COMPANY_OF[only][not pt], False]] if only in _COMPANY_OF else [])

    start = [[("O " if pt else "") + name, False]]
    if sure or likely:
        verb = (" envia " if pt else " sends ") if sure else (" provavelmente envia " if pt else " probably sends ")
        return [*start, [verb, False], *_content(sure or likely, pt), [" para " if pt else " to ", False], *companies(sure or likely), [".", False]]
    if together:
        return [*start, [" recebe " if pt else " receives ", False], *_content(together, pt), [" e usa " if pt else " and uses ", False], *companies(together),
                [". Não vi se uma coisa vai para a outra." if pt else ". Whether one goes to the other was not seen.", False]]
    if unknown:
        return [*start, [" usa " if pt else " uses ", False], *companies(unknown),
                [". O código não deixa ver o que é enviado." if pt else ". The code does not show what is sent.", False]]
    if outside:
        return [*start, [" usa " if pt else " uses ", False], *companies(outside),
                [". Nas chamadas que encontrei, só há texto fixo." if pt else ". The calls that were found hold only fixed text.", False]]
    if flows:
        local = [*start, [" usa um " if pt else " uses a ", False], ["modelo local" if pt else "local model", True]]
        if unread:
            return [*local, [", e tem sinais de outra IA em " if pt else ", and shows signs of another AI in ", False], [unread[0], True],
                    [". Não sei para quem vão esses dados." if pt else ". Who receives that data is unknown.", False]]
        return [*local, [". Não encontrei envio a um fornecedor de IA." if pt else ". Nothing was found that goes to an AI provider.", False]]
    if unread:
        return [*start, [" tem sinais de uso de IA em " if pt else " shows signs of AI use in ", False], [unread[0], True],
                [". Não sei para quem vão os dados, nem quais são." if pt else ". Who receives the data, and which data, is unknown.", False]]
    if offers:
        return [*start, [" dá ferramentas a uma IA, por MCP" if pt else " gives tools to an AI, through MCP", True],
                [". Não encontrei chamadas dele a uma IA." if pt else ". No call from it to an AI was found.", False]]
    return [["Não encontrei uso de IA que eu reconheça no código do " if pt else "No use of AI that veribom recognises was found in the code of ", False],
            [name, True], [".", False]]


def _also(providers: list[dict], flows: list[dict], pt: bool) -> list[list]:
    """What the headline leaves out: the likely paths, and the companies of which nothing is known."""
    outside = _outside(providers, flows)
    sure = [f for f in outside if f["state"] in ("personal", "proven")]
    likely = [f for f in outside if f["state"] == "likely"]
    out: list[list] = []
    if sure:
        seen = {(f["provider"], k) for f in sure for k in f["kinds"]}
        extra = [f | {"kinds": [k for k in f["kinds"] if (f["provider"], k) not in seen]} for f in likely]
        extra = [f for f in extra if f["kinds"]]
        if extra:
            out += [["Provavelmente também envia " if pt else "It probably also sends ", False],
                    *_content([f | {"fields": []} for f in extra], pt)]
            # The headline has just named the only company, or the ones to choose from
            if set(_by(extra)) != set(_by(sure)) or len(_by(sure)) > 1:
                out += [[" para " if pt else " to ", False], *_companies(providers, _by(extra), pt)]
            out.append([". ", False])
        told = set(_by(sure + likely))
    else:
        told = set(_by(likely)) or set(_by([f for f in outside if f["state"] == "unlinked"])) or set(_by([f for f in outside if f["state"] == "unknown"]))
    if sure or likely:
        told |= set(_options(providers, outside, sure or likely))
    rest = [p for p in _by([f for f in outside if f["state"] in ("unlinked", "unknown")]) if p not in told]
    if rest and (sure or likely or told):
        one = len(rest) == 1
        out += [["Também usa " if pt else "It also uses ", False], *_companies(providers, rest, pt),
                [(", mas o código não deixa ver o que " + ("ela recebe." if one else "elas recebem.")) if pt else
                 (", but the code does not show what " + ("it receives." if one else "they receive.")), False]]
    return out


def _severity(flaw: dict) -> int:
    return {"CRITICAL": 0, "HIGH": 1, "MODERATE": 2, "MEDIUM": 2}.get(str(flaw.get("severity") or "").upper(), 3)


def _packages(bom: dict) -> list[list]:
    """[name, version, [critical, high, medium, low], license, needs review, flaws]
    A flaw is [CVE, page, severity 0 to 3, score, used in attacks, summary, versions that fix it]."""
    listed = {(n, v): [[f.get("cveId") or f.get("vulnId") or "", advisory(f), _severity(f), f.get("cvssScore"), bool(f.get("exploited")), f.get("summary") or "",
                        [str(x) for x in f.get("fixVersions") or []][:3]] for f in found] for n, v, found in flaws_by_package(bom)}
    flaws: dict[tuple[str, str], list[int]] = {}
    for key, found in bom.get("cvesByPackage", {}).items():
        name, _, version = key.partition("==")
        count = flaws.setdefault((name, version), [0, 0, 0, 0])
        for f in found:
            count[_severity(f)] += 1
    out = [[e.get("name", "—").removeprefix("npm:"), e.get("versionInfo") or "", flaws.get((e.get("name", ""), e.get("versionInfo") or ""), [0] * 4),
            e.get("licenseConcluded") or "", e.get("complianceStatus") == "non-compliant",
            listed.get((e.get("name", "").removeprefix("npm:"), e.get("versionInfo") or ""), [])]
           for e in bom.get("elements", []) if e.get("SPDXID", "").startswith("SPDXRef-Dep-")]
    return sorted(out, key=lambda p: (-sum(p[2]), not p[4], p[0].lower()))


__all__ = ["LANGS", "build", "render"]
