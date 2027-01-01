"""The short report: what matters, in one screen, in Portuguese or English."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass

from aibom import pieces
from aibom.compliance.priorities import ACT, REVIEW, SOON
from aibom.compliance.verdict import (
    ACTION_REQUIRED,
    COMPLIANT,
    NEEDS_ATTENTION,
    NOT_VERIFIED,
)
from aibom.messages import lgpd_text

LANGUAGES = ("pt", "en")

_COUNTRIES_PT = {"US": "EUA", "FR": "França", "CA": "Canadá", "CN": "China", "BR": "Brasil", "GB": "Reino Unido"}
_TEXT = {
    "pt": {
        ACTION_REQUIRED: "AGIR AGORA", NEEDS_ATTENTION: "REVISAR",
        NOT_VERIFIED: "VERIFICAÇÃO INCOMPLETA", COMPLIANT: "NADA PENDENTE NO QUE FOI VERIFICADO",
        ACT: "urgente", SOON: "em breve", REVIEW: "revisar",
        "nothing": "Nada a fazer nos pontos verificados.",
        "libraries": "Bibliotecas", "models": "Modelos", "calls": "Chamadas de IA",
        "datasets": "Datasets", "personal": "Dados pessoais", "flaws": "Falhas conhecidas",
        "licenses": "Licenças", "lgpd": "LGPD", "none": "nenhum encontrado",
    },
    "en": {
        ACTION_REQUIRED: "ACT NOW", NEEDS_ATTENTION: "REVIEW", NOT_VERIFIED: "INCOMPLETE CHECK",
        COMPLIANT: "NOTHING PENDING IN WHAT WAS CHECKED",
        ACT: "urgent", SOON: "soon", REVIEW: "review",
        "nothing": "Nothing to do in the points checked.",
        "libraries": "Packages", "models": "Models", "calls": "Calls to AI",
        "datasets": "Datasets", "personal": "Personal data", "flaws": "Known flaws",
        "licenses": "Licenses", "lgpd": "LGPD", "none": "none found",
    },
}


_CATEGORIES = {      # id: (Portuguese, English)
    "typed": ("o que as pessoas digitam", "what people type"), "message": ("mensagens", "messages"),
    "file": ("arquivos enviados", "uploaded files"), "voice": ("voz", "voice"),
    "page": ("conteúdo da página aberta", "content of the open page"),
    "health": ("saúde", "health"), "biometric": ("biometria", "biometrics"), "religion": ("religião", "religion"),
    "race_or_ethnicity": ("raça ou etnia", "race or ethnicity"),
    "political_opinion": ("opinião política", "political opinion"), "sexual_life": ("vida sexual", "sexual life"),
    "union_membership": ("sindicato", "union membership"), "genetic": ("genética", "genetics"),
    "conversation": ("conversas", "conversations"), "resume_or_employment": ("currículo ou emprego", "résumé or job"),
    "name": ("nome", "name"), "contact": ("contato", "contact details"),
    "government_id": ("CPF ou outro documento", "government id"), "financial": ("dados financeiros", "financial data"),
    "address_or_location": ("endereço ou localização", "address or location"),
    "documents": ("documentos", "documents"), "photo_or_voice": ("foto ou voz", "photo or voice"),
    "education": ("escolaridade", "education"), "online_identifier": ("identificador online", "online identifier"),
}


def country(code: str | None, lang: str) -> str | None:
    return _COUNTRIES_PT.get(code, code) if lang == "pt" and code else code


def _in_words(categories: list[str], lang: str) -> list[str]:
    """Category names in the order above, most delicate first; other names stay as they are."""
    known = [names[lang != "pt"] for c, names in _CATEGORIES.items() if c in categories]
    return known + [c for c in categories if c not in _CATEGORIES]


@dataclass
class Item:
    level: str
    title: str
    why: str
    how: str


def default_language() -> str:
    for name in ("LC_ALL", "LC_MESSAGES", "LANG"):
        if os.environ.get(name):
            return "pt" if os.environ[name].lower().startswith("pt") else "en"
    return "en"


def calls_line(calls: list[dict], lang: str) -> str:
    """How many calls to an AI have a known model, and where the first one without it is. What is missing is never left out."""
    pt = lang == "pt"
    calls = [c for c in calls if c["state"] != "not_ai"]
    missing = [c for c in calls if c["state"] in ("unknown", "setting", "suggested")]
    answered = sum(c["state"] == "answered" for c in calls)
    several = sum(c["state"] == "choice" for c in calls)
    likely = sum(c["state"] == "likely" for c in calls)
    one = len(calls) - len(missing) - several - likely - answered
    parts = [f"{one} de {len(calls)} com o modelo confirmado" if pt else f"{one} of {len(calls)} with the model confirmed"]
    if answered:
        parts.append(f"{_count(answered, 'respondida', 'respondidas')} à mão" if pt else f"{answered} answered by hand")
    if likely:
        parts.append(f"{likely} com o modelo provável" if pt else f"{likely} with a likely model")
    if several:
        parts.append(f"{several} entre vários modelos" if pt else f"{several} among several models")
    if missing:
        c = missing[0]
        where = f"{c['file']}:{c['line']}" + (f" ({c['setting']})" if c.get("setting") else "") + (f" (+{len(missing) - 1})" if len(missing) > 1 else "")
        parts.append(f"sem resposta em {where}" if pt else f"no answer at {where}")
    if suggested := sum(c["state"] == "suggested" for c in calls):
        parts.append(f"{_count(suggested, 'sugestão', 'sugestões')} do Claude para conferir" if pt else f"{_count(suggested, 'suggestion', 'suggestions')} from Claude to check")
    return " · ".join(parts)


def text(key: str, lang: str) -> str:
    return _TEXT[lang][key]


def _count(n: int, one: str, many: str) -> str:
    return f"{n} {one if n == 1 else many}"


def provider_name(provider: str, lang: str) -> str:
    if provider == "unknown provider":
        return "um fornecedor não identificado" if lang == "pt" else "an unidentified provider"
    return provider


def describe(a: dict, lang: str) -> Item:
    """One action of bom["firstActions"] in words."""
    pt = lang == "pt"
    kind = a["kind"]
    if kind == "upgrade":
        versions = ", ".join(a["versions"][:3])
        if a["to"]:
            title = f"{'Atualize' if pt else 'Upgrade'} {a['package']} ({versions} → {a['to']})"
        else:
            title = f"{'Substitua' if pt else 'Replace'} {a['package']} ({versions})"
        why = _count(a["flaws"], "falha grave", "falhas graves") if pt else _count(
            a["flaws"], "serious flaw", "serious flaws")
        if a["critical"]:
            why += f", {_count(a['critical'], 'crítica', 'críticas') if pt else str(a['critical']) + ' critical'}"
        if a["exploited"]:
            why += (". JÁ USADA EM ATAQUES REAIS" if pt else ". ALREADY USED IN REAL ATTACKS")
        if a["summary"]:
            why += f". {'Ex.' if pt else 'E.g.'}: {a['summary']}"
        how = a["command"] or ("não há correção confirmada" if pt else "there is no confirmed fix")
        if a["files"]:
            how += f"   ({', '.join(a['files'][:2])})"
        if not a["direct"]:
            how += ("\nVeio dentro de outra biblioteca: se não aceitar, atualize a que a trouxe" if pt else
                    "\nAnother package brings it in: if it does not accept this, upgrade that one")
        if a.get("left"):
            how += (f"\nEssa versão ainda tem {_count(a['left'], 'falha grave', 'falhas graves')} sem correção" if pt else
                    f"\nThat version still has {_count(a['left'], 'serious flaw', 'serious flaws')} without a fix")
        if a["bigJump"]:
            how += ("\nSalto grande de versão: teste antes, o código pode precisar mudar" if pt else
                    "\nA big version jump: test it first, the code may need changes")
        return Item(a["level"], title, why, how)
    if kind == "unsafe_model":
        threats = ", ".join(a["threats"])
        return Item(a["level"], f"{'Não abra' if pt else 'Do not open'} {a['name']}",
                    (f"o arquivo pode executar código ao ser carregado: {threats}" if pt else
                     f"the file can run code when loaded: {threats}"),
                    (f"remova {a['path']} ou use a versão em safetensors" if pt else
                     f"remove {a['path']} or use its safetensors version"))
    if kind == "tampered_model":
        return Item(a["level"], f"{'Não use' if pt else 'Do not use'} {a['name']}",
                    "o conteúdo não bate com o hash esperado" if pt else
                    "its content does not match the expected hash",
                    "baixe de novo da origem e compare" if pt else "download it again and compare")
    if kind == "lgpd":
        return Item(a["level"], f"LGPD: {a['treatment'] or ('declaração' if pt else 'declaration')}",
                    lgpd_text(a["message"], lang) + ("" if a["article"] in a["message"] else f" ({a['article']})"),
                    "corrija o projeto ou a seção lgpd do aibom.yaml" if pt else
                    "fix the project or the lgpd section of aibom.yaml")
    if kind == "personal_sent":
        fields = ", ".join(_in_words(a["fields"], lang) if a.get("by") else a["fields"])
        sensitive = (" (inclui dado sensível)" if pt else " (some sensitive)") if a["sensitive"] else ""
        if a.get("by"):
            fields += (". Quem apontou foi um LLM" if pt else ". Pointed out by a language model")
            fields += ("" if a["supported"] else ", sem prova no código" if pt else ", without evidence in the code")
        return Item(a["level"], (f"Confira os dados pessoais enviados a {provider_name(a['provider'], lang)}" if pt else
                                 f"Check the personal data sent to {provider_name(a['provider'], lang)}"), fields + sensitive,
                    (f"veja {a['where'] or 'o código'}; retire o que não for necessário ou declare" if pt else
                     f"see {a['where'] or 'the code'}; remove what is not needed, or declare it"))
    if kind == "user_content":
        to = ", ".join(provider_name(p, lang) for p in a["providers"][:3])
        what = ", ".join(_in_words(a["origins"], lang))
        proof = ("" if a["proven"] else " (o caminho entre os dois não foi visto no código)" if pt and not a["linked"] else
                 " (the path between the two was not seen in the code)" if not a["linked"] else " (ligação provável, não provada)" if pt else " (likely connected, not proven)")
        health = ("" if not a.get("aboutHealth") else ", inclusive de saúde, que é sensível na LGPD" if pt else
                  ", including health data, which is sensitive under the LGPD and the GDPR")
        return Item(a["level"], f"Confira o que as pessoas enviam a {to}" if pt else f"Check what people send to {to}",
                    (f"{what}: pode conter dado pessoal{health}{proof}" if pt else f"{what}: may hold personal data{health}{proof}"),
                    (f"entra em {a['from']} e sai em {a['where']}; avise as pessoas, retire o que não precisa ou declare"
                     if pt else f"comes in at {a['from']}, goes out at {a['where']}; tell people, remove or declare it"))
    if kind == "personal_in_git":
        more = a["count"] - len(a["files"])
        files = ", ".join(a["files"]) + ((f" e mais {more}" if pt else f" and {more} more") if more else "")
        return Item(a["level"], "Confira dados pessoais salvos no Git" if pt else
                    "Check personal data committed to git", files,
                    "se forem de pessoas reais, tire do repositório e do histórico" if pt else
                    "if about real people, remove it from the repository and its history")
    packages = ", ".join(p.removeprefix("npm:").replace("==", " ") for p in a["packages"]) + ("..." if a["count"] > len(a["packages"]) else "")
    return Item(a["level"], (f"Revise {_count(a['count'], 'biblioteca', 'bibliotecas')} com falha grave sem "
                             "atualização direta" if pt else
                             f"Review {_count(a['count'], 'package', 'packages')} with serious flaws that are "
                             "not a direct upgrade"), packages,
                "vieram dentro de outra biblioteca, ou não há correção confirmada" if pt else
                "another package brings them in, or there is no confirmed fix")


def ai_use(bom: dict, lang: str) -> list[str]:
    """Each company that receives data from the project and what it receives, or that this is unknown."""
    pt = lang == "pt"
    by_provider: dict[str, list[dict]] = {}
    for e in bom.get("elements", []):
        if e.get("type") == "ai_service" and not e.get("testOnly"):
            by_provider.setdefault(e["provider"], []).append(e)
    proven: dict[str, set[str]] = {}
    doubtful: dict[str, dict] = {}
    for f in (bom.get("aiReview") or {}).get("flows", []):
        if f["supported"]:
            proven.setdefault(f["provider"], set()).update(f["categories"])
        else:
            kept = doubtful.setdefault(f["provider"], {"categories": [], "sensitive": []})
            kept["categories"] += f["categories"]
            kept["sensitive"] += f["categories"] if f["sensitive"] else []
    lines = []
    for provider, services in sorted(by_provider.items(), key=lambda s: (
            not any(e["personalData"] == "found" for e in s[1]), s[0])):
        based = country(services[0]["providerCountry"], lang)
        name = provider + (f" ({based})" if based else "")
        if provider == "local model":
            lines.append("Modelo local: os dados não saem para um fornecedor" if pt else
                         "Local model: the data does not go to a provider")
            continue
        if provider == "unknown provider":
            name = "Fornecedor não identificado" if pt else "Unidentified provider"
            likely = {c.get("likelyProvider") for c in bom.get("llmApiCalls", [])} - {None}
            if likely:
                name += f" ({'provavelmente' if pt else 'probably'} {provider_name(likely.pop(), lang)})"
        fields = _in_words(list(dict.fromkeys(f for e in services for f in e["personalFields"])), lang)
        origins = [o for e in services for o in e.get("userContent", [])]
        sent = [o["kind"] for o in origins if o["proven"]] or [o["kind"] for o in origins]
        fields = fields[:3] + _in_words([c for e in services for c in e.get("personalCategories", [])], lang)
        about_health = (" [PODE TER DADO DE SAÚDE]" if pt else " [MAY HOLD HEALTH DATA]") if bom.get(
            "summary", {}).get("aboutHealth") and origins else ""
        if fields:
            sensitive = any(e["sensitiveData"] for e in services)
            people = [w for w in _in_words(sent, lang) if w not in fields]
            lines.append(f"{name}: {', '.join([*fields[:6], *people])}"
                         + ((" [DADO SENSÍVEL]" if pt else " [SENSITIVE]") if sensitive else about_health))
            # Sensitive data is worth a look even without evidence
            more = set(doubtful.get(provider, {}).get("sensitive", [])) - proven.get(provider, set())
            if more and not sensitive:
                lines[-1] += ("; a confirmar: " if pt else "; to confirm: ") + ", ".join(_in_words(list(more), lang))
        elif sent:
            place = next(o["where"] for o in origins if o["kind"] in sent)
            shown = any(o["proven"] for o in origins)
            if not any(o.get("linked", True) for o in origins):
                lines.append(f"{name}: " + (
                    f"o projeto recebe {', '.join(_in_words(sent, lang))} ({place}), mas não vi se isso é enviado" if pt else
                    f"the project receives {', '.join(_in_words(sent, lang))} ({place}); whether it is sent was not seen") + about_health)
                continue
            lines.append(f"{name}: {', '.join(_in_words(sent, lang))} ({place}) - "
                         + (("pode conter dado pessoal" if shown else "ligação provável, pode conter dado pessoal") if pt
                            else ("may hold personal data" if shown else "likely connected, may hold personal data")) + about_health)
        elif provider in doubtful:
            lines.append(f"{name}: {', '.join(_in_words(doubtful[provider]['categories'], lang))} "
                         + ("(a confirmar: sem prova no código)" if pt else "(to confirm: no evidence in the code)"))
        elif all(e["personalData"] == "none found" for e in services):
            lines.append(f"{name}: " + ("só texto fixo nas chamadas encontradas" if pt else
                                        "only fixed text in the calls that were found"))
        else:
            lines.append(f"{name}: " + ("NÃO SEI que dados recebe" if pt else "UNKNOWN what data it receives"))
    for provider, f in doubtful.items():
        if provider not in by_provider:
            name = ("Fornecedor não identificado" if pt else "Unidentified provider") \
                if provider == "unknown provider" else provider
            lines.append(f"{name}: {', '.join(_in_words(f['categories'], lang))} " + ("(a confirmar)" if pt else "(to confirm)"))
    unread = bom.get("aiNotAnalyzed", [])
    if unread and not lines:
        shown = ", ".join(unread[:3]) + ("..." if len(unread) > 3 else "")
        lines.append(f"Há uso de IA, mas NÃO SEI para quem vão os dados. Veja {shown}" if pt else
                     f"AI is used, but it is UNKNOWN where the data goes. See {shown}")
    return lines or ["Nenhum uso de IA reconhecido no código" if pt else "No use of AI was recognised in the code"]


def contents(bom: dict, lang: str) -> list[tuple[str, str]]:
    """(label, summary) of each part of the project."""
    pt, t = lang == "pt", _TEXT[lang]
    elements = bom.get("elements", [])
    summary = bom.get("summary", {})
    packages = [e for e in elements if e.get("SPDXID", "").startswith("SPDXRef-Dep-")]
    direct = sum(bool(e.get("direct")) for e in packages)
    out = []
    if packages:
        chosen = f"{direct} {'escolhidas pelo projeto' if pt else 'chosen by the project'}"
        out.append((t["libraries"], f"{len(packages)} ({chosen})"))
    else:
        # An unreadable list is not an empty one
        unread = sorted({i.split(": ")[0] for i in bom.get("scanIssues", []) if ": " in i
                         and re.search(r"(?:requirements[^/]*\.txt|pyproject\.toml|setup\.(?:py|cfg)|Pipfile|package\.json|"
                                       r"lock[^/]*)$", i.split(": ")[0])})
        out.append((t["libraries"], (("NÃO CONSEGUI LER: " if pt else "COULD NOT READ: ") + ", ".join(unread[:3]))
                    if unread else t["none"]))
    count = {p: 0 for p in (ACT, SOON, REVIEW)}
    for cves in bom.get("cvesByPackage", {}).values():
        for c in cves:
            if c.get("priority") in count:
                count[c["priority"]] += 1
    if sum(count.values()):
        out.append((t["flaws"], " · ".join(
            f"{count[p]} {_plural_level(p, count[p], lang)}" for p in count if count[p])))
    to_review = summary.get("nonCompliantLicenses", 0) - summary.get("nonCompliantLicensesDev", 0)
    if to_review:
        out.append((t["licenses"], f"{to_review} {'a revisar' if pt else 'to review'}"))

    models = [e for e in elements if e.get("type") == "ai_model" and not e.get("isTrainingScript")]
    if models:
        options = sum(e.get("usage") == "option" for e in models)
        models = [e for e in models if e.get("usage") != "option"]
        shown = ", ".join(e["name"] for e in models[:4]) + (f" (+{len(models) - 4})" if len(models) > 4 else "")
        more = f"{_count(options, 'opção para escolher', 'opções para escolher')}" if pt else f"{_count(options, 'option', 'options')} to choose from"
        out.append((t["models"], " · ".join(x for x in (shown, more if options else "") if x)))
    if calls := bom.get("modelOfCalls"):
        out.append((t["calls"], calls_line(calls, lang)))
    out += pieces.lines(bom, lang)
    files = [f for f in bom.get("personalData", []) if f["personalColumns"]]
    if files:
        columns = list(dict.fromkeys(c["column"] for f in files for c in f["personalColumns"]))
        where = _count(len(files), "arquivo", "arquivos") if pt else _count(len(files), "file", "files")
        out.append((t["personal"], f"{where}, {'colunas' if pt else 'columns'} {', '.join(columns[:5])}{'...' if len(columns) > 5 else ''}"))
    sent = any(c["content"] in ("personal", "user_content") and c["provider"] != "local model" for c in bom.get("llmApiCalls", []))
    if (files or sent) and not bom.get("lgpd"):
        out.append((t["lgpd"], "sem declaração; para criar: veribom lgpd init" if pt else
                    "no declaration; to create one: veribom lgpd init"))
    if bom.get("lgpd"):
        found = bom["lgpd"]["findings"]
        out.append((t["lgpd"], (_count(len(found), "ponto a resolver", "pontos a resolver") if pt else
                                _count(len(found), "point to solve", "points to solve")) if found else
                    ("declaração completa nos pontos verificados" if pt else "declaration complete in what is checked")))
    return out


def _plural_level(level: str, n: int, lang: str) -> str:
    if lang == "en":
        return {ACT: "urgent", SOON: "to fix soon", REVIEW: "to review"}[level]
    return {ACT: "urgente" if n == 1 else "urgentes", SOON: "para breve", REVIEW: "a revisar"}[level]


def flaws_by_package(bom: dict) -> list[tuple[str, str, list[dict]]]:
    """(package, version, flaws), the worst first: used in attacks, then by severity and score."""
    def weight(f: dict) -> tuple:
        rank = {"CRITICAL": 0, "HIGH": 1, "MODERATE": 2, "MEDIUM": 2}.get(str(f.get("severity") or "").upper(), 3)
        return not f.get("exploited"), rank, -(f.get("cvssScore") or 0)
    out = []
    for key, found in bom.get("cvesByPackage", {}).items():
        if found:
            name, _, version = key.partition("==")
            out.append((name.removeprefix("npm:"), version, sorted(found, key=weight)))
    return sorted(out, key=lambda p: (weight(p[2][0]), -len(p[2])))


def advisory(flaw: dict) -> str:
    """The public page of the flaw."""
    name = str(flaw.get("vulnId") or "")
    return f"https://osv.dev/vulnerability/{name}" if re.fullmatch(r"[\w.:-]{3,60}", name) else ""


def gaps(bom: dict, lang: str) -> list[str]:
    """What the scan could not check, so that silence is not taken for approval."""
    pt = lang == "pt"
    s = bom.get("summary", {})
    not_checked = s.get("cveNotChecked", {})
    out = []
    if n := not_checked.get("unresolved"):
        out.append(f"{_count(n, 'biblioteca', 'bibliotecas')} sem versão exata: não dá para saber se têm falhas"
                   if pt else f"{_count(n, 'package', 'packages')} without an exact version: flaws unknown")
    if n := not_checked.get("failed", 0) + not_checked.get("not_checked", 0):
        out.append(f"{_count(n, 'biblioteca', 'bibliotecas')} sem consulta à base de falhas" if pt else
                   f"{_count(n, 'package', 'packages')} not looked up in the flaw database")
    calls = [c for c in bom.get("llmApiCalls", []) if c["content"] == "undetermined"
             and c["provider"] != "local model" and not c.get("declaredBy")]
    if calls:
        out.append(f"o conteúdo de {_count(len(calls), 'chamada', 'chamadas')} a LLMs, como o que o usuário digita"
                   if pt else f"what {_count(len(calls), 'call', 'calls')} to LLMs send, such as user input")
    if unread := bom.get("aiNotAnalyzed", []):
        n = _count(len(unread), "arquivo que usa", "arquivos que usam") if pt else _count(
            len(unread), "file that uses", "files that use")
        hint = "" if bom.get("aiReview") else ("; --ai-review pede a um LLM que leia" if pt else
                                               "; --ai-review asks a language model to read them")
        out.append(f"o que é enviado em {n} IA{hint}" if pt else f"what is sent in {n} AI{hint}")
    unsure = sum((e.get("inspection") or {}).get("pickleSafe") in ("skipped", "unverified")
                 for e in bom.get("elements", []) if e.get("type") == "ai_model")
    if unsure:
        out.append(f"{_count(unsure, 'arquivo de modelo', 'arquivos de modelo')} que não deu para liberar" if pt
                   else f"{_count(unsure, 'model file', 'model files')} that could not be cleared")
    if n := len(bom.get("scanIssues", [])):
        out.append(f"{_count(n, 'outro item', 'outros itens')}, listados em --details" if pt else
                   f"{_count(n, 'other item', 'other items')}, listed in --details")
    return out
