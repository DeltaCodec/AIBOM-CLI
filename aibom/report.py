"""The short report: what matters, in one screen, in Portuguese or English."""
from __future__ import annotations

import os
from dataclasses import dataclass

from aibom.compliance.priorities import ACT, REVIEW, SOON
from aibom.compliance.verdict import (
    ACTION_REQUIRED,
    COMPLIANT,
    NEEDS_ATTENTION,
    NOT_VERIFIED,
)

LANGUAGES = ("pt", "en")

_COUNTRIES_PT = {"US": "EUA", "FR": "França", "CA": "Canadá", "CN": "China", "BR": "Brasil"}
_TEXT = {
    "pt": {
        ACTION_REQUIRED: "AGIR AGORA", NEEDS_ATTENTION: "REVISAR",
        NOT_VERIFIED: "VERIFICAÇÃO INCOMPLETA", COMPLIANT: "NADA PENDENTE NO QUE FOI VERIFICADO",
        ACT: "urgente", SOON: "em breve", REVIEW: "revisar",
        "first": "O QUE FAZER PRIMEIRO", "nothing": "Nada a fazer nos pontos verificados.",
        "project": "O QUE HÁ NO PROJETO", "gaps": "O QUE NÃO DEU PARA VERIFICAR",
        "libraries": "Bibliotecas", "services": "Serviços de IA", "models": "Modelos",
        "datasets": "Datasets", "personal": "Dados pessoais", "flaws": "Falhas conhecidas",
        "licenses": "Licenças", "lgpd": "LGPD", "none": "nenhum encontrado",
        "details": "Lista completa: {file}\nPara ver tudo aqui: veribom scan {path} --details",
    },
    "en": {
        ACTION_REQUIRED: "ACT NOW", NEEDS_ATTENTION: "REVIEW", NOT_VERIFIED: "INCOMPLETE CHECK",
        COMPLIANT: "NOTHING PENDING IN WHAT WAS CHECKED",
        ACT: "urgent", SOON: "soon", REVIEW: "review",
        "first": "WHAT TO DO FIRST", "nothing": "Nothing to do in the points checked.",
        "project": "WHAT IS IN THE PROJECT", "gaps": "WHAT COULD NOT BE CHECKED",
        "libraries": "Packages", "services": "AI services", "models": "Models",
        "datasets": "Datasets", "personal": "Personal data", "flaws": "Known flaws",
        "licenses": "Licenses", "lgpd": "LGPD", "none": "none found",
        "details": "Full list: {file}\nTo see everything here: veribom scan {path} --details",
    },
}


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


def text(key: str, lang: str) -> str:
    return _TEXT[lang][key]


def _count(n: int, one: str, many: str) -> str:
    return f"{n} {one if n == 1 else many}"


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
        return Item(a["level"], f"LGPD: {a['treatment'] or 'declaração'}", f"{a['message']} ({a['article']})",
                    "corrija o projeto ou a seção lgpd do aibom.yaml" if pt else
                    "fix the project or the lgpd section of aibom.yaml")
    if kind == "personal_sent":
        fields = ", ".join(a["fields"])
        sensitive = (" (inclui dado sensível)" if pt else " (some sensitive)") if a["sensitive"] else ""
        return Item(a["level"], (f"Confira os dados pessoais enviados a {a['provider']}" if pt else
                                 f"Check the personal data sent to {a['provider']}"), fields + sensitive,
                    (f"veja {a['where']}; retire o que não for necessário ou declare" if pt else
                     f"see {a['where']}; remove what is not needed, or declare it"))
    if kind == "personal_in_git":
        more = a["count"] - len(a["files"])
        files = ", ".join(a["files"]) + ((f" e mais {more}" if pt else f" and {more} more") if more else "")
        return Item(a["level"], "Confira dados pessoais salvos no Git" if pt else
                    "Check personal data committed to git", files,
                    "se forem de pessoas reais, tire do repositório e do histórico" if pt else
                    "if about real people, remove it from the repository and its history")
    packages = ", ".join(a["packages"]) + ("..." if a["count"] > len(a["packages"]) else "")
    return Item(a["level"], (f"Revise {_count(a['count'], 'biblioteca', 'bibliotecas')} com falha grave sem "
                             "atualização direta" if pt else
                             f"Review {_count(a['count'], 'package', 'packages')} with serious flaws that are "
                             "not a direct upgrade"), packages,
                "vieram dentro de outra biblioteca, ou não há correção confirmada" if pt else
                "another package brings them in, or there is no confirmed fix")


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
        out.append((t["libraries"], t["none"]))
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

    services: dict[str, set[str]] = {}
    for e in elements:
        if e.get("type") == "ai_service" and not e.get("testOnly") and e["provider"] != "unknown provider":
            services.setdefault(e["provider"], set()).add(e.get("model") or "")
    if services:
        names = []
        for provider, models in sorted(services.items()):
            country = next((e["providerCountry"] for e in elements
                            if e.get("type") == "ai_service" and e["provider"] == provider), None)
            place = _COUNTRIES_PT.get(country, country) if pt else country
            if provider == "local model":
                names.append("modelo local" if pt else "local model")
            else:
                names.append(f"{provider}{f' ({place})' if place else ''}")
        out.append((t["services"], ", ".join(names)))
    models = [e for e in elements if e.get("type") == "ai_model" and not e.get("isTrainingScript")]
    if models:
        out.append((t["models"], ", ".join(e["name"] for e in models[:3])
                    + (f" (+{len(models) - 3})" if len(models) > 3 else "")))
    files = [f for f in bom.get("personalData", []) if f["personalColumns"]]
    if files:
        columns = list(dict.fromkeys(c["column"] for f in files for c in f["personalColumns"]))
        where = _count(len(files), "arquivo", "arquivos") if pt else _count(len(files), "file", "files")
        out.append((t["personal"], f"{where}: {', '.join(columns[:5])}"))
    sent = any(c["content"] == "personal" and c["provider"] != "local model" for c in bom.get("llmApiCalls", []))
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
    unsure = sum((e.get("inspection") or {}).get("pickleSafe") in ("skipped", "unverified")
                 for e in bom.get("elements", []) if e.get("type") == "ai_model")
    if unsure:
        out.append(f"{_count(unsure, 'arquivo de modelo', 'arquivos de modelo')} que não deu para liberar" if pt
                   else f"{_count(unsure, 'model file', 'model files')} that could not be cleared")
    if n := len(bom.get("scanIssues", [])):
        out.append(f"{_count(n, 'outro item', 'outros itens')}, listados em --details" if pt else
                   f"{_count(n, 'other item', 'other items')}, listed in --details")
    return out
