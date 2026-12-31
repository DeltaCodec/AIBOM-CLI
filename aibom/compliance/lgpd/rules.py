"""One function per topic: declaration + what the scan found → findings."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date
from typing import Iterator

from aibom.scanner.llm_apis import UNKNOWN
from aibom.scanner.published_places import FIXED, PUBLISHED

from .catalog import (
    ADEQUATE_COUNTRIES,
    BASES_ART_7,
    BASES_ART_11,
    CATEGORIES,
    IDENTIFYING,
    REQUIREMENTS,
    SENSITIVE_CATEGORIES,
    country_name,
)
from .declaration import Declaration, Sharing, Treatment
from .wording import company_words, normalize

CONTRADICTION = "contradiction"   # the declaration contradicts itself, the law's list or a file
CONFIRM = "confirm"               # the code suggests something a person has to check
PENDING = "pending"               # an answer is missing

_SENT_BY_PEOPLE = {"typed": "texto", "message": "mensagens", "file": "arquivos", "voice": "voz", "page": "página aberta"}
# Words that say nothing about the purpose: "melhorar os nossos serviços"
_VAGUE = set("""a ao aos as o os e ou de do da dos das em no na nos nas para por com um uma nosso nossa nossos nossas meu minha seu sua seus suas
    melhorar melhoria melhorias aprimorar otimizar oferecer prestar uso usar utilizar utilizacao analisar analise analises dados dado informacoes
    informacao servico servicos funcionario funcionarios colaborador colaboradores pessoa pessoas aluno alunos paciente pacientes titular titulares produto produtos experiencia usuario usuarios cliente clientes negocio negocios empresa empresas sistema sistemas
    aplicativo app plataforma site interno interna internos internas geral gerais diversos diversas outros outras fins finalidade finalidades treinar
    treinamento treino ia ai modelo modelos teste testes atividade atividades necessario necessarios legitimo legitimos interesse interesses
    comercial comerciais the to our and of for improve services service data business purposes use users customers product products""".split())
_GENERIC_PURPOSES = {
    "ia", "ai", "treinar_ia", "treinar_modelo", "treinamento", "treinar_modelos", "analise",
    "uso_interno", "negocio", "melhorar_o_servico", "melhorar_servicos", "diversos", "testes",
    "teste", "dados", "machine_learning", "modelo",
}


@dataclass
class Finding:
    requirement: str
    status: str
    message: str
    treatment: str = ""
    evidence: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        article, text = REQUIREMENTS[self.requirement]
        return {
            "requirement": self.requirement, "article": article, "text": text,
            "status": self.status, "treatment": self.treatment, "message": self.message,
            "evidence": self.evidence,
        }


@dataclass
class Facts:
    """What the scan found, already matched to the treatments that declare it."""
    files: dict[str, list[dict]]              # treatment name → its data files
    undeclared_files: list[dict]
    missing: dict[str, list[str]]             # treatment name → declared paths not found
    calls: list[dict]                         # calls to external LLM providers
    today: date
    seen_only: dict[str, list[str]] = field(default_factory=dict)   # provider → files using it
    user_input: str = "review"                # what people type: "review", "personal" or "ignore"
    about_health: bool = False
    dismissed: frozenset[str] = frozenset()


def evaluate_rules(d: Declaration, facts: Facts) -> list[Finding]:
    found = [Finding("DEC", PENDING, p) for p in d.problems]
    found += _organization(d)
    for t in d.treatments:
        for rule in (_purpose, _basis, _anonymized, _minors, _retention, _automated, _sharing,
                     _security):
            found += [Finding(f.requirement, f.status, f.message, t.name, f.evidence)
                      for f in rule(t, facts)]
    found += _coverage(d, facts)
    found += _providers(d, facts)
    found += _what_is_sent(d, facts)
    found += _small_agent(d, facts)
    order = {CONTRADICTION: 0, CONFIRM: 1, PENDING: 2}
    return sorted(found, key=lambda f: order[f.status])


# ── helpers ───────────────────────────────────────────────────────────────────

def _columns(t: Treatment, facts: Facts) -> Iterator[tuple[str, dict]]:
    for f in facts.files.get(t.name, []):
        for c in f["personalColumns"]:
            yield f["path"], c


def _evidence(t: Treatment, facts: Facts, categories=None, sensitive: bool = False) -> list[str]:
    out = [f"{path}: {c['column']}" for path, c in _columns(t, facts)
           if (sensitive and c["sensitive"]) or (categories and c["category"] in categories)]
    wanted = SENSITIVE_CATEGORIES if sensitive else {
        k for k, ids in CATEGORIES.items() if categories and ids & categories}
    return out + [f"declarado: {c}" for c in t.categories if c in wanted]


def same_party(declared: str, provider: str) -> bool:
    """"openai" or "OpenAI, Inc." match "OpenAI"; "AWS" matches "AWS (Bedrock)"."""
    a, b = company_words(declared), company_words(provider)
    whole = "".join(normalize(provider).split("_"))                       # "Eleven Labs" is "ElevenLabs"
    if len(whole) >= 5 and not a & {"azure", "aws", "microsoft"} and whole in "".join(normalize(declared).split("_")):
        return True
    a -= {"inc", "llc", "ltda", "sa", "api", "ai"}
    b -= {"ai", "api"}
    for names in (a, b):
        if "azure" in names:
            names.discard("openai")     # Azure OpenAI is a contract with Microsoft
    return bool(a) and bool(b) and (a <= b or b <= a)


# ── rules for one treatment ───────────────────────────────────────────────────

def _purpose(t: Treatment, facts: Facts) -> Iterator[Finding]:
    if not t.purpose:
        yield Finding("PRI-1", PENDING, "Falta a finalidade.")
    elif normalize(t.purpose) in _GENERIC_PURPOSES or len(t.purpose.split()) < 3 or len(
            set(normalize(t.purpose).split("_")) - _VAGUE) < 1:
        yield Finding("PRI-1", PENDING, f"A finalidade \"{t.purpose[:60]}\" é genérica demais. "
                                        "Diga para quê, com quais dados e para quem.")


def _basis(t: Treatment, facts: Facts) -> Iterator[Finding]:
    sensitive = _evidence(t, facts, sensitive=True)
    if t.anonymized:
        return
    if not t.basis:
        if "base_legal" not in t.unclear:
            yield Finding("BAS-1", PENDING, "Falta a base legal.")
    elif t.basis not in BASES_ART_7 and not sensitive:
        yield Finding("BAS-1", CONTRADICTION,
                      f"A base {t.basis} só existe para dados sensíveis (art. 11), e nenhum foi "
                      "encontrado ou declarado.")
    if sensitive:
        basis = t.sensitive_basis or t.basis
        if basis and basis not in BASES_ART_11 and "base_legal_sensiveis" not in t.unclear:
            hint = " No art. 11, o contrato entra em exercicio_direitos." if basis == "contrato" else ""
            yield Finding("BAS-2", CONTRADICTION,
                          f"Há dado sensível, mas {basis} não está entre as bases do art. 11.{hint}",
                          evidence=sensitive)
    used = {t.basis, t.sensitive_basis}
    if "consentimento" in used:
        missing = [k for k in ("prova", "revogacao") if not str(t.consent.get(k) or "").strip()]
        if missing:
            yield Finding("BAS-5", PENDING, "A base é consentimento: informe em consentimento "
                                            f"{' e '.join(missing)}.")
    if "legitimo_interesse" in used and not t.interest_assessment:
        yield Finding("BAS-7", PENDING, "A base é legítimo interesse: informe onde está a "
                                        "avaliação (avaliacao_legitimo_interesse).")


def _anonymized(t: Treatment, facts: Facts) -> Iterator[Finding]:
    if not t.anonymized:
        return
    found = _evidence(t, facts, IDENTIFYING)
    if found:
        hashed = any("hash" in e.lower() for e in found)
        extra = (" Hash de CPF se reverte testando todos os números possíveis." if hashed else "")
        yield Finding("ESC-6", CONTRADICTION, "Declarado como anonimizado, mas há dado que "
                                              f"identifica a pessoa.{extra}", evidence=found)


def _minors(t: Treatment, facts: Facts) -> Iterator[Finding]:
    if t.minors is None:
        if "ha_menores" in t.unclear:
            return
        found = _evidence(t, facts, {"birth"})
        if found:
            yield Finding("CRI-1", PENDING, "Há idade ou data de nascimento. Informe se há "
                                            "crianças ou adolescentes (ha_menores).", evidence=found)
    elif t.minors:
        if not t.best_interest:
            yield Finding("CRI-1", PENDING, "Há menores: explique como o melhor interesse foi "
                                            "avaliado (melhor_interesse).")
        if "consentimento" in {t.basis, t.sensitive_basis} and not t.consent.get("responsavel"):
            yield Finding("CRI-2", PENDING, "Há menores e a base é consentimento: informe como o "
                                            "responsável consente (consentimento.responsavel).")


def _retention(t: Treatment, facts: Facts) -> Iterator[Finding]:
    if t.anonymized:
        return
    if t.keep_until is None and not t.keep_rule and "retencao_ate" in t.unclear:
        return
    if t.keep_until is None and not t.keep_rule:
        yield Finding("RET-1", PENDING, "Falta até quando os dados serão guardados (retencao_ate) "
                                        "ou o critério (retencao_criterio).")
    elif t.keep_until and t.keep_until < facts.today:
        files = [f["path"] for f in facts.files.get(t.name, [])]
        if files:
            yield Finding("RET-1", CONTRADICTION, f"O prazo venceu em {t.keep_until:%d/%m/%Y}, mas "
                                                  "os arquivos ainda estão no projeto.", evidence=files)
        else:
            yield Finding("RET-1", CONFIRM, f"O prazo venceu em {t.keep_until:%d/%m/%Y}. Confirme "
                                            "se os dados foram eliminados.")


def _automated(t: Treatment, facts: Facts) -> Iterator[Finding]:
    if t.automated is None and not t.anonymized and "decisao_automatizada" not in t.unclear:
        yield Finding("DIR-11", PENDING, "Informe se o modelo decide algo sobre a pessoa sem "
                                         "revisão humana (decisao_automatizada).")
    if t.automated and not t.review_channel:
        yield Finding("DIR-11", PENDING, "Há decisão automatizada: informe como a pessoa pede "
                                         "revisão (decisao_automatizada.canal_revisao).")


def _sharing(t: Treatment, facts: Facts) -> Iterator[Finding]:
    # A file of this treatment that the code sends to someone the treatment does not name
    paths = {f["path"] for f in facts.files.get(t.name, [])}
    sent: dict[str, list[str]] = {}
    for c in facts.calls:
        if any(f["source"] in paths for f in c["personalFields"]) and not any(
                same_party(s.who, c["provider"]) for s in t.sharing):
            sent.setdefault(c["provider"], []).append(f"{c['file']}:{c['line']}")
    for provider, evidence in sorted(sent.items()):
        yield Finding("DIR-7", CONFIRM,
                      f"O código envia estes dados a {provider}, que não está em "
                      "compartilhado_com deste tratamento.", evidence=evidence)
    for s in t.sharing:
        if not s.country and "pais" not in s.unclear:
            yield Finding("TRA-1", PENDING, f"Informe o país de {s.who}.")
        calls = [c for c in facts.calls if same_party(s.who, c.get("likelyProvider") or c["provider"])]
        based = {c["providerCountry"] for c in calls if c["providerCountry"]}
        if s.country == "BR" and based - {"BR"}:
            yield Finding("TRA-1", CONFIRM, f"{s.who} foi declarado no Brasil, mas a empresa é "
                                            f"sediada em {', '.join(country_name(x) for x in sorted(based))}. Em pais vai o da empresa; "
                                            "onde os dados são processados vai em processado_em.")
        yield from _place(s, calls)


def _place(s: Sharing, calls: list[dict]) -> Iterator[Finding]:
    """Where the data is processed is in the contract; the code only shows the region it asks for."""
    regions: dict[str, list[str]] = {}
    for c in calls:
        if c.get("regionCountry"):
            regions.setdefault(c["region"], []).append(f"{c['file']}:{c['line']}")
    published = next((PUBLISHED[c["provider"]] for c in calls if c["provider"] in PUBLISHED), None)
    if not s.processed:
        if "processado_em" not in s.unclear and s.country != "BR":
            hint = f" O código usa a região {', '.join(sorted(regions))}." if regions else (
                f" Página oficial da empresa sobre isso: {published.url}" if published else "")
            yield Finding("TRA-1", PENDING, f"Informe onde {s.who} processa os dados (processado_em), segundo o contrato ou a conta.{hint}")
    else:
        places = {c["region"]: c["regionCountry"] for c in calls if c.get("regionCountry")}
        other = {r: p for r, p in places.items() if not _covers(s.processed, p)}
        if other:
            named = ", ".join(f"{r} ({country_name(p)})" for r, p in sorted(other.items()))
            yield Finding("TRA-1", CONFIRM, f"Declarado que {s.who} processa os dados em {', '.join(country_name(p) for p in s.processed)}, mas o código "
                                            f"usa a região {named}.", evidence=[e for r in sorted(other) for e in regions[r]][:5])
        if published and published.kind_on(date.today()) == FIXED and any(not c.get("region") for c in calls) and not _covers(s.processed, published.processed):
            yield Finding("TRA-1", CONFIRM, f"Declarado que {s.who} processa os dados em {', '.join(country_name(p) for p in s.processed)}, mas o código não "
                                            f"escolhe região e a empresa publica que, nesse caso, processa em {country_name(published.processed)}.",
                          evidence=[f"{published.url} ({published.read})"])
    yield from _transfer(s)


def _covers(declared: list[str], place: str) -> bool:
    return place in declared or "global" in declared or place in ADEQUATE_COUNTRIES and "EU" in declared or (
        place == "EU" and all(p in ADEQUATE_COUNTRIES for p in declared))


def _transfer(s: Sharing) -> Iterator[Finding]:
    places = s.processed or ([s.country] if s.country else [])
    abroad = [p for p in places if p != "BR"]
    if not places or "mecanismo" in s.unclear:
        return
    if s.mechanism == "sem_transferencia":
        if abroad:
            yield Finding("TRA-1", CONTRADICTION, f"Declarado sem transferência, mas {s.who} processa os dados fora do Brasil "
                                                  f"({', '.join(country_name(p) for p in abroad)}).")
    elif not s.mechanism:
        if abroad and not s.processed:
            yield Finding("TRA-1", PENDING, f"{s.who} fica fora do Brasil ({country_name(abroad[0])}): informe o mecanismo da transferência.")
        elif abroad:
            yield Finding("TRA-1", PENDING, f"{s.who} processa os dados fora do Brasil ({', '.join(country_name(p) for p in abroad)}): informe o "
                                            "mecanismo da transferência.")
        elif s.country not in (None, "BR"):
            yield Finding("TRA-1", PENDING, f"{s.who} é de fora, mesmo processando no Brasil: confirme no contrato se alguém tem acesso de outro país. "
                                            "Se tiver, informe o mecanismo; se não, use sem_transferencia.")
    elif s.mechanism == "pais_adequado" and (wrong := [p for p in abroad if p not in ADEQUATE_COUNTRIES]):
        yield Finding("TRA-2", CONTRADICTION, f"{', '.join(country_name(p) for p in wrong)} não está na lista de países "
                                              "reconhecidos como adequados que o veribom conhece "
                                              "(União Europeia, Islândia, Liechtenstein e Noruega).")


def _security(t: Treatment, facts: Facts) -> Iterator[Finding]:
    in_git = [f["path"] for f in facts.files.get(t.name, [])
              if f.get("trackedByGit") and f["personalColumns"]]
    if in_git:
        yield Finding("SEG-1", CONFIRM, "Arquivo com dados pessoais salvo no Git: quem tem acesso "
                                        "ao repositório tem acesso aos dados, e apagá-lo não o "
                                        "remove do histórico.", evidence=in_git)
    if facts.missing.get(t.name) and not t.categories:
        yield Finding("DEC", PENDING, "Os dados declarados não estão no projeto. Informe o que "
                                      "contêm em categorias.", evidence=facts.missing[t.name])


# ── rules for the whole project ───────────────────────────────────────────────

def _organization(d: Declaration) -> Iterator[Finding]:
    if not d.role and "papel" not in d.unclear:
        yield Finding("GOV-0", PENDING, "Informe o papel: controlador ou operador.")
    if not d.officer:
        if not d.small:
            yield Finding("GOV-4", PENDING, "Informe o encarregado (nome e contato).")
        elif not d.subject_channel:
            yield Finding("ESP-1", PENDING, "Pequeno porte dispensa o encarregado, mas exige um "
                                            "canal de contato (canal_titular).")
    if not d.treatments:
        yield Finding("ESC-3", PENDING, "Nenhum tratamento de dados foi declarado.")


def _coverage(d: Declaration, facts: Facts) -> Iterator[Finding]:
    for f in facts.undeclared_files:
        yield Finding("ESC-3", PENDING, "Arquivo com dados pessoais fora da declaração.",
                      evidence=[f"{f['path']}: {', '.join(c['column'] for c in f['personalColumns'][:6])}"])


def _providers(d: Declaration, facts: Facts) -> Iterator[Finding]:
    """LLM providers the code calls and the declaration does not mention."""
    by_provider: dict[str, list[dict]] = {}
    for c in facts.calls:
        by_provider.setdefault(c["provider"], []).append(c)
    for provider, calls in sorted(by_provider.items()):
        if provider == UNKNOWN:
            open_ones = [c for c in calls if c["content"] != "fixed" and "declaredBy" not in c]
            if open_ones:
                yield Finding("DIR-7", CONFIRM, "O código envia conteúdo a uma IA que o veribom não identificou. Diga qual é em "
                              "compartilhado_com, com o arquivo em onde.", evidence=[f"{c['file']}:{c['line']}" for c in open_ones[:5]])
            continue
        personal = [c for c in calls if c["content"] == "personal"]
        evidence = [f"{c['file']}:{c['line']}" + (
            f" ({', '.join(_SENT_BY_PEOPLE.get(f['field'], f['field']) for f in c['personalFields'][:4])})" if c["personalFields"] else "")
            for c in (personal or calls)[:5]]
        shared = any(same_party(s.who, provider) for t in d.treatments for s in t.sharing)
        denied = next((who for who in d.no_personal_data if same_party(who, provider)), None)
        if denied and personal:
            yield Finding("DIR-7", CONFIRM, f"Declarado que {provider} não recebe dados pessoais, "
                                            "mas o código parece enviar.", evidence=evidence)
        elif denied and facts.user_input != "ignore" and (people := [c for c in calls if c["content"] == "user_content" and _linked(c)]):
            yield Finding("DIR-7", CONFIRM, f"Declarado que {provider} não recebe dados pessoais, mas o código envia o que as pessoas "
                          "digitam, falam ou mandam, e ali pode haver. Se elas não mandam, responda user_input: ignore no aibom.yaml.",
                          evidence=[f"{c['file']}:{c['line']}" for c in people[:5]])
        elif not shared and not denied:
            if all(c["content"] == "fixed" for c in calls):
                continue
            abroad = calls[0]["providerCountry"] not in (None, "BR")
            what = "parece enviar dados pessoais" if personal else "envia conteúdo"
            yield Finding("TRA-1" if abroad else "DIR-7", CONFIRM,
                          f"O código {what} a {provider}"
                          + (f", empresa sediada em {country_name(calls[0]['providerCountry'])}" if abroad else "")
                          + ", e isso não foi declarado. Inclua em compartilhado_com ou em "
                            "apis_sem_dados_pessoais.", evidence=evidence)
    for provider, files in sorted(facts.seen_only.items()):
        if provider == UNKNOWN:
            continue             # nothing to declare: neither who it is nor what it gets
        if not any(same_party(s.who, provider) for t in d.treatments for s in t.sharing) and not any(
                same_party(who, provider) for who in d.no_personal_data):
            yield Finding("DIR-7", CONFIRM, f"O projeto usa {provider}, e isso não foi declarado. O "
                                            "que é enviado não pôde ser analisado.", evidence=files[:5])


def _linked(call: dict) -> bool:
    return any(o.get("linked", True) for o in call.get("userContent", [])) or not call.get("userContent")


def _what_is_sent(d: Declaration, facts: Facts) -> Iterator[Finding]:
    """What the code sends to each company, against the kinds of data of the treatments that share with it."""
    companies = sorted({c["provider"] for c in facts.calls if c["provider"] != UNKNOWN})
    for provider in companies:
        sharing = [t for t in d.treatments if any(same_party(s.who, provider) for s in t.sharing)]
        if not sharing:
            continue
        calls = [c for c in facts.calls if c["provider"] == provider]
        # Data that comes from a declared file is in the declaration already
        known = {c["category"] for t in sharing for _, c in _columns(t, facts)} | {
            i for t in sharing for name in t.categories for i in CATEGORIES[name]}
        sent: dict[str, list[str]] = {}
        for c in calls:
            for f in c["personalFields"]:
                if f["category"] not in known:
                    sent.setdefault(f["category"], []).append(f"{c['file']}:{c['line']} ({f['field']})")
        for sensitive in (True, False):
            names = {name: ids for name, ids in CATEGORIES.items() if (name in SENSITIVE_CATEGORIES) == sensitive and ids & set(sent)}
            if names:
                evidence = list(dict.fromkeys(e for ids in names.values() for i in ids for e in sent.get(i, [])))[:5]
                extra = " É dado sensível: a base precisa estar no art. 11." if sensitive else ""
                yield Finding("BAS-2" if sensitive else "ESC-3", CONFIRM, f"O código parece enviar {', '.join(sorted(names))} a {provider}, e "
                              f"nenhum tratamento declara isso em categorias.{extra}", evidence=evidence)
        people = [c for c in calls if c["content"] in ("user_content", "personal") and c.get("userContent") and _linked(c)]
        where = [f"{c['file']}:{c['line']}" for c in people[:5]]
        if not people or facts.user_input == "ignore":
            continue
        if facts.about_health and "health" not in known | set(sent) and "saude" not in facts.dismissed:
            yield Finding("BAS-2", CONFIRM, f"O projeto parece ser da área de saúde e envia a {provider} o que as pessoas digitam, falam ou mandam. "
                          "Se houver dado de saúde, declare a categoria saude e uma base do art. 11. Se não houver, explique em nao_pessoais "
                          "(campo: saude).", evidence=where)
        for t in sharing:
            if t.anonymized and len(sharing) == 1:
                yield Finding("ESC-6", CONFIRM, f"Declarado como anonimizado, mas o código envia a {provider} o que as pessoas digitam, falam ou "
                              "mandam, e ali pode haver algo que as identifique.", t.name, where)


def _small_agent(d: Declaration, facts: Facts) -> Iterator[Finding]:
    if not d.small:
        return
    for t in d.treatments:
        if t.anonymized:
            continue
        reasons = []
        if _evidence(t, facts, sensitive=True):
            reasons.append("dado sensível")
        if t.minors:
            reasons.append("dados de crianças ou adolescentes")
        if t.automated:
            reasons.append("decisão automatizada")
        if not reasons:
            continue
        why = ", ".join(reasons)
        if t.large_scale:
            yield Finding("ESP-2", CONFIRM, f"Declarado pequeno porte, mas com larga escala e {why}: "
                                            "pode ser alto risco, e aí as regras simplificadas "
                                            "não valem.", t.name)
        elif t.large_scale is None:
            yield Finding("ESP-2", PENDING, f"Pequeno porte com {why}: informe se o tratamento é em "
                                            "larga_escala.", t.name)
