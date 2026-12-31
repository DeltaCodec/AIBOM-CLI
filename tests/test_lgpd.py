"""Tests for the LGPD declaration and its rules. All data and companies are made up."""
import json
from datetime import date

import pytest
import yaml
from click.testing import CliRunner

from aibom.cli import main
from aibom.compliance.lgpd import apply_declaration, draft_section
from aibom.compliance.lgpd.rules import same_party
from aibom.compliance.verdict import evaluate

TODAY = date(2026, 12, 30)


def column(name, category, sensitive=False):
    return {"column": name, "category": category, "label": category, "sensitive": sensitive,
            "evidence": "column name"}


def data_file(path="data/clientes.csv", *columns, git=False):
    return {"path": path, "status": "analyzed", "reason": "", "freeTextColumns": [],
            "personalColumns": list(columns) or [column("cpf", "document")], "trackedByGit": git}


def call(provider="OpenAI", content="personal", country="US", source="", field="cpf"):
    fields = [{"field": field, "category": "document", "label": "", "sensitive": False,
               "source": source, "seenAt": "a.py:1"}] if content == "personal" else []
    return {"file": "a.py", "line": 1, "provider": provider, "providerCountry": country,
            "content": content, "personalFields": fields, "model": None}


GOOD = """
papel: controlador
encarregado: {nome: Ana, contato: dpo@example.com}
tratamentos:
  - nome: crédito
    dados: data/clientes.csv
    finalidade: Estimar o risco de inadimplência dos clientes atuais
    base_legal: protecao_credito
    retencao_ate: 2027-12-31
    decisao_automatizada: false
"""


def run(bom, declaration=GOOD, **changes):
    """Apply a declaration; *changes* replace fields of its first treatment."""
    section = yaml.safe_load(declaration)
    if changes:
        section["tratamentos"][0].update(changes)
    bom = {"summary": {}, "elements": [], "personalData": [], "llmApiCalls": [], **bom}
    apply_declaration(bom, section, TODAY)
    return bom


def found(bom):
    return {(f["requirement"], f["status"]) for f in bom["lgpd"]["findings"]}


def test_complete_declaration_has_no_findings():
    bom = run({"personalData": [data_file()]})
    assert found(bom) == set()
    assert evaluate(bom).overall == "COMPLIANT"


@pytest.mark.parametrize("basis,ok", [
    ("legitimo_interesse", False), ("protecao_credito", False), ("contrato", False),
    ("consentimento", True), ("tutela_saude", True), ("Tutela da Saúde", True),
])
def test_sensitive_data_needs_a_basis_from_article_11(basis, ok):
    bom = run({"personalData": [data_file("data/clientes.csv", column("diagnostico", "health", True))]},
              base_legal=basis)
    assert (("BAS-2", "contradiction") not in found(bom)) or not ok
    if not ok:
        assert found(bom) & {("BAS-2", "contradiction"), ("DEC", "pending")}


def test_separate_basis_for_sensitive_data():
    files = {"personalData": [data_file("data/clientes.csv", column("cpf", "document"),
                                        column("diagnostico", "health", True))]}
    assert found(run(files, base_legal="contrato", base_legal_sensiveis="tutela_saude")) == set()


def test_basis_that_exists_only_for_sensitive_data():
    bom = run({"personalData": [data_file()]}, base_legal="prevencao_fraude")
    assert found(bom) == {("BAS-1", "contradiction")}


def test_anonymised_file_with_identifier():
    bom = run({"personalData": [data_file("data/clientes.csv", column("cpf_hash", "document"))]},
              anonimizado=True)
    finding, = bom["lgpd"]["findings"]
    assert (finding["requirement"], finding["status"]) == ("ESC-6", "contradiction")
    assert "Hash de CPF" in finding["message"]
    assert evaluate(bom).overall == "ACTION REQUIRED"


@pytest.mark.parametrize("changes,expected", [
    ({"finalidade": ""}, ("PRI-1", "pending")),
    ({"finalidade": "Treinar IA"}, ("PRI-1", "pending")),
    ({"base_legal": None}, ("BAS-1", "pending")),
    ({"base_legal": "consentimento"}, ("BAS-5", "pending")),
    ({"base_legal": "legitimo_interesse"}, ("BAS-7", "pending")),
    ({"retencao_ate": None}, ("RET-1", "pending")),
    ({"retencao_ate": date(2026, 1, 1)}, ("RET-1", "contradiction")),
    ({"ha_menores": True}, ("CRI-1", "pending")),
    ({"decisao_automatizada": None}, ("DIR-11", "pending")),
    ({"decisao_automatizada": {"usa": True}}, ("DIR-11", "pending")),
    ({"compartilhado_com": ["Parceiro"]}, ("TRA-1", "pending")),
    ({"compartilhado_com": [{"quem": "X", "pais": "US"}]}, ("TRA-1", "pending")),
    ({"compartilhado_com": [{"quem": "X", "pais": "US", "processado_em": "US", "mecanismo": "pais_adequado"}]},
     ("TRA-2", "contradiction")),
])
def test_treatment_rules(changes, expected):
    assert found(run({"personalData": [data_file()]}, **changes)) == {expected}


@pytest.mark.parametrize("sharing", [
    {"quem": "X", "pais": "BR"}, {"quem": "X", "pais": "PT", "processado_em": "PT", "mecanismo": "pais_adequado"},
    {"quem": "X", "pais": "US", "processado_em": "US", "mecanismo": "clausulas_padrao"},
    {"quem": "X", "pais": False, "processado_em": False, "mecanismo": "pais_adequado"},     # YAML turns NO into false
])
def test_accepted_sharing(sharing):
    assert found(run({"personalData": [data_file()]}, compartilhado_com=[sharing])) == set()


def test_consent_from_a_guardian():
    consent = {"prova": "banco de aceites", "revogacao": "app"}
    bom = run({"personalData": [data_file()]}, base_legal="consentimento", consentimento=consent,
              ha_menores=True, melhor_interesse="parecer 12")
    assert found(bom) == {("CRI-2", "pending")}


def test_birth_date_raises_the_question_about_minors():
    bom = run({"personalData": [data_file("data/clientes.csv", column("nascimento", "birth"))]})
    assert found(bom) == {("CRI-1", "pending")}


def test_undeclared_file_and_file_in_git():
    bom = run({"personalData": [data_file(git=True), data_file("outro.csv")]})
    assert found(bom) == {("SEG-1", "confirm"), ("ESC-3", "pending")}
    assert evaluate(bom).overall == "NEEDS ATTENTION"


def test_undeclared_provider():
    assert found(run({"personalData": [data_file()], "llmApiCalls": [call()]})) == {("TRA-1", "confirm")}
    maritaca = call("Maritaca AI", country="BR")
    assert found(run({"personalData": [data_file()], "llmApiCalls": [maritaca]})) == {("DIR-7", "confirm")}
    for harmless in (call(content="fixed"), call("local model", country=None)):
        assert found(run({"personalData": [data_file()], "llmApiCalls": [harmless]})) == set()


def test_declared_provider_covers_the_call():
    sharing = [{"quem": "openai", "pais": "US", "processado_em": "US", "mecanismo": "clausulas_padrao"}]
    bom = run({"personalData": [data_file()], "llmApiCalls": [call(source="data/clientes.csv")]},
              compartilhado_com=sharing)
    assert found(bom) == set()
    verdict = evaluate(bom)
    assert verdict.overall == "COMPLIANT"
    # It must not say that nothing was found
    text = {r.label: r.text for r in verdict.rows}
    assert "covered by" in text["LLM APIs"] and "covered by" in text["Privacy"]


def test_file_sent_by_a_treatment_that_does_not_say_so():
    section = yaml.safe_load(GOOD)
    section["tratamentos"].append({
        **section["tratamentos"][0], "nome": "outro", "dados": "b.csv",
        "compartilhado_com": [{"quem": "OpenAI", "pais": "US", "processado_em": "US", "mecanismo": "clausulas_padrao"}]})
    bom = run({"personalData": [data_file(), data_file("b.csv")],
               "llmApiCalls": [call(source="data/clientes.csv")]}, yaml.safe_dump(section))
    assert [(f["requirement"], f["treatment"]) for f in bom["lgpd"]["findings"]] == [("DIR-7", "crédito")]


def test_provider_declared_without_personal_data():
    declaration = GOOD + "apis_sem_dados_pessoais:\n  - {quem: OpenAI, motivo: só textos públicos}\n"
    files = {"personalData": [data_file()]}
    assert found(run({**files, "llmApiCalls": [call(content="undetermined")]}, declaration)) == set()
    assert found(run({**files, "llmApiCalls": [call()]}, declaration)) == {("DIR-7", "confirm")}


def test_field_reviewed_as_not_personal():
    declaration = GOOD + "nao_pessoais:\n  - {campo: cpf, motivo: código do produto}\n"
    bom = run({"personalData": [data_file()], "llmApiCalls": [call()]}, declaration)
    assert bom["lgpd"]["dismissed"] == [
        {"field": "cpf", "reason": "código do produto", "occurrences": 2}]
    # The call is no longer an alert, but its content is still unknown
    assert bom["llmApiCalls"][0]["content"] == "undetermined"
    no_reason = run({"personalData": [data_file()]}, GOOD + "nao_pessoais: [cpf]\n")
    assert ("DEC", "pending") in found(no_reason) and no_reason["lgpd"]["dismissed"] == []


def test_small_agent():
    small = GOOD.replace("encarregado: {nome: Ana, contato: dpo@example.com}", "pequeno_porte: true")
    files = {"personalData": [data_file("data/clientes.csv", column("diagnostico", "health", True))]}
    assert ("ESP-1", "pending") in found(run(files, small))
    small += "canal_titular: privacidade@example.com\n"
    assert found(run(files, small, base_legal="tutela_saude")) == {("ESP-2", "pending")}
    assert found(run(files, small, base_legal="tutela_saude", larga_escala=True)) == {("ESP-2", "confirm")}
    assert found(run(files, small, base_legal="tutela_saude", larga_escala=False)) == set()


def test_data_outside_the_project():
    bom = run({}, dados="s3://bucket/x")
    assert found(bom) == {("DEC", "pending")}
    bom = run({}, dados="s3://bucket/x", categorias=["saude"], base_legal="legitimo_interesse",
              avaliacao_legitimo_interesse="doc 1")
    assert found(bom) == {("BAS-2", "contradiction")}


@pytest.mark.parametrize("section", [
    None, [], "x", 3, {}, {"tratamentos": "x"}, {"tratamentos": [None, 1, "a", {}]},
    {"encarregado": "Ana"}, {"papel": ["a"]}, {"tratamentos": [{"dados": {"a": 1}, "finalidade": 5}]},
    {"tratamentos": [{"compartilhado_com": [None, 1, {}, {"quem": "X", "pais": "Brasil"}]}]},
    {"tratamentos": [{"retencao_ate": "amanhã", "ha_menores": "talvez", "base_legal": "outra"}]},
    {"tratamentos": [{"decisao_automatizada": "sim", "consentimento": "sim"}]}, {1: 2},
])
def test_malformed_sections_are_reported_not_raised(section):
    bom = {"personalData": [data_file()], "llmApiCalls": [call()], "summary": {}, "elements": []}
    apply_declaration(bom, section, TODAY)
    assert bom["lgpd"]["findings"]
    json.dumps(bom)


def test_typo_is_reported():
    bom = run({"personalData": [data_file()]}, base_lega="contrato")
    assert "base_lega" in bom["lgpd"]["findings"][0]["message"]


@pytest.mark.parametrize("a,b,same", [
    ("OpenAI, Inc.", "OpenAI", True), ("AWS", "AWS (Bedrock)", True), ("mistral", "Mistral AI", True),
    ("Azure", "Microsoft (Azure OpenAI)", True), ("Azure OpenAI", "Microsoft (Azure OpenAI)", True),
    ("OpenAI", "Microsoft (Azure OpenAI)", False), ("Google", "OpenAI", False), ("AI", "OpenAI", False),
    ("xAI", "OpenAI", False), ("", "OpenAI", False),
])
def test_same_party(a, b, same):
    assert same_party(a, b) is same


def test_draft_is_valid_yaml_with_nothing_answered():
    odd = data_file('a "b": #c.csv', column("nome\ncompleto #1", "name"), column("cid", "health", True))
    bom = {"personalData": [odd], "llmApiCalls": [call()]}
    section = yaml.safe_load(draft_section(bom))["lgpd"]
    treatment, = section["tratamentos"]
    assert treatment["dados"] == 'a "b": #c.csv'
    assert treatment["base_legal"] is None and section["papel"] is None
    bom = run({"personalData": [odd]}, yaml.safe_dump(section))
    assert "DEC" not in {r for r, _ in found(bom)}
    yaml.safe_load(draft_section({}))


class TestCommand:
    @pytest.fixture(autouse=True)
    def project(self, tmp_path, monkeypatch):
        monkeypatch.setenv("HOME", str(tmp_path / "home"))
        (tmp_path / "home").mkdir()
        (tmp_path / "p").mkdir()
        (tmp_path / "p" / "clientes.csv").write_text("nome,cpf\n")
        (tmp_path / "p" / "requirements.txt").write_text("")
        monkeypatch.chdir(tmp_path)
        self.config = tmp_path / "p" / "aibom.yaml"

    def test_init_keeps_the_existing_file(self):
        self.config.write_text("project:\n  name: x   # mine")
        assert CliRunner().invoke(main, ["lgpd", "init", "p"]).exit_code == 0
        text = self.config.read_text()
        assert text.startswith("project:\n  name: x   # mine\n") and set(yaml.safe_load(text)) == {
            "project", "lgpd"}
        assert CliRunner().invoke(main, ["lgpd", "init", "p"]).exit_code == 1
        assert self.config.read_text() == text

    def test_init_does_not_touch_an_unreadable_file(self):
        self.config.write_text("a: [")
        assert CliRunner().invoke(main, ["lgpd", "init", "p"]).exit_code == 1
        assert self.config.read_text() == "a: ["

    def scan(self, *options):
        result = CliRunner().invoke(main, ["scan", "p", "--no-hub", "--no-cve", "--no-cache", "-o", "b.json", *options])
        assert result.exit_code == 0, result.output
        return result.output

    def test_scan_uses_the_config_of_the_scanned_project(self):
        assert "veribom lgpd init" in self.scan()
        CliRunner().invoke(main, ["lgpd", "init", "p"])
        assert "The legal basis is missing" in self.scan("--details")

    def test_unreadable_declaration_is_not_ignored(self):
        self.config.write_text("lgpd: [")
        assert "nothing declared in it was used" in self.scan("--details").replace("\n", " ")


def test_expired_data_that_is_not_in_the_project():
    bom = run({}, dados=None, categorias=["nome"], retencao_ate=date(2026, 1, 1))
    assert found(bom) == {("RET-1", "confirm")}


def test_file_sent_to_an_undeclared_party_is_to_confirm():
    bom = run({"personalData": [data_file()], "llmApiCalls": [call(source="data/clientes.csv")]})
    assert found(bom) == {("DIR-7", "confirm"), ("TRA-1", "confirm")}


def test_foreign_company_declared_in_brazil():
    sharing = [{"quem": "OpenAI", "pais": "BR"}]
    files = {"personalData": [data_file()]}
    assert found(run({**files, "llmApiCalls": [call()]}, compartilhado_com=sharing)) == {("TRA-1", "confirm")}
    unknown = call("unknown provider", country=None)
    sharing = [{"quem": "unknown provider", "pais": "BR"}]
    assert found(run({**files, "llmApiCalls": [unknown]}, compartilhado_com=sharing)) == set()


def test_empty_section_asks_the_basic_questions():
    bom = run({}, "tratamentos: []")
    assert found(bom) == {("GOV-0", "pending"), ("GOV-4", "pending"), ("ESC-3", "pending")}


def sent_call(content="user_content", provider="OpenAI", fields=(), linked=True, **extra):
    return {"provider": provider, "providerCountry": "US", "file": "app.py", "line": 3, "content": content,
            "personalFields": [{"field": n, "category": c, "label": c, "sensitive": s, "source": "", "seenAt": "app.py:3"} for n, c, s in fields],
            "userContent": [{"kind": "typed", "where": "app.py:1", "proven": linked, "linked": linked}]} | extra


def app(calls, summary=None, denied=False, **treatment):
    """A project without data files, whose only treatment shares with OpenAI."""
    section = {"papel": "controlador", "encarregado": {"nome": "Ana", "contato": "dpo@x.br"}, "tratamentos": [{
        "nome": "atendimento", "categorias": ["nome", "contato"], "finalidade": "Responder às perguntas dos clientes no atendimento",
        "base_legal": "contrato", "retencao_ate": "31/12/2099", "decisao_automatizada": "Não",
        "compartilhado_com": [{"quem": "ChatGPT", "pais": "EUA", "processado_em": "Estados Unidos", "mecanismo": "cláusulas-padrão contratuais"}], **treatment}]}
    if denied:
        section["tratamentos"][0].pop("compartilhado_com")
        section["apis_sem_dados_pessoais"] = [{"quem": "OpenAI", "motivo": "só perguntas gerais"}]
    bom = {"personalData": [], "llmApiCalls": calls, "summary": summary or {}}
    apply_declaration(bom, section)
    return bom


def test_free_text_sent_to_a_company_declared_as_receiving_nothing():
    bom = app([sent_call()], denied=True)
    assert found(bom) == {("DIR-7", "confirm")} and "declaredBy" not in bom["llmApiCalls"][0]
    assert found(app([sent_call()], {"userInput": "ignore"}, denied=True)) == set()          # the person said that they send none
    assert found(app([sent_call(linked=False)], denied=True)) == set()                       # not seen: no accusation


def test_kinds_of_data_that_the_code_sends_and_nobody_declared():
    sent = [sent_call("personal", fields=[("symptoms", "health", True), ("resume", "person_document", False)])]
    bom = app(sent)
    assert found(bom) == {("BAS-2", "confirm"), ("ESC-3", "confirm")}
    assert "app.py:3 (symptoms)" in str(bom["lgpd"]["findings"])
    declared = {"categorias": ["saúde", "currículo", "nome"], "base_legal_sensiveis": "tutela da saúde"}
    assert found(app(sent, **declared)) == set()


def test_health_project_that_sends_what_people_type():
    assert found(app([sent_call()], {"aboutHealth": True})) == {("BAS-2", "confirm")}
    assert found(app([sent_call()])) == set()


def test_anonymized_is_doubtful_when_people_write_freely():
    assert found(app([sent_call()], anonimizado=True, categorias=[])) == {("ESC-6", "confirm")}


def test_calls_of_the_tests_are_not_the_product():
    assert found(app([sent_call("personal", fields=[("symptoms", "health", True)], file="tests/test_live.py")])) == set()


def test_ai_that_was_not_identified_can_be_declared():
    calls = [sent_call(provider="unknown provider", providerCountry=None)]
    bom = app(calls)
    assert found(bom) == {("DIR-7", "confirm")} and "unknown provider" not in str(bom["lgpd"]["findings"])
    shared = [{"quem": "Groq", "pais": "US", "processado_em": "US", "mecanismo": "clausulas_padrao", "onde": "app.py"}]
    assert found(app(calls, compartilhado_com=shared)) == set()
    assert found(app([calls[0] | {"likelyProvider": "OpenAI"}])) == set()


@pytest.mark.parametrize("key,value", [
    ("base_legal", "Execução de contrato"), ("base_legal", "cumprimento de obrigação legal"), ("base_legal", "art. 7º, V"), ("base_legal", "contrato de trabalho"), ("base_legal", "Procedimentos preliminares relacionados a contrato"),
    ("categorias", ["mensagens", "fotos", "voz", "profissão"]),
    ("retencao_ate", "31/12/2099"), ("decisao_automatizada", "não, sempre há revisão humana"), ("ha_menores", "n"),
])
def test_answers_as_people_write_them(key, value):
    assert found(app([sent_call()], **{key: value})) == set()


@pytest.mark.parametrize("key,value", [
    ("base_legal", "consentimento ou contrato"), ("base_legal", "sem consentimento"), ("base_legal", "não sei"), ("base_legal_sensiveis", "talvez"),
    ("retencao_ate", "5 anos"), ("retencao_ate", "31/02/2099"), ("ha_menores", "não sei"), ("ha_menores", "talvez"),
])
def test_an_unclear_answer_is_asked_again_and_not_guessed(key, value):
    """And it is said once: an answer that was not understood is not a missing one."""
    assert [f["requirement"] for f in app([sent_call()], **{key: value})["lgpd"]["findings"]] == ["DEC"]


def test_company_names():
    from aibom.compliance.lgpd.rules import same_party
    for declared, provider in (("Eleven Labs", "ElevenLabs"), ("ChatGPT", "OpenAI"), ("Open AI", "OpenAI"), ("Claude", "Anthropic"), ("Gemini", "Google"), ("Amazon", "AWS (Bedrock)"),
                               ("Azure OpenAI", "Microsoft (Azure OpenAI)")):
        assert same_party(declared, provider), declared
    for declared, provider in (("OpenAI", "Microsoft (Azure OpenAI)"), ("Claude na AWS", "Anthropic"), ("AI", "OpenAI"), ("OpenRouter", "OpenAI")):
        assert not same_party(declared, provider), declared


@pytest.mark.parametrize("purpose,ok", [("melhorar os nossos serviços", False), ("uso interno da empresa", False), ("análise de dados dos funcionários", False), ("Prever cancelamento de assinaturas", True)])
def test_vague_purpose(purpose, ok):
    assert (("PRI-1", "pending") not in found(app([sent_call()], finalidade=purpose))) == ok


def shared(processed, mechanism="clausulas_padrao", region=None, country="US"):
    from aibom.scanner.regions import place_of
    calls = [sent_call(region=region, regionCountry=place_of(region))]
    entry = {"quem": "OpenAI", "pais": country, "processado_em": processed, "mecanismo": mechanism}
    return found(app(calls, compartilhado_com=[entry]))


def test_country_of_the_company_and_place_of_the_data_are_two_answers():
    assert shared(None) == {("TRA-1", "pending")}                                  # the seat does not say where it is processed
    assert shared("US") == shared(["US", "IE"]) == shared("global") == set()
    assert shared("União Europeia", "pais_adequado") == set()
    assert shared("US", "pais_adequado") == shared(["IE", "US"], "pais adequado") == shared("global", "pais_adequado") == {("TRA-2", "contradiction")}


def test_foreign_company_that_processes_in_brazil():
    assert shared("BR", None) == {("TRA-1", "pending")}                             # somebody abroad may have access
    assert shared("BR", "sem transferência") == set()
    assert shared("US", "sem_transferencia") == {("TRA-1", "contradiction")}


def test_region_in_the_code_against_the_declaration():
    assert shared("BR", region="sa-east-1") == shared("EU", region="eu-west-1") == shared("global", region="us-east-1") == set()
    assert shared("BR", region="us-east-1") == shared("BR", region="global") == shared("US", region="eu") == {("TRA-1", "confirm")}


def test_draft_tells_the_region_and_leaves_the_answer_open():
    text = draft_section({"personalData": [], "llmApiCalls": [sent_call(provider="AWS (Bedrock)", region="sa-east-1")]})
    assert 'processado_em: ""' in text and "o código usa a região sa-east-1" in text and yaml.safe_load(text)


def test_companies_seen_only_in_tests_are_not_asked_about():
    from aibom.scanner.llm_apis import SdkUse
    bom = {"personalData": [], "llmApiCalls": [], "summary": {}}
    section = yaml.safe_load(draft_section(bom))["lgpd"]
    apply_declaration(bom, section, sdk_uses=[SdkUse("tests/a.test.ts", "Google", "x"), SdkUse("src/a.ts", "Groq", "x")])
    assert "Groq" in str(bom["lgpd"]["findings"]) and "Google" not in str(bom["lgpd"]["findings"])


def test_declared_place_against_what_the_company_publishes():
    def with_(processed, **call):
        entry = {"quem": "Cohere", "pais": "CA", "processado_em": processed, "mecanismo": "clausulas_padrao"}
        return found(app([sent_call(provider="Cohere", **call)], compartilhado_com=[entry]))
    assert with_("CA") == {("TRA-1", "confirm")} and with_("US") == set()
    assert with_("CA", region="ca", regionCountry="CA") == set()                    # the code chose it
