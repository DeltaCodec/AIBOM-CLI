"""Tests for personal data detection. Every person and number here is made up."""
import json
import subprocess
from types import SimpleNamespace

import pytest

from aibom.compliance.gdpr import flag_gdpr
from aibom.compliance.verdict import evaluate
from aibom.scanner import hub
from aibom.scanner.datasets import (
    _KNOWN_DATASET_META,
    Dataset,
    enrich_datasets_from_model_cards,
    get_provenance_gaps,
    infer_from_model_lineage,
)
from aibom.scanner.deps import scan_dependencies
from aibom.scanner.hub import HFModelCard
from aibom.scanner.personal_data import (
    classify_column,
    classify_table,
    is_valid_cpf,
    scan_personal_data,
)
from aibom.scanner.textfile import read_text

CPF = "529.982.247-25"    # valid check digits, widely used as an example


def scan(tmp_path, name, content, **kwargs):
    path = tmp_path / name
    path.write_bytes(content if isinstance(content, bytes) else content.encode())
    reports = scan_personal_data(str(tmp_path), **kwargs)
    return next((r for r in reports if r.path == name), None)


def found(report):
    return {c.column: c.category for c in report.columns}


@pytest.mark.parametrize("column,category", [
    ("cpf", "document"), ("NR_CPF_CLIENTE", "document"), ("dataNascimento", "birth"),
    ("Data de Nascimento", "birth"), ("Endereço", "address"), ("endereco_ip", "online_id"),
    ("cliente.email", "contact"), ("raça_cor", "race"), ("orientacao_sexual", "sex_life"),
    ("sexo", "demographic"), ("CID10", "health"), ("paciente_diagnostico", "health"),
    ("NM_CANDIDATO", "name"), ("paciente", "name"), ("cpf_cnpj", "document"),
    ("CS_GESTANT", "health"), ("id_benef", "online_id"), ("cargo", "employment"), ("prontuarios", "health"),
    ("curriculo", "person_document"),
    ("partido", "politics"), ("credit_score", "financial"),
])
def test_personal_columns(column, category):
    assert classify_column(column).id == category


@pytest.mark.parametrize("column", [
    "cnpj", "cnpj_empresa", "id_produto", "nome_fornecedor", "email_empresa", "descricao", "preco", "nome_produto", "average",
    "page", "description", "shipment", "trace", "target", "max_gen_len", "net_income_growth", "label", "", "id",
])
def test_other_columns(column):
    assert classify_column(column) is None


def test_name_counts_only_next_to_personal_data(tmp_path):
    assert found(scan(tmp_path, "a.csv", "nome,cpf\nx,y\n")) == {"nome": "name", "cpf": "document"}
    assert found(scan(tmp_path, "b.csv", "nome,preco\nx,1\n")) == {}


def test_windows_export_with_semicolons(tmp_path):
    report = scan(tmp_path, "a.csv", "Endereço;Saúde\nrua;boa\n".encode("cp1252"))
    assert found(report) == {"Endereço": "address", "Saúde": "health"}


def test_missing_header_never_leaks_values(tmp_path):
    report = scan(tmp_path, "a.csv", f"Maria Silva,{CPF},maria@example.com\n")
    assert report.status == "not_analyzed"
    assert CPF not in str(report.to_dict()) and "maria" not in str(report.to_dict()).lower()


def test_broken_json_does_not_leak(tmp_path):
    report = scan(tmp_path, "a.jsonl", '{"cpf": "%s"' % CPF)
    assert report.status == "not_analyzed" and CPF not in str(report.to_dict())


def test_json_config_is_not_a_dataset(tmp_path):
    assert scan(tmp_path, "package.json", '{"name": "x", "email": "a@example.com"}') is None


def test_nested_chat_data(tmp_path):
    line = json.dumps({"messages": [{"role": "user", "content": f"meu CPF é {CPF}"}]})
    report = scan(tmp_path, "chat.jsonl", line)
    assert report.free_text_columns and not report.columns

    report = scan(tmp_path, "chat.jsonl", line, inspect_values=True)
    assert [(c.category, c.evidence) for c in report.columns] == [("document", "values")]
    assert CPF not in str(report.to_dict())


def test_unnamed_cpf_column_needs_value_inspection(tmp_path):
    text = "campo1\n52998224725\n11144477735\n"
    assert found(scan(tmp_path, "a.csv", text)) == {}
    assert found(scan(tmp_path, "a.csv", text, inspect_values=True)) == {"campo1": "document"}


def test_unsupported_format_is_not_clean(tmp_path):
    assert scan(tmp_path, "a.xlsx", b"PK").status == "not_analyzed"


def test_cpf_check_digits():
    assert is_valid_cpf(CPF) and is_valid_cpf("52998224725")
    assert not is_valid_cpf("52998224724") and not is_valid_cpf("11111111111")


def test_git_tracking(tmp_path):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    (tmp_path / "in.csv").write_text("cpf\n")
    subprocess.run(["git", "-C", str(tmp_path), "add", "in.csv"], check=True)
    (tmp_path / "out.csv").write_text("cpf\n")
    tracked = {r.path: r.tracked_by_git for r in scan_personal_data(str(tmp_path))}
    assert tracked == {"in.csv": True, "out.csv": False}


@pytest.mark.parametrize("content,overall", [
    ("cpf,nome\n", "NEEDS ATTENTION"), ("prompt,score\n", "NOT VERIFIED"),
    ("preco,qtd\n", "COMPLIANT"), ("", "NOT VERIFIED"),
])
def test_verdict(tmp_path, minimal_bom, content, overall):
    minimal_bom["personalData"] = [scan(tmp_path, "a.csv", content).to_dict()]
    assert evaluate(minimal_bom).overall == overall


def test_company_and_country_names_are_not_personal():
    names = ["cnpj_ativos", "brasil_municipios", "banco_imagens"]
    assert flag_gdpr([Dataset(name=n, source="local") for n in names]) == []


def test_sensitive_is_separate_from_risk():
    flags = {f.dataset_name: f for f in flag_gdpr(
        [Dataset(name=n, source="local") for n in ("clientes_cpf", "exames_saude")])}
    assert flags["exames_saude"].sensitive and not flags["clientes_cpf"].sensitive


def test_public_web_data_is_covered_by_both_laws():
    for name, meta in _KNOWN_DATASET_META.items():
        assert meta["gdpr_relevant"] == meta["lgpd_relevant"], name


class TestModelLineage:
    """Training data is inferred from a model's name, never from its architecture."""

    @staticmethod
    def infer(name, tags=(), datasets=()):
        model = SimpleNamespace(name=name, source_id=name, inspection=SimpleNamespace(
            architecture="LlamaForCausalLM"))
        card = HFModelCard(model_id=name, tags=list(tags), training_datasets=list(datasets))
        return {d.name for d in infer_from_model_lineage([model], {name: card}, [])}

    def test_same_architecture_is_not_same_data(self):
        assert self.infer("HuggingFaceTB/SmolLM2-1.7B", tags=["llama"]) == set()

    def test_declared_datasets_are_not_mixed_with_guesses(self):
        assert self.infer("neuralmind/bert-base-portuguese-cased", datasets=["brWaC"]) == set()

    def test_family_name_still_matches(self):
        assert "CommonCrawl" in self.infer("Qwen/Qwen2.5-7B")


def test_brazilian_web_corpus_is_flagged():
    card = HFModelCard(model_id="m", training_datasets=["brWaC"])
    found = enrich_datasets_from_model_cards([], [SimpleNamespace(source_id="m")], {"m": card})
    assert found[0].lgpd_relevant and found[0].source_type == "web_scrape"


def test_training_data_of_a_model_does_not_affect_the_verdict(minimal_bom):
    card = HFModelCard(model_id="m", training_datasets=["brWaC"])
    declared = enrich_datasets_from_model_cards([], [SimpleNamespace(source_id="m")], {"m": card})
    guessed = infer_from_model_lineage([SimpleNamespace(name="Qwen/Qwen2.5-7B")], {}, [])
    flags = flag_gdpr(declared + guessed)
    assert [(f.dataset_name, f.origin) for f in flags] == [("brWaC", "model_training")]
    minimal_bom["gdprFlags"] = [{"dataset": f.dataset_name, "riskLevel": f.risk_level,
                                 "origin": f.origin} for f in flags]
    assert evaluate(minimal_bom).overall == "COMPLIANT"


def test_training_data_is_inherited_from_the_base_model(monkeypatch):
    base = HFModelCard(model_id="org/base", training_datasets=["c4"])
    middle = HFModelCard(model_id="org/middle", base_model="org/base")
    hub_cards = {
        "org/chat": HFModelCard(model_id="org/chat", base_model="org/middle"),
        "org/silent": HFModelCard(model_id="org/silent"),
    }
    monkeypatch.setattr(hub, "_RATE_LIMIT_DELAY", 0)
    monkeypatch.setattr(hub, "_fetch_model_card",
                        {"org/base": base, "org/middle": middle}.get)
    hub.inherit_training_datasets(hub_cards)
    assert hub_cards["org/chat"].datasets_from == "org/base"
    models = [SimpleNamespace(name=n, source_id=n) for n in hub_cards]
    assert get_provenance_gaps(models, hub_cards) == ["org/silent"]


@pytest.mark.parametrize("columns,sensitive", [
    ("DIAG_PRINC CID_MORTE RACA_COR SEXO MUNIC_RES", "DIAG_PRINC CID_MORTE RACA_COR"),
    ("age sex cp chol thalach num", "cp chol thalach"),                 # clinical codes, together
    ("cp total", ""), ("orientation width", ""),
    ("age sex religion orientation smokes income", "religion orientation smokes"),
    ("diagnosis allergies treatment_plan ward", "diagnosis allergies treatment_plan"),
    ("treatment_plan ward", ""),
    ("diagnostics diagram accumulated_deficit clinic_name", ""),
])
def test_sensitive_columns_seen_with_the_whole_table(columns, sensitive):
    found = classify_table(columns.split())
    assert {c for c, k in found.items() if k.sensitive} == set(sensitive.split())


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "utf-16", "utf-16-le", "utf-16-be"])
def test_text_files_in_any_encoding(tmp_path, encoding):
    path = tmp_path / "requirements.txt"
    path.write_bytes("requests==2.25.0\r\nflask==2.0.0\r\n".encode(encoding))
    assert read_text(path) == "requests==2.25.0\nflask==2.0.0\n"
    issues = []
    assert {d.name: d.version for d in scan_dependencies(str(tmp_path), issues)} == {
        "requests": "2.25.0", "flask": "2.0.0"} and not issues


@pytest.mark.parametrize("sql,columns", [
    ("INSERT INTO clientes (nome, cpf) VALUES ('Ana', '1'); INSERT INTO produtos (name, price) VALUES ('Mesa', 3);", {"clientes.nome", "clientes.cpf"}),
    ("CREATE TABLE `users` (`id` int(11) NOT NULL, `email` varchar(9), price decimal(5,2), PRIMARY KEY (`id`));\nINSERT INTO `users` VALUES (1,'a@b.c', 2);",
     {"users.email"}),
    ("COPY public.patients (id, diagnosis) FROM stdin;\n1\tflu\n\\.\n", {"patients.diagnosis"}),
    ("INSERT INTO Doctors (Name, Specialty) VALUES -- the first\n('Ali', 'Heart');", {"Doctors.Name"}),
    ("SET IDENTITY_INSERT x ON\nINSERT [dbo].[Employee] ([Id], [Salary]) VALUES (1, N'10')", {"Employee.Salary"}),
])
def test_sql_that_fills_tables(tmp_path, sql, columns):
    (tmp_path / "dump.sql").write_text(sql)
    [report] = scan_personal_data(str(tmp_path))
    assert {c.column for c in report.columns} == columns and "Ana" not in str(report.to_dict())


@pytest.mark.parametrize("sql", [
    "CREATE TABLE users (id int, email text);", "INSERT INTO a (email) SELECT email FROM b;", "INSERT INTO a (email) VALUES ($1);",
    "CREATE FUNCTION f() AS $$ BEGIN INSERT INTO log (email, what) VALUES (NEW.email, 'x'); END $$;", "INSERT INTO roles (name) VALUES ('admin');",
])
def test_sql_without_personal_data(tmp_path, sql):
    (tmp_path / "m.sql").write_text(sql)
    assert scan_personal_data(str(tmp_path)) == []


def test_sql_without_the_names_of_the_columns(tmp_path):
    (tmp_path / "m.sql").write_text("INSERT INTO people VALUES (1, 'Ana');")
    assert scan_personal_data(str(tmp_path))[0].status == "not_analyzed"


def _columns(tmp_path, header, row):
    (tmp_path / "t.csv").write_text(header + "\n" + row + "\n")
    [report] = scan_personal_data(str(tmp_path))
    return {c.column for c in report.columns}


@pytest.mark.parametrize("header,expected", [
    ("age,job,education,marital", {"age", "job", "education", "marital"}), ("id,job,education", set()),      # a task and a kind of product
    ("bedrooms,parking,age,price", set()), ("STATION,LATITUDE,LONGITUDE", set()), ("PhoneService,mobile_banking_logins,account_age", set()),
    ("NationalITy", {"NationalITy"}), ("contact_number,roll_no,name", {"contact_number", "roll_no", "name"}),
    ("patient_id,reason_for_visit", {"patient_id", "reason_for_visit"}), ("reason_for_visit,treatment_type", set()), ("member_id,book_id", {"member_id"}),
    ("country,1990,1991", set()), ("name,hours_worked", {"name"}), ("name,price", set()), ("name.given,name.family", {"name.given", "name.family"}),
    ("name,email,position", {"name", "email", "position"}), ("passanger_name,seat", {"passanger_name"}), ("HbA1c_level,street", {"HbA1c_level", "street"}),
])
def test_columns_read_together(tmp_path, header, expected):
    assert _columns(tmp_path, header, ",".join("x" * len(header.split(",")))) == expected


def test_survey_with_questions_for_header(tmp_path):
    header = "1.Age group,2.Gender,Do you believe that the people of the company where you work would talk about their own health at work?"
    assert _columns(tmp_path, header, "18-25,F,Yes") == {"1.Age group", "2.Gender"}


def test_settings_of_a_tool_are_not_a_data_file(tmp_path):
    (tmp_path / ".vscode").mkdir()
    (tmp_path / ".vscode" / "settings.json").write_text("{ // comment\n}")
    assert scan_personal_data(str(tmp_path)) == []


def test_the_name_of_the_file_tells_whose_name_it_is(tmp_path):
    for name in ("Passenger.csv", "products.csv"):
        (tmp_path / name).write_text("Name,Country\nx,y\n")
    assert {r.path: [c.column for c in r.columns] for r in scan_personal_data(str(tmp_path))} == {"Passenger.csv": ["Name"], "products.csv": []}
