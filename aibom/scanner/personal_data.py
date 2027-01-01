"""
Finds personal data in structured data files, from column names.

Data values are never stored, logged or reported: findings hold only the column name,
a category and counts. Values are looked at only when inspect_values=True.
See docs/lgpd-design.md (ESC-3, ESC-4, SEG-1).
"""
from __future__ import annotations

import csv
import json
import os
import re
import subprocess
import unicodedata
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Iterable, Optional

from aibom.safe import program

from .textfile import encoding_of

_TABLE_SUFFIXES = {".csv", ".tsv"}
_JSON_SUFFIXES = {".json", ".jsonl", ".ndjson"}
_UNSUPPORTED_SUFFIXES = {".xlsx", ".xls", ".feather", ".arrow", ".avro", ".orc", ".sqlite", ".db"}
DATA_SUFFIXES = _TABLE_SUFFIXES | _JSON_SUFFIXES | _UNSUPPORTED_SUFFIXES | {".parquet", ".sql"}

_SKIP_DIRS = {
    ".git", ".hg", ".venv", "venv", "env", "node_modules", "__pycache__", "site-packages",
    ".tox", ".mypy_cache", ".pytest_cache", ".ruff_cache",
}

_SAMPLE_ROWS = 1000
_MAX_LINE = 5 * 1024 * 1024
_MAX_JSON_BYTES = 50 * 1024 * 1024
_MAX_SQL_BYTES = 50 * 1024 * 1024
_MAX_DEPTH = 4


@dataclass(frozen=True)
class Category:
    id: str
    label: str
    sensitive: bool            # LGPD art. 5, II
    terms: tuple[str, ...]     # words, or word sequences, of a normalised column name


# Sensitive categories come first: "resultado_exame_paciente" is health data.
CATEGORIES: tuple[Category, ...] = (
    Category("health", "health data", True, (
        "saude", "health", "medical", "clinical", "clinico", "doenca", "disease",
        "diagnostico", "diagnosis", "cid", "cid10", "exame", "prontuario", "medicamento",
        "medication", "alergia", "allergy", "sintoma", "symptom", "tipo sanguineo", "blood type",
        "deficiencia", "disability", "necess esp", "necessidades especiais", "necessidade especial", "gestante", "pregnant", "hiv", "cns", "cartao sus",
        "internacao", "laudo", "glicose", "glucose", "pressao arterial", "blood pressure",
        "imc", "bmi", "fumante", "smoker", "vacina", "vaccine", "tratamento medico",
        "gestant", "gestacao", "gravidez", "pregnancy", "febre", "fever", "diabetes", "diabetico",
        "hipertensao", "hypertension", "epilepsia", "autismo", "cancer", "comorbidade",
        "comorbidities", "medicacao", "remedio", "sintomas", "doencas", "exames", "alergias",
        "baixa visao", "cegueira", "surdez", "pcd", "plano saude", "health plan", "anamnese",
        "condicao saude", "historico medico", "medical record", "mrn", "internado", "receita medica", "crm paciente",
        "psicologico", "psiquiatrico", "cirurgia", "surgery", "obito causa", "causa obito",
    )),
    Category("biometric", "biometric or genetic data", True, (
        "biometria", "biometric", "biometrico", "fingerprint", "impressao digital", "digital hash",
        "face embedding", "face id", "facial", "iris scan", "retina", "voiceprint",
        "dna", "genoma", "genome", "genetico", "genetic",
    )),
    Category("race", "racial or ethnic origin", True, (
        "raca", "race", "etnia", "ethnicity", "ethnic", "raca cor", "cor pele", "skin color",
        "indigena", "quilombola",
    )),
    Category("religion", "religious belief", True, ("religiao", "religion", "religioso", "crenca", "igreja")),
    Category("politics", "political opinion or union membership", True, (
        "partido", "partido politico", "political party", "opiniao politica", "political opinion",
        "sindicato", "sindicalizado", "union member", "filiacao partidaria", "filiacao sindical",
    )),
    Category("sex_life", "sex life", True, (
        "orientacao sexual", "sexual orientation", "vida sexual", "sexualidade",
    )),
    Category("document", "personal document number", False, (
        "cpf", "nr cpf", "rg", "cnh", "ssn", "passaporte", "passport", "titulo eleitor", "pis",
        "pasep", "nis", "ctps", "rne", "documento", "document number", "identidade",
        "certidao nascimento", "matricula", "national id", "tax id", "titulo eleitoral", "nit",
        "inscricao", "nr documento", "num documento", "doc identidade", "ra aluno",
        "roll no", "roll number", "employee number", "employee no", "insurance number", "policy holder", "student number", "registration number",
    )),
    Category("person_document", "document about a person", False, (
        "curriculo", "curriculum vitae", "resume text", "resume content", "resume data",
        "resume details", "raw resume", "parsed resume", "resumes", "cv text", "ficha cadastral",
    )),
    Category("name", "person's name", False, (
        "nome completo", "nm completo", "nome cliente", "nome paciente", "nome usuario", "nome aluno",
        "nome mae", "nome pai", "nome social", "nome titular", "nome funcionario", "sobrenome",
        "full name", "first name", "last name", "surname", "firstname", "lastname", "fullname",
        "given name", "family name", "display name", "agent name", "poc name", "contact name", "name given", "name family", "customer name", "patient name", "user name", "username", "employee name", "apelido",
        "assinatura", "signature",
    )),
    Category("contact", "contact data", False, (
        "email", "e mail", "mail", "telefone", "phone", "celular", "cellphone", "mobile",
        "whatsapp", "contact number", "contact no", "fone", "tel", "ddd telefone", "contato", "cel", "telegram", "instagram",
        "linkedin",
    )),
    Category("address", "address or location", False, (
        "endereco", "address", "street", "street address", "logradouro", "cep", "zip", "zipcode", "zip code", "postal code",
        "bairro", "latitude", "longitude", "lat", "lon", "lng", "geolocalizacao", "geolocation",
        "gps", "municipio residencia", "cidade residencia", "residencia", "residencial",
    )),
    Category("birth", "birth date or age", False, (
        "nascimento", "data nascimento", "dt nascimento", "dt nasc", "nasc", "birth", "birthdate",
        "birthday", "date birth", "senior citizen", "dob", "idade", "age", "faixa etaria", "age group", "dtnasc",
    )),
    Category("online_id", "online identifier", False, (
        "ip", "ip address", "endereco ip", "mac address", "device id", "imei", "cookie",
        "cookie id", "advertising id", "user id", "id usuario", "id cliente", "customer id",
        "patient id", "id paciente",
    )),
    Category("financial", "personal financial data", False, (
        "salario", "salary", "renda", "income", "cartao credito", "credit card", "numero cartao",
        "card number", "conta bancaria", "conta corrente", "bank account", "agencia conta",
        "iban", "chave pix", "pix", "score credito", "credit score", "divida", "inadimplente",
        "negativado", "outstanding debt", "loan default", "default on file", "salary slab", "serasa", "spc", "remuneracao", "wage",
    )),
    Category("employment", "job or education of a person", False, (
        "cargo", "ocupacao", "occupation", "profissao", "profession", "job title", "admissao",
        "hire date", "joining date", "date joining", "termination date", "job role", "employment status", "situacao trabalho", "demissao", "empregador", "employer", "formacao academica", "curriculo",
        "resume url", "escol", "nivel escolar",
    )),
    Category("demographic", "demographic data", False, (
        "sexo", "sex", "genero", "gender", "estado civil", "marital status", "escolaridade",
        "nacionalidade", "nationality", "naturalidade", "dependentes", "dependents", "filhos",
    )),
)
_BY_ID = {c.id: c for c in CATEGORIES}

# Columns that hold prose: their names say nothing about what people wrote in them.
_FREE_TEXT = {
    "text", "texto", "prompt", "completion", "messages", "content", "conteudo", "instruction",
    "input", "output", "response", "resposta", "pergunta", "question", "answer", "message",
    "mensagem", "comentario", "comment", "observacao", "observacoes", "conversation",
    "conversations", "transcript", "transcricao", "chosen", "rejected",
}

# "endereco_ip" is an address term followed by "ip"; the longest match wins instead.
_TERMS = sorted(
    ((tuple(term.split()), c.id) for c in CATEGORIES for term in c.terms),
    key=lambda t: -len(t[0]),
)
_NAME_WORDS = {"nome", "nm", "name"}
_ID_WORDS = {"id", "cod", "codigo", "uuid", "login"}
# "cliente_nome", "NM_CANDIDATO"; on their own, these words name a person too ("paciente")
_PEOPLE = {
    "cliente", "customer", "client", "paciente", "patient", "candidato", "candidate", "aluno",
    "aluna", "student", "professor", "teacher", "funcionario", "employee", "colaborador",
    "motorista", "driver", "passageiro", "passenger", "passanger", "doctor", "titular", "beneficiario", "beneficiary",
    "segurado", "insured", "doador", "donor", "destinatario", "recipient", "remetente", "sender",
    "responsavel", "guardian", "mae", "mother", "pai", "father", "conjuge", "spouse", "usuario",
    "user", "medico", "dentista", "socio", "morador", "requerente", "devedor", "fiador",
    # usual abbreviations
    "cli", "pac", "alu", "resp", "benef", "cand", "func", "colab", "usr", "mot", "member", "membro", "associado", "staff", "tutor", "applicant", "emp", "manager", "gerente",
}

# Words that turn a personal term into something about a thing or a company
_NOT_PERSONAL = {
    "produto", "product", "arquivo", "file", "empresa", "company", "cnpj", "fornecedor",
    "forn", "supplier", "modelo", "model", "loja", "store", "growth", "revenue", "statement", "comprehensive", "host", "server", "servidor", "template",
}


# "PhoneService", "mobile_banking_logins", "account_age_months": the pair is about a service, not about a person
_NOT_A_PERSON = {("phone", "service"), ("mobile", "banking"), ("mobile", "app"), ("mobile", "money"), ("account", "age"), ("email", "service"),
                 ("house", "age"), ("building", "age"), ("property", "age"), ("vehicle", "age"), ("car", "age")}
# A table of buildings, vehicles or stations: its "age" and "latitude" are theirs
_THINGS = {"bedrooms", "bathrooms", "bedroom", "bathroom", "sqft", "parking", "quartos", "banheiros", "mileage", "horsepower", "engine", "station",
           "estacao", "elevation", "precipitation", "rainfall"}


@dataclass
class PersonalColumn:
    column: str
    category: str
    label: str
    sensitive: bool
    evidence: str = "column name"      # "column name" | "values"


@dataclass
class DataFileReport:
    path: str
    status: str                        # "analyzed" | "not_analyzed"
    reason: str = ""                   # why it was not analyzed
    total_columns: int = 0
    columns: list[PersonalColumn] = field(default_factory=list)
    free_text_columns: list[str] = field(default_factory=list)
    values_inspected: bool = False
    tracked_by_git: Optional[bool] = None    # None: not a git repository, or unknown

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "status": self.status,
            "reason": self.reason,
            "totalColumns": self.total_columns,
            "personalColumns": [
                {"column": c.column, "category": c.category, "label": c.label,
                 "sensitive": c.sensitive, "evidence": c.evidence}
                for c in self.columns
            ],
            "freeTextColumns": self.free_text_columns,
            "valuesInspected": self.values_inspected,
            "trackedByGit": self.tracked_by_git,
        }


class _NotAnalyzed(Exception):
    """The message is shown to the user, so it must never contain file contents."""


def scan_personal_data(project_path: str, inspect_values: bool = False) -> list[DataFileReport]:
    root = Path(project_path).resolve()
    reports = []
    for path in _data_files(root):
        report = _scan_file(path, root, inspect_values)
        if report:
            reports.append(report)
    tracked = _git_tracked(root) if reports else None
    for r in reports:
        r.tracked_by_git = None if tracked is None else r.path in tracked
    return reports


def _data_files(root: Path) -> Iterable[Path]:
    for folder, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
        for name in sorted(files):
            path = Path(folder) / name
            if path.suffix.lower() in DATA_SUFFIXES and not path.is_symlink():
                yield path


def _scan_file(path: Path, root: Path, inspect_values: bool) -> Optional[DataFileReport]:
    """Return a report, or None when the file is not a dataset (e.g. a JSON config)."""
    report = DataFileReport(path=path.relative_to(root).as_posix(), status="analyzed")
    try:
        if path.suffix.lower() == ".sql":
            for table in _read_sql(path):              # each table on its own: the name of a product is not the name of a person
                report.total_columns += len(table)
                _by_name(report, table, table[0].rsplit(".", 1)[0])
            return report if report.columns else None
        columns, rows = _read(path, _SAMPLE_ROWS if inspect_values else 0)
        if columns is None:
            return None
    except _NotAnalyzed as exc:
        report.status, report.reason = "not_analyzed", str(exc)
        return report
    except Exception as exc:
        if path.suffix.lower() == ".json" and any(p.startswith(".") for p in path.relative_to(root).parts[:-1]):
            return None                    # .vscode/settings.json: the settings of a tool, often with comments
        # Parser errors may quote the data: keep only the error type
        report.status = "not_analyzed"
        report.reason = f"could not be read ({type(exc).__name__})"
        return report

    report.total_columns = len(columns)
    report.values_inspected = inspect_values
    _by_name(report, columns, path.stem)
    if inspect_values:
        named = {c.column for c in report.columns}
        for column in columns:
            if column not in named:
                for category_id in _classify_values(rows.get(column, [])):
                    c = _BY_ID[category_id]
                    report.columns.append(PersonalColumn(
                        _safe_name(column), c.id, c.label, c.sensitive, "values"))
    return report


def _by_name(report: DataFileReport, columns: list[str], title: str) -> None:
    """Add to *report* what the names of the columns of one table tell. *title* is the name of the table, or of its file."""
    found = classify_table(columns)
    report.columns += [PersonalColumn(c, k.id, k.label, k.sensitive) for c in columns if (k := found.get(c))]
    report.free_text_columns += [c for c in columns if c not in found and _is_plausible_name(c) and set(_words(c)[-1:]) & _FREE_TEXT]
    # "nome" alone could name anything; next to a CPF or an e-mail it names a person, and so it does in "doctors.csv"
    # or next to the hours that somebody worked
    table = _words(title)[-1:]
    of_people = bool(table) and (table[0] in _PEOPLE or table[0].removesuffix("s") in _PEOPLE or table[0].removesuffix("es") in _PEOPLE)
    if found or of_people or any(_words(c) in (["hours", "worked"], ["horas", "trabalhadas"], ["crm"]) for c in columns):
        report.columns += [PersonalColumn(c, "name", _BY_ID["name"].label, False)
                           for c in columns if c not in found and _words(c) in (["nome"], ["name"])]


# ── column names ──────────────────────────────────────────────────────────────

def _words(column: str) -> list[str]:
    """"dataNascimento", "DATA_NASCIMENTO" and "Data de Nascimento" → data, nascimento."""
    text = unicodedata.normalize("NFKD", column.rsplit(".", 1)[-1])
    text = "".join(ch for ch in text if not unicodedata.combining(ch))
    text = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text.replace("HbA1c", "hba1c"))
    words = re.split(r"[^a-z0-9]+", text.lower())
    return [w for w in words if w and w not in {"de", "da", "do", "of", "the"}]


@lru_cache(maxsize=65536)
def classify_column(column: str) -> Optional[Category]:
    if not _is_plausible_name(column):
        return None
    words = _words(column)
    if re.search(r"(?i)\bname\.(?:given|family|first|last|middle)(?:name)?$", column):      # nested, as in a directory of users
        return _BY_ID["name"]
    if "cpf" in words:       # "cpf_cnpj" holds people's numbers too
        return _BY_ID["document"]
    if set(words) & _NOT_PERSONAL or set(zip(words, words[1:])) & _NOT_A_PERSON:
        return None
    for term, category_id in _TERMS:
        n = len(term)
        if any(_same_term(words[i:i + n], term) for i in range(len(words) - n + 1)):
            return _BY_ID[category_id]
    if words and len(words) == 1 and words[0] in _PEOPLE:
        return _BY_ID["name"]
    # The two words must be together: "user_msg_3_id" identifies a message
    for pair in zip(words, words[1:]):
        if set(pair) & _PEOPLE:
            if set(pair) & _NAME_WORDS:
                return _BY_ID["name"]
            if set(pair) & _ID_WORDS:
                return _BY_ID["online_id"]
    return None


# Beginnings of words in the abbreviated headers of public data: DIAG_PRINC, CID_MORTE, IND_DEFIC.
# Only for tables: in code, "diag" or "race" mean other things.
_STEMS: tuple[tuple[str, str], ...] = (
    ("health", r"diag(?!ram|onal|nostics)|c?icd\d|cid\d|medic(?!are\b|aid\b)|clinic(?!name)|alerg|allerg|diabet|"
               r"hipertens|hypertens|cardi[ao]|pulmon|oncolog|tumou?r|psiq|psic[oa]|psych|defic(?:ien|\b)|disab|autis|"
               r"gestac|gestan|gestris|gravid|pregnan|parto\b|puerp|obito|necrops|autops|causabas|morbid|"
               r"smok|fuma(?:nte|r|\b)|tabag|vacin|vaccin|imuno|immuno|patolog|patholog|sintom|symptom|"
               r"doenc|diseas|enferm(?!eir)|cirurg|surger|surgic|hemato|insulin|glic|gluco|colester|cholest|"
               r"hemoglob|hba1c|creatinin|asma\b|asthma|obesi|tosse|cough|dispnei|dyspn|saturac|hiv|hepatit|prescri|dosage|posolog|atestad|therap|terap(?!eut)"),
    ("race", r"raca|racial|etni|ethni|quilomb|indigen"),
    ("religion", r"religi"),
    ("politics", r"sindic|partidari|partyid|polit(?:ical)?view"),
    ("biometric", r"biometr|genom|genetic|fingerpr"),
)
_STEM_RE = tuple((c, re.compile(rf"(?:{p})")) for c, p in _STEMS)
# "medicina_id" of a catalog, "clinic_name", "doctor": about the service, not about someone's health
_SERVICE = {"clinic", "clinica", "clinics", "medico", "medicos", "medicine", "hospital", "convenio", "name", "nome"}
# Say something about health only next to other health columns
_WITH_HEALTH = {
    "morte", "death", "deceased", "mortality", "stroke", "drug", "drugs", "dose", "lab", "exam", "test", "blood",
    "treatment", "tratamento", "procedimento", "procedure", "proc", "uti", "icu", "afastamento", "inss", "defic", "def",
    "condition", "conditions", "chronic", "vital", "weight", "peso", "altura", "height", "perm", "classi",
    "smokes", "drinks", "alcohol", "alcool", "outcome", "evolucao", "desfecho", "complaint", "queixa",
}
# Clinical measures too short to mean anything alone: at least three in the same table
_CLINICAL_CODES = {
    "cp", "trestbps", "chol", "fbs", "restecg", "thalach", "exang", "thal", "sbp", "dbp", "spo2", "hdl", "ldl",
    "hba1c", "egfr", "wbc", "rbc", "hgb", "alt", "ast", "bun", "ecg", "ekg", "bpm", "hr", "bp", "tsh", "psa",
}
# A person's life style and orientation, in a table that describes people
_WITH_PEOPLE = {"orientation": "sex_life", "orientacao": "sex_life", "smokes": "health", "drugs": "health",
                "drinks": "health", "drogas": "health"}
# Only next to a person's age, sex, name or document: alone, "job" is a task and "education" a category of products
_BESIDE_A_PERSON = {
    ("designation",): "employment", ("job",): "employment", ("education",): "employment", ("work", "type"): "employment", ("self", "employed"): "employment", ("position",): "employment",
    ("marital",): "demographic", ("married",): "demographic", ("ever", "married"): "demographic", ("casado",): "demographic",
    ("credit", "default"): "financial", ("credit", "history"): "financial", ("loan", "history"): "financial",
    ("chest", "pain", "type"): "health", ("exercise", "angina"): "health", ("fasting", "bs"): "health", ("policy", "number"): "document",
}
_PEOPLE_TABLE = {"birth", "demographic", "religion", "race", "name", "document"}


def classify_table(columns: Iterable[str]) -> dict[str, Category]:
    """Category of each column that holds personal data, using the other columns of the table."""
    columns = [c for c in columns if _is_plausible_name(c)]
    # "NationalITy" splits in the wrong places: try it again without the capitals
    found = {c: category for c in columns if (category := classify_column(c) or classify_column(c.lower()))}
    words = {c: _words(c) for c in columns}
    for c in columns:
        category = found.get(c)
        if category and category.sensitive or set(words[c]) & _NOT_PERSONAL and not category:
            continue
        # "atestado_medico" is about a person, "medico" and "clinic_name" about the service
        service = bool(set(words[c]) & _SERVICE)
        for category_id, stem in _STEM_RE:
            if any(stem.match(w) for w in words[c] if not (service and re.match("medic|clinic", w))) and (not category or category.id == "demographic"):
                found[c] = _BY_ID[category_id]
                break
    codes = [c for c in columns if set(words[c]) & _CLINICAL_CODES]
    if len(codes) >= 3:
        found |= {c: _BY_ID["health"] for c in codes}
    health = sum(k.id == "health" for k in found.values())
    people = {k.id for k in found.values()} & _PEOPLE_TABLE
    named = any(w in (["name"], ["nome"]) for w in words.values()) and any(k.id in {"contact", "financial"} for k in found.values())
    for c in columns:
        if c in found or set(words[c]) & _NOT_PERSONAL:
            continue
        if health >= 2 and set(words[c]) & _WITH_HEALTH:
            found[c] = _BY_ID["health"]
        elif len(people) >= 2 and len(words[c]) == 1 and words[c][0] in _WITH_PEOPLE:
            found[c] = _BY_ID[_WITH_PEOPLE[words[c][0]]]
        elif (people or named) and (kind := _BESIDE_A_PERSON.get(tuple(words[c]))):
            found[c] = _BY_ID[kind]
    if any({"patient", "paciente", "pac"} & set(w) for w in words.values()):
        found |= {c: _BY_ID["health"] for c in columns if c not in found and (
            set(words[c]) & {"condition", "condicao", "treatment", "tratamento"} and "id" not in words[c] or words[c][:1] in (["reason"], ["motivo"]))}
    if any(set(w) & _THINGS for w in words.values()) and {k.id for k in found.values()} <= {"birth", "address"}:
        return {}
    return found


def _same_term(words: list[str], term: tuple[str, ...]) -> bool:
    """Compare word by word, accepting a plural "s": "prontuarios" is "prontuario"."""
    return all(w == t or (len(t) > 3 and w == t + "s") for w, t in zip(words, term))


def _is_plausible_name(column: str) -> bool:
    """False for text that looks like data, as in a CSV without a header row."""
    return (
        0 < len(column.strip()) <= 64
        and "@" not in column
        and not re.search(r"\d{4,}|\d{3}[.\-]\d{3}", column)
        and len(column.split()) <= 6
    )


def _is_question(column: str) -> bool:
    """The header of a survey is what was asked. It is not looked at, and it is no reason to skip the other columns."""
    text = column.strip()
    return len(text) <= 400 and (text.endswith("?") or bool(re.match(r"\d{1,3}\s?[.)]\s?[A-Za-z]", text))) and "@" not in text


def _safe_name(column: str) -> str:
    return column if _is_plausible_name(column) else "<unnamed column>"


# ── values (opt-in) ───────────────────────────────────────────────────────────

_EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]*[A-Za-z]{2,}")
_CPF_FORMATTED = re.compile(r"(?<!\d)\d{3}\.\d{3}\.\d{3}-\d{2}(?!\d)")
_CPF_PLAIN = re.compile(r"\d{11}")
_PHONE = re.compile(r"(?<![\d.])(?:\+?55\s?)?\(?[1-9]\d\)?\s?9\d{4}[-\s]\d{4}(?!\d)")


def is_valid_cpf(text: str) -> bool:
    digits = [int(d) for d in re.sub(r"\D", "", text)]
    if len(digits) != 11 or len(set(digits)) == 1:
        return False
    for n in (9, 10):
        total = sum(d * (n + 1 - i) for i, d in enumerate(digits[:n]))
        if digits[n] != (total * 10 % 11) % 10:
            return False
    return True


def _classify_values(values: list[str]) -> list[str]:
    values = [v for v in values if v.strip()]
    if not values:
        return []
    found = []
    plain = sum(1 for v in values if _CPF_PLAIN.fullmatch(v.strip()) and is_valid_cpf(v))
    # One random 11-digit number in 100 passes the check digits, so require most of them to
    if plain * 2 > len(values) or any(
        is_valid_cpf(m) for v in values for m in _CPF_FORMATTED.findall(v)
    ):
        found.append("document")
    if any(_EMAIL.search(v) or _PHONE.search(v) for v in values):
        found.append("contact")
    return found


# ── readers: return ({column names}, {column: sample values}) ─────────────────

Rows = dict[str, list[str]]


def _read(path: Path, sample: int) -> tuple[Optional[list[str]], Rows]:
    suffix = path.suffix.lower()
    if suffix in _UNSUPPORTED_SUFFIXES:
        raise _NotAnalyzed(f"{suffix} files are not supported")
    if suffix in _TABLE_SUFFIXES:
        return _read_table(path, sample)
    if suffix == ".parquet":
        return _read_parquet(path, sample)
    return _read_json(path, sample)


def _decode(path: Path) -> str:
    """Brazilian exports are often in Windows-1252."""
    with path.open("rb") as fh:
        head = fh.read(65536)
    encoding = encoding_of(head[:4096])
    if encoding != "utf-8":
        return encoding
    try:
        head[: head.rfind(b"\n") + 1 or None].decode("utf-8")
        return "utf-8-sig"
    except UnicodeDecodeError:
        return "cp1252"


def _read_table(path: Path, sample: int) -> tuple[list[str], Rows]:
    with path.open(encoding=_decode(path), errors="replace", newline="") as fh:
        first = fh.readline(_MAX_LINE)
        if not first.strip():
            raise _NotAnalyzed("file is empty")
        delimiter = max("\t,;|", key=first.count)
        fh.seek(0)
        reader = csv.reader(fh, delimiter=delimiter)
        header = [h.strip() for h in next(reader)]
        if any(h and not (_is_plausible_name(h) or _is_question(h) or re.fullmatch(r"(?:19|20)\d\d", h)) for h in header) or all(
            re.fullmatch(r"[-\d.,\s]*", h) for h in header
        ):
            raise _NotAnalyzed("no header row found")
        rows: Rows = {h: [] for h in header}
        for i, record in enumerate(reader):
            if i >= sample:
                break
            for h, value in zip(header, record):
                rows[h].append(value)
    return [h for h in header if h], rows


_SQL_NAME = r"""((?:[`"\[]?\w+[`"\]]?\s*\.\s*)*[`"\[]?\w+[`"\]]?)"""
_SQL_INSERT = re.compile(rf"(?i)\bINSERT\s+(?:(?:LOW_PRIORITY|DELAYED|HIGH_PRIORITY|IGNORE|OR\s+\w+)\s+)*(?:INTO\s+)?{_SQL_NAME}\s*(?:\(([^()]*)\)\s*)?"
                         r"(?:OVERRIDING\s+\w+\s+VALUE\s+)?VALUES\s*\(")
_SQL_COPY = re.compile(rf"(?im)^\s*COPY\s+{_SQL_NAME}\s*(?:\(([^()]*)\)\s*)?FROM\s+stdin\b[^\n]*\n(?!\\\.)")
_SQL_CREATE = re.compile(rf"(?i)\bCREATE\s+(?:\w+\s+)*?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?{_SQL_NAME}\s*\(")
_SQL_STRING = re.compile(r"'(?:[^'\\]|\\.|'')*'")
_SQL_COMMENT = re.compile(r"'(?:[^'\\]|\\.|'')*'|--[^\n]*|/\*.*?\*/", re.S)
_SQL_NOT_A_COLUMN = {"primary", "key", "constraint", "unique", "foreign", "index", "check", "fulltext", "spatial", "exclude", "like"}


def _read_sql(path: Path) -> Iterable[list[str]]:
    """Columns of each table that the file fills with values. A file that only creates tables holds nobody's data."""
    if path.stat().st_size > _MAX_SQL_BYTES:
        raise _NotAnalyzed("SQL file is larger than 50 MB")
    text = path.read_text(encoding=_decode(path), errors="replace")
    text = _SQL_COMMENT.sub(lambda m: m[0] if m[0][0] == "'" else " ", text)
    tables: dict[str, dict[str, None]] = {}
    unnamed = set()
    for found, is_insert in [(m, True) for m in _SQL_INSERT.finditer(text)] + [(m, False) for m in _SQL_COPY.finditer(text)]:
        table = _sql_name(found[1])
        if table in tables and not found[2] or is_insert and not _has_values(text[found.end():found.end() + 4000]):
            continue
        columns = [_sql_name(c) for c in found[2].split(",")] if found[2] else _created_columns(text, table)
        if columns:
            tables.setdefault(table, {}).update(dict.fromkeys(f"{table}.{c}" for c in columns if c))
        else:
            unnamed.add(table)
    if unnamed and not tables:
        raise _NotAnalyzed("the SQL file fills a table without naming its columns")
    return [list(columns) for columns in tables.values()]


def _sql_name(name: str) -> str:
    return re.sub(r'[`"\[\]\s]', "", name).rsplit(".", 1)[-1]


def _has_values(rest: str) -> bool:
    """False for the VALUES of a trigger or a prepared statement: they hold variables, not data."""
    row = _SQL_STRING.sub("''", rest).split(")", 1)[0]
    return "''" in row and not re.search(r"(?i)\b(?:new|old)\.|\$\d|\?|@\w|(?<!:):[a-z]|%s", row)


def _created_columns(text: str, table: str) -> list[str]:
    for found in _SQL_CREATE.finditer(text):
        if _sql_name(found[1]).lower() == table.lower():
            depth, start, parts = 1, found.end(), []
            for i in range(found.end(), min(len(text), found.end() + 100_000)):
                depth += (text[i] == "(") - (text[i] == ")")
                if depth == 0 or depth == 1 and text[i] == ",":
                    parts.append(text[start:i].split())
                    start = i + 1
                if depth == 0:
                    return [_sql_name(p[0]) for p in parts if p and _sql_name(p[0]).lower() not in _SQL_NOT_A_COLUMN]
    return []


def _read_parquet(path: Path, sample: int) -> tuple[list[str], Rows]:
    try:
        import pyarrow.parquet as pq
    except ImportError:
        raise _NotAnalyzed("reading .parquet needs the 'pyarrow' package") from None
    rows: Rows = {}
    with pq.ParquetFile(path) as pf:
        columns = list(pf.schema_arrow.names)
        if sample:
            for batch in pf.iter_batches(batch_size=sample):
                for record in batch.to_pylist():
                    _flatten(record, rows)
                break
    return list(dict.fromkeys([*columns, *rows])), rows


def _read_json(path: Path, sample: int) -> tuple[Optional[list[str]], Rows]:
    rows: Rows = {}
    if path.suffix.lower() == ".json":
        if path.stat().st_size > _MAX_JSON_BYTES:
            raise _NotAnalyzed("JSON file is larger than 50 MB")
        data = json.loads(path.read_text(encoding=_decode(path)))
        if not isinstance(data, list) or not data or not isinstance(data[0], dict):
            return None, {}      # a config or a single document, not a table
        records = [r for r in data[: _SAMPLE_ROWS] if isinstance(r, dict)]
    else:
        records = []
        with path.open(encoding=_decode(path), errors="replace") as fh:
            while len(records) < _SAMPLE_ROWS and (line := fh.readline(_MAX_LINE)):
                if line.strip():
                    record = json.loads(line)
                    if isinstance(record, dict):
                        records.append(record)
        if not records:
            raise _NotAnalyzed("no JSON objects found")
    for record in records:
        _flatten(record, rows)
    return list(rows), rows


def _flatten(value: object, rows: Rows, prefix: str = "", depth: int = 0) -> None:
    """Collect values under dotted column names: {"a": {"b": 1}} → "a.b"."""
    if isinstance(value, dict) and depth < _MAX_DEPTH:
        for key, item in value.items():
            _flatten(item, rows, f"{prefix}.{key}" if prefix else str(key), depth + 1)
    elif isinstance(value, list) and depth < _MAX_DEPTH:
        for item in value:
            _flatten(item, rows, prefix, depth + 1)
        rows.setdefault(prefix, [])
    elif prefix:
        rows.setdefault(prefix, []).append("" if value is None else str(value))


# ── git ───────────────────────────────────────────────────────────────────────

def _git_tracked(root: Path) -> Optional[set[str]]:
    if not (git := program("git")):
        return None
    try:
        result = subprocess.run(
            # fsmonitor could run a program named by the scanned repository's own config
            [git, "-c", "core.fsmonitor=false", "-C", str(root), "ls-files", "-z"],
            capture_output=True, timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0:
        return None
    return set(result.stdout.decode("utf-8", "surrogateescape").split("\0"))
