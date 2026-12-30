"""Reads the `lgpd:` section. Whatever is wrong with it is reported, never ignored."""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from datetime import date, datetime
from typing import Any, Optional

from .catalog import BASES, CATEGORIES, MECHANISMS

_SECTION_KEYS = {"papel", "pequeno_porte", "encarregado", "canal_titular", "tratamentos",
                 "apis_sem_dados_pessoais", "nao_pessoais"}
_TREATMENT_KEYS = {
    "nome", "dados", "categorias", "finalidade", "base_legal", "base_legal_sensiveis",
    "consentimento", "avaliacao_legitimo_interesse", "retencao_ate", "retencao_criterio",
    "ha_menores", "melhor_interesse", "anonimizado", "larga_escala", "decisao_automatizada",
    "compartilhado_com",
}


@dataclass
class Sharing:
    who: str
    country: Optional[str] = None
    mechanism: Optional[str] = None


@dataclass
class Treatment:
    name: str
    files: list[str] = field(default_factory=list)
    categories: list[str] = field(default_factory=list)
    purpose: str = ""
    basis: Optional[str] = None
    sensitive_basis: Optional[str] = None
    consent: dict = field(default_factory=dict)
    interest_assessment: str = ""
    keep_until: Optional[date] = None
    keep_rule: str = ""
    minors: Optional[bool] = None
    best_interest: str = ""
    anonymized: bool = False
    large_scale: Optional[bool] = None
    automated: Optional[bool] = None
    review_channel: str = ""
    sharing: list[Sharing] = field(default_factory=list)


@dataclass
class Declaration:
    role: Optional[str] = None
    small: Optional[bool] = None
    officer: str = ""
    subject_channel: str = ""
    treatments: list[Treatment] = field(default_factory=list)
    no_personal_data: dict[str, str] = field(default_factory=dict)   # provider → reason
    dismissed: dict[str, str] = field(default_factory=dict)          # field name → reason
    problems: list[str] = field(default_factory=list)


def normalize(text: Any) -> str:
    """"Legítimo interesse" → "legitimo_interesse"."""
    text = unicodedata.normalize("NFKD", str(text)).encode("ascii", "ignore").decode()
    return re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")


def read_declaration(section: Any) -> Declaration:
    d = Declaration()
    if not isinstance(section, dict):
        d.problems.append("a seção lgpd precisa ter campos (chave: valor)")
        return d
    r = _Reader(d.problems, "lgpd")
    section = r.mapping(section, _SECTION_KEYS)

    d.role = r.choice(section, "papel", {"controlador", "operador"})
    d.small = r.boolean(section, "pequeno_porte")
    officer = section.get("encarregado")
    if isinstance(officer, dict):
        name, contact = _text(officer.get("nome")), _text(officer.get("contato"))
        d.officer = name if contact else ""
        if bool(name) != bool(contact):
            d.problems.append("lgpd.encarregado: informe nome e contato")
    elif officer is not None:
        d.problems.append("lgpd.encarregado: use nome e contato")
    d.subject_channel = _text(section.get("canal_titular"))

    for i, item in enumerate(r.items(section, "tratamentos"), 1):
        d.treatments.append(_treatment(item, i, d.problems))
    for item in r.items(section, "apis_sem_dados_pessoais"):
        _with_reason(item, "quem", d.no_personal_data, "apis_sem_dados_pessoais", d.problems)
    for item in r.items(section, "nao_pessoais"):
        _with_reason(item, "campo", d.dismissed, "nao_pessoais", d.problems)
    return d


def _treatment(item: Any, number: int, problems: list[str]) -> Treatment:
    label = f"tratamento {number}"
    if not isinstance(item, dict):
        problems.append(f"{label}: precisa ter campos (chave: valor)")
        return Treatment(name=label)
    label = _text(item.get("nome")) or label
    r = _Reader(problems, label)
    item = r.mapping(item, _TREATMENT_KEYS)
    t = Treatment(name=label)
    t.files = [_text(f) for f in _as_list(item.get("dados")) if _text(f)]
    t.categories = [c for c in (normalize(x) for x in _as_list(item.get("categorias")))
                    if r.known("categorias", c, CATEGORIES)]
    t.purpose = _text(item.get("finalidade"))
    t.basis = r.choice(item, "base_legal", BASES)
    t.sensitive_basis = r.choice(item, "base_legal_sensiveis", BASES)
    t.consent = r.submapping(item, "consentimento", {"prova", "revogacao", "responsavel"})
    t.interest_assessment = _text(item.get("avaliacao_legitimo_interesse"))
    t.keep_until = r.day(item, "retencao_ate")
    t.keep_rule = _text(item.get("retencao_criterio"))
    t.minors = r.boolean(item, "ha_menores")
    t.best_interest = _text(item.get("melhor_interesse"))
    t.anonymized = bool(r.boolean(item, "anonimizado"))
    t.large_scale = r.boolean(item, "larga_escala")
    automated = item.get("decisao_automatizada")
    if isinstance(automated, dict):
        automated = r.submapping(item, "decisao_automatizada", {"usa", "canal_revisao"})
        t.automated = r.boolean(automated, "usa")
        t.review_channel = _text(automated.get("canal_revisao"))
    else:
        t.automated = r.boolean(item, "decisao_automatizada")
    for entry in _as_list(item.get("compartilhado_com")):
        if isinstance(entry, str):
            entry = {"quem": entry}
        if not isinstance(entry, dict) or not _text(entry.get("quem")):
            problems.append(f"{label}: compartilhado_com precisa dizer quem recebe os dados")
            continue
        entry = r.mapping(entry, {"quem", "pais", "mecanismo"})
        country = entry.get("pais")
        if country is False:
            country = "NO"           # YAML reads an unquoted NO (Norway) as false
        country = _text(country).upper() or None
        if country and not re.fullmatch(r"[A-Z]{2}", country):
            problems.append(f"{label}: use o país com duas letras, como BR ou US")
            country = None
        t.sharing.append(Sharing(
            _text(entry["quem"]), country, r.choice(entry, "mecanismo", MECHANISMS)))
    return t


class _Reader:
    def __init__(self, problems: list[str], where: str):
        self.problems, self.where = problems, where

    def mapping(self, value: dict, allowed: set[str]) -> dict:
        """Report unknown keys: a typo must not silently drop an answer."""
        for key in value:
            if key not in allowed:
                self.problems.append(f"{self.where}: campo desconhecido '{_short(key)}'")
        return value

    def submapping(self, item: dict, key: str, allowed: set[str]) -> dict:
        value = item.get(key)
        if value is None:
            return {}
        if not isinstance(value, dict):
            self.problems.append(f"{self.where}: {key} precisa ter {', '.join(sorted(allowed))}")
            return {}
        return self.mapping(value, allowed)

    def items(self, section: dict, key: str) -> list:
        value = section.get(key)
        if value is None:
            return []
        if not isinstance(value, list):
            self.problems.append(f"{self.where}.{key}: precisa ser uma lista")
            return []
        return value

    def known(self, key: str, value: str, options: Any) -> bool:
        if value in options:
            return True
        self.problems.append(f"{self.where}: {key} '{_short(value)}' não existe; "
                             f"opções: {', '.join(sorted(options))}")
        return False

    def choice(self, item: dict, key: str, options: Any) -> Optional[str]:
        if item.get(key) in (None, ""):
            return None
        value = normalize(item[key])
        return value if self.known(key, value, options) else None

    def boolean(self, item: dict, key: str) -> Optional[bool]:
        value = item.get(key)
        if value is None or isinstance(value, bool):
            return value
        answer = {"sim": True, "nao": False}.get(normalize(value))
        if answer is None:
            self.problems.append(f"{self.where}: {key} precisa ser true ou false")
        return answer

    def day(self, item: dict, key: str) -> Optional[date]:
        value = item.get(key)
        if value is None:
            return None
        if isinstance(value, datetime):
            return value.date()
        if isinstance(value, date):
            return value
        try:
            return date.fromisoformat(str(value))
        except ValueError:
            self.problems.append(f"{self.where}: {key} precisa ser uma data como 2027-12-31")
            return None


def _with_reason(item: Any, key: str, target: dict, where: str, problems: list[str]) -> None:
    name = _text(item.get(key)) if isinstance(item, dict) else _text(item)
    reason = _text(item.get("motivo")) if isinstance(item, dict) else ""
    if name and reason:
        target[name] = reason
    else:
        problems.append(f"lgpd.{where}: cada item precisa de {key} e motivo")


def _as_list(value: Any) -> list:
    return [] if value is None else value if isinstance(value, list) else [value]


def _text(value: Any) -> str:
    return "" if value is None or isinstance(value, (dict, list)) else str(value).strip()


def _short(value: Any) -> str:
    return str(value)[:40]
