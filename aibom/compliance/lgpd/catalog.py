"""
LGPD vocabulary and requirements used by the rules. Texts are in Portuguese because
the people who read them are data protection officers in Brazil.

Requirement ids are those of docs/lgpd-design.md. NOT LEGALLY REVIEWED.
"""
from __future__ import annotations

# Date the legal texts below were last checked
CATALOG_DATE = "2026-12-30"

REQUIREMENTS: dict[str, tuple[str, str]] = {
    "ESC-3": ("art. 5º, I", "Identificar os dados pessoais tratados"),
    "ESC-6": ("art. 12", "Dado anonimizado não pode ser reversível com esforços razoáveis"),
    "PRI-1": ("art. 6º, I", "Finalidade legítima, específica e informada"),
    "BAS-1": ("art. 7º", "Ter base legal para o tratamento"),
    "BAS-2": ("art. 11", "Dado sensível só com as bases do art. 11"),
    "BAS-5": ("art. 8º", "Consentimento comprovável e revogável"),
    "BAS-7": ("art. 10", "Legítimo interesse avaliado e limitado ao necessário"),
    "CRI-1": ("art. 14", "Melhor interesse da criança e do adolescente"),
    "CRI-2": ("art. 14, § 1º", "Consentimento de um dos pais ou do responsável"),
    "RET-1": ("arts. 15 e 16", "Encerrar o tratamento e eliminar os dados no fim do prazo"),
    "DIR-7": ("art. 18, VII", "Saber informar com quem os dados foram compartilhados"),
    "DIR-11": ("art. 20", "Revisão de decisão tomada só por tratamento automatizado"),
    "TRA-1": ("art. 33", "Transferência internacional só com um mecanismo previsto"),
    "TRA-2": ("art. 33, I", "País ou organismo reconhecido como adequado"),
    "GOV-0": ("art. 5º, VI e VII", "Definir se a empresa é controladora ou operadora"),
    "GOV-4": ("art. 41", "Indicar encarregado e divulgar o contato"),
    "ESP-1": ("Res. CD/ANPD 2/2022, art. 11", "Canal de contato quando não há encarregado"),
    "ESP-2": ("Res. CD/ANPD 2/2022, arts. 3º e 4º",
              "Regras de pequeno porte não valem para tratamento de alto risco"),
    "SEG-1": ("art. 46", "Medidas de segurança para proteger os dados"),
    "DEC": ("aibom.yaml", "Declaração preenchida corretamente"),
}

_COMMON = {
    "consentimento": "I", "obrigacao_legal": "II", "politicas_publicas": "III", "pesquisa": "IV",
    "contrato": "V", "exercicio_direitos": "VI", "protecao_vida": "VII", "tutela_saude": "VIII",
    "legitimo_interesse": "IX", "protecao_credito": "X",
}
_SENSITIVE = {
    "consentimento": "I", "obrigacao_legal": "II, a", "politicas_publicas": "II, b",
    "pesquisa": "II, c", "exercicio_direitos": "II, d", "protecao_vida": "II, e",
    "tutela_saude": "II, f", "prevencao_fraude": "II, g",
}
BASES_ART_7 = frozenset(_COMMON)
BASES_ART_11 = frozenset(_SENSITIVE)
BASES = BASES_ART_7 | BASES_ART_11

# Art. 33
MECHANISMS = frozenset({
    "pais_adequado", "clausulas_padrao", "clausulas_especificas", "normas_corporativas",
    "selos_certificados", "cooperacao_juridica", "protecao_vida", "autorizacao_anpd",
    "acordo_cooperacao", "politica_publica", "consentimento_especifico", "obrigacao_legal",
    "contrato", "exercicio_direitos",
    "sem_transferencia",         # not a mechanism: the data stays in Brazil and nobody abroad has access to it
})

# Resolução CD/ANPD 32/2026: European Union, Iceland, Liechtenstein and Norway
ADEQUATE_COUNTRIES = frozenset({
    "AT", "BE", "BG", "CY", "CZ", "DE", "DK", "EE", "ES", "FI", "FR", "GR", "HR", "HU", "IE",
    "IT", "LT", "LU", "LV", "MT", "NL", "PL", "PT", "RO", "SE", "SI", "SK", "IS", "LI", "NO",
    "EU", "UE",
})

_COUNTRY_NAMES = {"US": "Estados Unidos", "CN": "China", "FR": "França", "CA": "Canadá", "GB": "Reino Unido", "BR": "Brasil", "IE": "Irlanda", "DE": "Alemanha",
                  "NL": "Países Baixos", "BE": "Bélgica", "IT": "Itália", "ES": "Espanha", "SE": "Suécia", "FI": "Finlândia", "PL": "Polônia",
                  "CH": "Suíça", "JP": "Japão", "KR": "Coreia do Sul", "SG": "Singapura", "IN": "Índia", "AU": "Austrália", "CL": "Chile", "MX": "México",
                  "EU": "União Europeia", "global": "qualquer país"}


def country_name(code: str) -> str:
    return _COUNTRY_NAMES.get(code, code)


# Name in the declaration → category ids of the detector
CATEGORIES: dict[str, frozenset[str]] = {
    "saude": frozenset({"health"}),
    "biometria": frozenset({"biometric"}),
    "raca": frozenset({"race"}),
    "religiao": frozenset({"religion"}),
    "politica": frozenset({"politics"}),
    "vida_sexual": frozenset({"sex_life"}),
    "documento": frozenset({"document"}),
    "curriculo": frozenset({"person_document", "employment"}),
    "nome": frozenset({"name"}),
    "contato": frozenset({"contact"}),
    "endereco": frozenset({"address"}),
    "nascimento": frozenset({"birth"}),
    "identificador": frozenset({"online_id"}),
    "financeiro": frozenset({"financial"}),
    "demografico": frozenset({"demographic"}),
    # Kinds that no name of a column tells: only the person can declare them
    "conversas": frozenset(), "imagem": frozenset(), "voz": frozenset(),
}
SENSITIVE_CATEGORIES = frozenset({
    "saude", "biometria", "raca", "religiao", "politica", "vida_sexual"})
# Data that points at one person: having it contradicts "anonymised"
IDENTIFYING = frozenset({"document", "name", "contact", "online_id", "biometric"})
