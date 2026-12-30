"""The ways people write an answer: "execução de contrato", "EUA", "31/12/2028", "ChatGPT".

Only what has a single meaning is accepted. Anything else is reported, never guessed.
"""
from __future__ import annotations

import re
import unicodedata
from datetime import date
from typing import Any, Optional


def normalize(text: Any) -> str:
    """"Legítimo interesse" → "legitimo_interesse"."""
    text = unicodedata.normalize("NFKD", str(text)).encode("ascii", "ignore").decode()
    return re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")


_BASES = {
    "consentimento": r"consentimento(?:_(?:livre|expresso|especifico|explicito|do|da|dos|e|titular|titulares|usuario|usuarios|informado|destacado))*",
    "obrigacao_legal": r"(?:cumprimento_(?:de|da)_)?obrigac(?:ao|oes)_(?:legal|legais|regulatoria|legal_regulatoria)",
    "politicas_publicas": r"(?:execucao_de_)?politicas?_publicas?",
    "pesquisa": r"(?:estudos?_(?:por|de)_)?(?:orgao_de_)?pesquisa",
    "contrato": r"(?:execucao_(?:de|do)_)?contratos?(?:_com_o_(?:titular|cliente|usuario)|_de_(?:trabalho|servicos?|prestacao_de_servicos))?"
                r"|(?:execucao_de_)?procedimentos_preliminares(?:_relacionados_a)?(?:_contrato)?",
    "exercicio_direitos": r"exercicio_(?:regular_)?(?:de_|dos_)?direitos?(?:_em_(?:processo|contrato))?",
    "protecao_vida": r"protecao_(?:da_|a_)?vida(?:_(?:do_titular|e_incolumidade_fisica))?",
    "tutela_saude": r"tutela_(?:da_)?saude",
    "legitimo_interesse": r"(?:legitimos?_interesses?|interesses?_legitimos?)(?:_do_controlador)?",
    "protecao_credito": r"protecao_(?:ao_|do_|de_)?credito",
    "prevencao_fraude": r"prevencao_(?:a_|de_)?fraudes?(?:_e_(?:a_)?seguranca(?:_do_titular)?)?",
}
_MECHANISMS = {
    "clausulas_padrao": r"clausulas_(?:contratuais_)?padrao(?:_contratuais)?(?:_da_anpd)?|clausulas_padrao_contratuais",
    "clausulas_especificas": r"clausulas_(?:contratuais_)?especificas",
    "pais_adequado": r"pais_com_(?:nivel|grau)_(?:de_protecao_)?adequado(?:_de_protecao)?|(?:pais|nivel)_(?:considerado_|reconhecido_como_)?adequado|(?:decisao_de_)?adequacao",
    "normas_corporativas": r"normas_corporativas(?:_globais)?",
    "sem_transferencia": r"(?:sem|nao_ha)_transferencia(?:_internacional)?",
    "consentimento_especifico": r"consentimento_especifico(?:_e_destacado|_e_em_destaque)?(?:_do_titular)?",
}
_ROLES = {"controlador": r"(?:empresa_|somos_|a_)?controlador[a]?(?:_(?:de|dos)_dados)?", "operador": r"(?:empresa_|somos_|a_)?operador[a]?(?:_(?:de|dos)_dados)?"}
_ROMAN = ("i", "ii", "iii", "iv", "v", "vi", "vii", "viii", "ix", "x")


def _one(table: dict[str, str], value: str) -> Optional[str]:
    return next((name for name, pattern in table.items() if re.fullmatch(pattern, value)), None)


def meaning(key: str, value: Any, article_7: tuple[str, ...] = ()) -> str:
    """The word of the vocabulary that *value* stands for, or *value* normalized."""
    text = normalize(value).replace("legal_ou_regulatoria", "legal")
    if key.startswith("base_legal"):
        article = re.fullmatch(r"art(?:igo)?_7o?_(?:inciso_)?([ivx]+)", text)
        if article and article[1] in _ROMAN and article_7:
            return article_7[_ROMAN.index(article[1])]
        return _one(_BASES, text) or text
    if key == "mecanismo":
        return _one(_MECHANISMS, text) or text
    if key == "papel":
        return _one(_ROLES, text) or text
    if key == "categorias":
        return _KINDS.get(text, text)
    return text


_KINDS = {word: kind for kind, words in {
    "saude": "dados_de_saude sintomas prontuario diagnostico exames doenca medicamentos",
    "biometria": "biometrico dados_biometricos digital impressao_digital rosto reconhecimento_facial",
    "raca": "etnia raca_ou_etnia cor", "religiao": "religioso crenca", "politica": "opiniao_politica",
    "documento": "cpf rg cnh passaporte cnpj documentos", "curriculo": "curriculos emprego escolaridade profissao cargo experiencia_profissional",
    "nome": "nomes nome_completo", "contato": "contatos email e_mail emails e_mails telefone telefones celular whatsapp",
    "endereco": "enderecos cep localizacao", "nascimento": "idade data_de_nascimento data_nascimento",
    "identificador": "ip cookie cookies id_do_usuario", "financeiro": "renda salario dados_financeiros cartao conta_bancaria",
    "demografico": "sexo genero estado_civil",
    "conversas": "mensagem mensagens conversa chat texto_livre emails_recebidos",
    "imagem": "foto fotos imagens video videos", "voz": "audio audios gravacao gravacoes ligacoes",
}.items() for word in words.split()}

# Two letters → the names people write
_COUNTRIES = {name: code for code, names in {
    "BR": "brasil brazil", "US": "estados_unidos estados_unidos_da_america eua usa united_states u_s", "CN": "china",
    "GB": "reino_unido inglaterra uk united_kingdom", "CA": "canada", "JP": "japao japan", "IN": "india", "IL": "israel",
    "SG": "singapura singapore cingapura", "KR": "coreia_do_sul south_korea", "AU": "australia", "CH": "suica switzerland",
    "AR": "argentina", "CL": "chile", "MX": "mexico", "UY": "uruguai uruguay", "CO": "colombia",
    "EU": "uniao_europeia european_union ue", "AT": "austria", "BE": "belgica belgium", "BG": "bulgaria", "HR": "croacia croatia",
    "CY": "chipre cyprus", "CZ": "republica_tcheca tchequia czechia", "DK": "dinamarca denmark", "EE": "estonia",
    "FI": "finlandia finland", "FR": "franca france", "DE": "alemanha germany", "GR": "grecia greece", "HU": "hungria hungary",
    "IE": "irlanda ireland", "IT": "italia italy", "LV": "letonia latvia", "LT": "lituania lithuania", "LU": "luxemburgo luxembourg",
    "MT": "malta", "NL": "holanda paises_baixos netherlands", "PL": "polonia poland", "PT": "portugal", "RO": "romenia romania",
    "SK": "eslovaquia slovakia", "SI": "eslovenia slovenia", "ES": "espanha spain", "SE": "suecia sweden",
    "IS": "islandia iceland", "LI": "liechtenstein", "NO": "noruega norway",
}.items() for name in names.split()}


def country_code(value: Any) -> Optional[str]:
    text = str(value).strip()
    return _COUNTRIES.get(normalize(text)) or (text.upper() if re.fullmatch(r"[A-Za-z]{2}", text) else None)


def a_place(value: Any) -> Optional[str]:
    """A country, or "global" for a service that may process the data anywhere."""
    if normalize(value) in {"global", "mundial", "varios_paises", "qualquer_pais", "mundo_todo", "worldwide", "exterior"}:
        return "global"
    return country_code(value)


def a_day(value: Any) -> Optional[date]:
    """2027-12-31, or 31/12/2027 as it is written in Brazil."""
    text = str(value).strip()
    written = re.fullmatch(r"(\d{1,2})[/.-](\d{1,2})[/.-](\d{4})", text)
    try:
        return date(int(written[3]), int(written[2]), int(written[1])) if written else date.fromisoformat(text)
    except ValueError:
        return None


def yes_or_no(value: Any) -> Optional[bool]:
    if isinstance(value, bool):
        return value
    text = normalize(value)
    if text in {"sim", "s", "yes", "y", "true", "verdadeiro", "1"}:
        return True
    if text in {"nao", "n", "no", "false", "falso", "0"}:
        return False
    # "não, sempre há revisão humana"
    start = re.match(r"\s*(sim|n[ãa]o)\s*[,;.:(-]", str(value).lower())
    return None if not start else start[1] == "sim"


# What people call the service → the company that receives the data
_PRODUCTS = {"chatgpt": "openai", "gpt": "openai", "dall_e": "openai", "whisper": "openai", "claude": "anthropic", "gemini": "google", "vertex": "google",
             "bedrock": "aws", "amazon": "aws", "grok": "xai", "qwen": "alibaba", "kimi": "moonshot", "doubao": "bytedance",
             "hunyuan": "tencent", "qianfan": "baidu"}


def company_words(name: str) -> set[str]:
    """"OpenAI, Inc.", "Open AI" and "ChatGPT" are {"openai"}."""
    words = set(re.sub(r"(?:^|_)(open|x)_ai(?=_|$)", r"_\1ai", normalize(name)).split("_")) - {""}
    known = {_PRODUCTS[w] for w in words if w in _PRODUCTS}
    # "Azure OpenAI" and "Claude na AWS" are contracts with Microsoft and Amazon
    return {w for w in words if w not in _PRODUCTS} | (known if not words & {"azure", "aws", "microsoft"} else set())
