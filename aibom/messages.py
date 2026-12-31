"""Words of the terminal report and of the dashboard, in Portuguese and in English.

The verdict is written in English and the LGPD findings in Portuguese, in the BOM too. Here
they are put in the language of whoever reads them, one phrase at a time.
"""
from __future__ import annotations

import re

_VERDICT_PT = [      # English phrase → Portuguese; longer ones first
    (r"(\d+) items? could not be analyzed", r"\1 item(ns) não puderam ser analisados"),
    (r"(\d+) packages? with a license not allowed", r"\1 biblioteca(s) com licença não permitida"),
    (r"(\d+) packages? with a license to review", r"\1 biblioteca(s) com licença a revisar"),
    (r"(\d+) packages? with unknown license", r"\1 biblioteca(s) com licença desconhecida"),
    (r"All compliant", "Nada a revisar"),
    (r"(\d+) to fix now", r"\1 para corrigir já"), (r"(\d+) to fix soon", r"\1 para corrigir em breve"),
    (r"(\d+) minor or in development tools", r"\1 menores ou só de desenvolvimento"),
    (r"(\d+) packages? not checked", r"\1 biblioteca(s) não verificadas"),
    (r"no exact version", "sem versão exata"), (r"lookup failed", "consulta falhou"),
    (r"lookup disabled", "consulta desligada"), (r"not looked up", "não consultadas"),
    (r"None found", "Nenhum encontrado"),
    (r"(\d+) data files? with personal data", r"\1 arquivo(s) com dados pessoais"),
    (r"(\d+) with sensitive data", r"\1 com dado sensível"), (r"(\d+) committed to git", r"\1 no Git"),
    (r"(\d+) data files? not analyzed", r"\1 arquivo(s) de dados não analisados"),
    (r"(\d+) data files? with free text to review", r"\1 arquivo(s) com texto livre a revisar"),
    (r"(\d+) data files? covered by the LGPD declaration, see LGPD", r"\1 arquivo(s) na declaração da LGPD, veja LGPD"),
    (r"No flags", "Nada encontrado"),
    (r"(\d+) datasets? flagged HIGH risk", r"\1 dataset(s) de ALTO risco"), (r"(\d+) datasets? flagged", r"\1 dataset(s) apontados"),
    (r"personal data, some sensitive, may be sent to (.+) \(", r"dados pessoais, alguns sensíveis, podem ir para \1 ("),
    (r"\((?=[^()]*\b(?:messages|files|voice|open page|text)\b)([^()]*)\)$", lambda m: "(" + ", ".join(
        {"text": "texto", "messages": "mensagens", "files": "arquivos", "voice": "voz", "open page": "página aberta"}.get(w, w) for w in m[1].split(", ")) + ")"),
    (r"personal data may be sent to (.+), according to a language model \((\d+) of (\d+) with evidence in the code\)",
     r"dados pessoais podem ir para \1, segundo um LLM (\2 de \3 com prova no código)"),
    (r"personal data may be sent to (.+) \(", r"dados pessoais podem ir para \1 ("),
    (r"what people type, say or upload is sent to (.+); it may hold personal data",
     r"o que as pessoas digitam, falam ou enviam vai para \1; pode conter dado pessoal"),
    (r"content of (\d+) calls? to (.+) not determined", r"não sei o que \1 chamada(s) enviam a \2"),
    (r"(\d+) files? using AI, what they send was not determined", r"\1 arquivo(s) usam IA, e não sei o que enviam"),
    (r"(\d+) calls? to (.+) covered by the LGPD declaration, see LGPD", r"\1 chamada(s) a \2 na declaração da LGPD, veja LGPD"),
    (r"what people send goes to (.+); not reviewed, by configuration", r"o que as pessoas enviam vai para \1; não revisado, por configuração"),
    (r"unknown provider", "fornecedor não identificado"),
    (r"Only fixed text in the calls that were found", "Só texto fixo nas chamadas encontradas"),
    (r"(\d+) contradictions?", r"\1 contradição(ões)"), (r"(\d+) to confirm", r"\1 a confirmar"),
    (r"(\d+) unanswered", r"\1 sem resposta"),
    (r"Declaration complete in the points checked \(not legal advice\)", "Declaração completa nos pontos verificados (não é parecer jurídico)"),
    (r"(\d+) datasets? to review manually", r"\1 dataset(s) para revisar à mão"), (r"All documented", "Todos documentados"),
    (r"No models scanned", "Nenhum encontrado"), (r"(\d+) models? TAMPERED", r"\1 modelo(s) ADULTERADOS"),
    (r"(\d+) models? with UNSAFE pickle", r"\1 modelo(s) com pickle PERIGOSO"),
    (r"(\d+) models? with pickle content that could not be cleared", r"\1 modelo(s) que não deu para liberar"),
    (r"(\d+) without integrity baseline", r"\1 sem hash de referência"), (r"No problems found", "Nenhum problema encontrado"),
    (r"Listed by name, files not checked", "Listados pelo nome, sem conferir os arquivos"),
    (r"(\d+) to review", r"\1 a revisar"),
]

_LGPD_EN = [         # Portuguese phrase → English
    (r"Falta a finalidade\.", "The purpose is missing."),
    (r'A finalidade "(.*)" é genérica demais\. Diga para quê, com quais dados e para quem\.',
     r'The purpose "\1" is too general. Say what for, with which data and for whom.'),
    (r"Falta a base legal\.", "The legal basis is missing."),
    (r"A base (\S+) só existe para dados sensíveis \(art\. 11\), e nenhum foi encontrado ou declarado\.",
     r"The basis \1 exists only for sensitive data (art. 11), and none was found or declared."),
    (r"Há dado sensível, mas (\S+) não está entre as bases do art\. 11\.", r"There is sensitive data, but \1 is not one of the bases of art. 11."),
    (r" No art\. 11, o contrato entra em exercicio_direitos\.", " In art. 11, a contract falls under exercicio_direitos."),
    (r"A base é consentimento: informe em consentimento ", "The basis is consent: fill in, under consentimento, "),
    (r"prova e revogacao", "prova and revogacao"),
    (r"A base é legítimo interesse: informe onde está a avaliação \(avaliacao_legitimo_interesse\)\.",
     "The basis is legitimate interest: say where the assessment is (avaliacao_legitimo_interesse)."),
    (r"Declarado como anonimizado, mas há dado que identifica a pessoa\.", "Declared as anonymized, but some data identifies the person."),
    (r" Hash de CPF se reverte testando todos os números possíveis\.", " A hash of a CPF is reversed by trying every possible number."),
    (r"Há idade ou data de nascimento\. Informe se há crianças ou adolescentes \(ha_menores\)\.",
     "There is an age or birth date. Say whether there are children or teenagers (ha_menores)."),
    (r"Há menores: explique como o melhor interesse foi avaliado \(melhor_interesse\)\.",
     "There are minors: explain how their best interest was assessed (melhor_interesse)."),
    (r"Há menores e a base é consentimento: informe como o responsável consente \(consentimento\.responsavel\)\.",
     "There are minors and the basis is consent: say how the parent or guardian consents (consentimento.responsavel)."),
    (r"Falta até quando os dados serão guardados \(retencao_ate\) ou o critério \(retencao_criterio\)\.",
     "Say until when the data is kept (retencao_ate) or the criterion (retencao_criterio)."),
    (r"O prazo venceu em (.+?), mas os arquivos ainda estão no projeto\.", r"The period ended on \1, but the files are still in the project."),
    (r"O prazo venceu em (.+?)\. Confirme se os dados foram eliminados\.", r"The period ended on \1. Confirm that the data was deleted."),
    (r"Informe se o modelo decide algo sobre a pessoa sem revisão humana \(decisao_automatizada\)\.",
     "Say whether the model decides anything about the person without human review (decisao_automatizada)."),
    (r"Há decisão automatizada: informe como a pessoa pede revisão \(decisao_automatizada\.canal_revisao\)\.",
     "There are automated decisions: say how a person asks for a review (decisao_automatizada.canal_revisao)."),
    (r"O código envia estes dados a (.+), que não está em compartilhado_com deste tratamento\.",
     r"The code sends this data to \1, which is not in compartilhado_com of this treatment."),
    (r"Informe o país de (.+)\.$", r"Say the country of \1."),
    (r"(.+) foi declarado no Brasil, mas a empresa é sediada em (.+)\. Em pais vai o da empresa; onde os dados são processados vai em processado_em\.",
     r"\1 was declared in Brazil, but the company is based in \2. pais is the country of the company; where the data is processed goes in processado_em."),
    (r"Informe onde (.+) processa os dados \(processado_em\), segundo o contrato ou a conta\.",
     r"Say where \1 processes the data (processado_em), according to the contract or the account."),
    (r" O código usa a região (.+)\.$", r" The code uses the region \1."),
    (r"Declarado que (.+) processa os dados em (.+), mas o código usa a região (.+)\.$", r"\1 is declared as processing the data in \2, but the code uses the region \3."),
    (r" Página oficial da empresa sobre isso: (\S+)$", r" The company's official page about it: \1"),
    (r"Declarado que (.+) processa os dados em (.+), mas o código não escolhe região e a empresa publica que, nesse caso, processa em (.+)\.$",
     r"\1 is declared as processing the data in \2, but the code chooses no region and the company publishes that it then processes in \3."),
    (r"Declarado sem transferência, mas (.+) processa os dados fora do Brasil \((.+)\)\.", r"Declared without a transfer, but \1 processes the data outside Brazil (\2)."),
    (r"(.+) processa os dados fora do Brasil \((.+)\): informe o mecanismo da transferência\.", r"\1 processes the data outside Brazil (\2): say the transfer mechanism."),
    (r"(.+) é de fora, mesmo processando no Brasil: confirme no contrato se alguém tem acesso de outro país\. Se tiver, informe o mecanismo; se não, use "
     r"sem_transferencia\.",
     r"\1 is a foreign company, even if it processes the data in Brazil: confirm in the contract whether anyone has access from another country. If so, say the "
     r"mechanism; if not, use sem_transferencia."),
    (r"(.+) fica fora do Brasil \((.+)\): informe o mecanismo da transferência\.", r"\1 is outside Brazil (\2): say the transfer mechanism."),
    (r"(.+) não está na lista de países reconhecidos como adequados que o veribom conhece \(União Europeia, Islândia, Liechtenstein e Noruega\)\.",
     r"\1 is not in the list of adequate countries that veribom knows (European Union, Iceland, Liechtenstein and Norway)."),
    (r"Arquivo com dados pessoais salvo no Git: quem tem acesso ao repositório tem acesso aos dados, e apagá-lo não o remove do histórico\.",
     "File with personal data committed to git: whoever can read the repository can read the data, and deleting it does not remove it from the history."),
    (r"Os dados declarados não estão no projeto\. Informe o que contêm em categorias\.",
     "The declared data is not in the project. Say what it holds in categorias."),
    (r"Informe o papel: controlador ou operador\.", "Say the role: controller (controlador) or processor (operador)."),
    (r"Informe o encarregado \(nome e contato\)\.", "Say who the data protection officer is (name and contact)."),
    (r"Pequeno porte dispensa o encarregado, mas exige um canal de contato \(canal_titular\)\.",
     "A small organization does not need an officer, but it needs a contact channel (canal_titular)."),
    (r"Nenhum tratamento de dados foi declarado\.", "No data treatment was declared."),
    (r"Arquivo com dados pessoais fora da declaração\.", "File with personal data left out of the declaration."),
    (r"Declarado que (.+) não recebe dados pessoais, mas o código parece enviar\.",
     r"\1 is declared as receiving no personal data, but the code seems to send some."),
    (r"Declarado que (.+) não recebe dados pessoais, mas o código envia o que as pessoas digitam, falam ou mandam, e ali pode haver\. "
     r"Se elas não mandam, responda user_input: ignore no aibom\.yaml\.",
     r"\1 is declared as receiving no personal data, but the code sends what people type, say or upload, and there may be some there. "
     r"If they send none, answer user_input: ignore in aibom.yaml."),
    (r"O código envia conteúdo a uma IA que o veribom não identificou\. Diga qual é em compartilhado_com, com o arquivo em onde\.",
     "The code sends content to an AI that veribom did not identify. Say which one in compartilhado_com, with the file in onde."),
    (r"O código parece enviar (.+) a (.+), e nenhum tratamento declara isso em categorias\.",
     r"The code seems to send \1 to \2, and no treatment declares it in categorias."),
    (r" É dado sensível: a base precisa estar no art\. 11\.", " It is sensitive data: the legal basis has to be in art. 11."),
    (r"O projeto parece ser da área de saúde e envia a (.+) o que as pessoas digitam, falam ou mandam\. Se houver dado de saúde, declare a "
     r"categoria saude e uma base do art\. 11\. Se não houver, explique em nao_pessoais \(campo: saude\)\.",
     r"The project seems to be about health and sends \1 what people type, say or upload. If there is health data, declare the category saude and "
     r"a basis of art. 11. If there is none, explain it in nao_pessoais (campo: saude)."),
    (r"Declarado como anonimizado, mas o código envia a (.+) o que as pessoas digitam, falam ou mandam, e ali pode haver algo que as identifique\.",
     r"Declared as anonymized, but the code sends \1 what people type, say or upload, and there may be something there that identifies them."),
    (r"\bEstados Unidos\b", "the United States"), (r"\bFrança\b", "France"), (r"\bCanadá\b", "Canada"), (r"\bReino Unido\b", "the United Kingdom"), (r"\bqualquer país\b", "any country"), (r"\bUnião Europeia\b", "European Union"),
    (r"\bBrasil\b", "Brazil"), (r"\bIrlanda\b", "Ireland"), (r"\bAlemanha\b", "Germany"), (r"\bJapão\b", "Japan"), (r"\bEspanha\b", "Spain"),
    (r"\bem processado_em use países, como BR ou US, ou global\b", "in processado_em use countries, like BR or US, or global"),
    (r": campo desconhecido ", ": unknown field "), (r"precisa ser uma data como 2027-12-31 ou 31/12/2027", "has to be a date like 2027-12-31"),
    (r"precisa ser true ou false", "has to be true or false"), (r"não existe; opções: ", "does not exist; options: "),
    (r"use o país com duas letras, como BR ou US", "use the country in two letters, like BR or US"),
    (r"compartilhado_com precisa dizer quem recebe os dados", "compartilhado_com has to say who receives the data"),
    (r"O código parece enviar dados pessoais a ", "The code seems to send personal data to "), (r"O código envia conteúdo a ", "The code sends content to "),
    (r", empresa sediada em ", ", a company based in "),
    (r", e isso não foi declarado\. Inclua em compartilhado_com ou em apis_sem_dados_pessoais\.",
     ", and this was not declared. Add it to compartilhado_com or to apis_sem_dados_pessoais."),
    (r"O projeto usa (.+), e isso não foi declarado\. O que é enviado não pôde ser analisado\.",
     r"The project uses \1, and this was not declared. What is sent could not be analyzed."),
    (r"Declarado pequeno porte, mas com larga escala e (.+): pode ser alto risco, e aí as regras simplificadas não valem\.",
     r"Declared as a small organization, but on a large scale and with \1: it may be high risk, and then the simplified rules do not apply."),
    (r"Pequeno porte com (.+): informe se o tratamento é em larga_escala\.", r"A small organization with \1: say whether the treatment is on a large scale (larga_escala)."),
    (r"dado sensível", "sensitive data"), (r"dados de crianças ou adolescentes", "data of children or teenagers"),
    (r"decisão automatizada", "automated decisions"),
]


def verdict_text(text: str, lang: str) -> str:
    """A line of the verdict, which is written in English."""
    return _put(text, _VERDICT_PT) if lang == "pt" else text


def lgpd_text(text: str, lang: str) -> str:
    """An LGPD finding, which is written in Portuguese."""
    return text if lang == "pt" else _put(text, _LGPD_EN)


def _put(text: str, phrases: list[tuple[str, str]]) -> str:
    for pattern, other in phrases:
        text = re.sub(pattern, other, text)
    # "2 modelo(s)" is for a table of patterns, not for a reader
    text = re.sub(r"(\d+)([^\d;,]*)", lambda m: m[1] + _agree(m[2], m[1] == "1"), text)
    return text


def _agree(words: str, one: bool) -> str:
    words = words.replace("contradição(ões)", "contradição" if one else "contradições")
    words = words.replace("item(ns)", "item" if one else "itens").replace("(s)", "" if one else "s")
    if one:
        for many, single in (("não puderam ser analisados", "não pôde ser analisado"), ("não verificadas", "não verificada"),
                             ("não analisados", "não analisado"), ("apontados", "apontado"), ("ADULTERADOS", "ADULTERADO"),
                             ("menores ou", "menor ou"), ("chamada enviam", "chamada envia"), ("arquivo usam", "arquivo usa"),
                             ("sei o que enviam", "sei o que envia")):
            words = words.replace(many, single)
    return words


_PAGE_PT = {         # labels of the page that come from the scan
    "Packages": "Bibliotecas", "Datasets": "Datasets", "Privacy": "Privacidade", "Models": "Modelos",
    "Known flaws": "Falhas conhecidas", "Licenses": "Licenças", "Vulnerabilities": "Falhas", "Coverage": "Cobertura",
    "LLM APIs": "APIs de IA", "LGPD": "LGPD", "CRITICAL": "CRÍTICA", "HIGH": "ALTA", "MODERATE": "MÉDIA", "MEDIUM": "MÉDIA",
    "LOW": "BAIXA", "UNKNOWN": "SEM NOTA", "Package": "Biblioteca", "Version": "Versão", "License": "Licença",
    "to review": "a revisar", "unknown": "desconhecida", "Provider": "Fornecedor", "Based in": "Sede", "Model": "Modelo",
    "Personal data": "Dados pessoais", "Seen in": "Visto em", "yes": "sim", "possible": "pode haver",
    "none found": "nenhum visto", "Integrity": "Integridade", "TAMPERED": "ADULTERADO", "OK": "OK",
    "NOT VERIFIED": "NÃO VERIFICADO", "Path": "Caminho", "Confidence": "Confiança", "REVIEW": "REVISAR",
    "CONFIRMED": "CONFIRMADO", "INFERRED": "DEDUZIDO", "File": "Arquivo", "Contradiction": "Contradição",
    "To confirm": "A confirmar", "Pending": "Pendente", "Date": "Data",
}


def page(text: str, lang: str) -> str:
    """A label of the page. A text without a translation is an error, not a gap."""
    return _PAGE_PT[text] if lang == "pt" else text
