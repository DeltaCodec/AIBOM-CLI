"""Drafts the `lgpd:` section from what the scan found, for a person to complete."""
from __future__ import annotations

import json

from aibom.scanner.llm_apis import country_of
from aibom.scanner.origins import TEST_FILE

from .catalog import BASES_ART_7, BASES_ART_11, CATEGORIES, MECHANISMS


def draft_section(bom: dict, sdk_uses: list | None = None) -> str:
    q = json.dumps       # a JSON string is a valid YAML string
    lines = [
        "lgpd:",
        "  # Rascunho gerado pelo veribom. Complete o que está vazio.",
        "  # As respostas são suas: a ferramenta não dá parecer jurídico.",
        "  papel:                    # controlador ou operador",
        "  pequeno_porte:            # true ou false",
        "  encarregado: {nome: \"\", contato: \"\"}",
        "  canal_titular: \"\"         # obrigatório se for pequeno porte sem encarregado",
        "",
        f"  # base_legal: {', '.join(sorted(BASES_ART_7))}",
        f"  # base_legal_sensiveis: {', '.join(sorted(BASES_ART_11))}",
        f"  # mecanismo: {', '.join(sorted(MECHANISMS))}",
        "  # pais é o da empresa. processado_em é onde os dados são processados: está no contrato ou na conta,",
        "  # e pode ser um país, uma lista ou global.",
        "  tratamentos:",
    ]
    providers: dict[str, str] = {}
    for c in bom.get("llmApiCalls", []):
        if c["provider"] not in ("local model", "unknown provider") and c["content"] != "fixed":
            providers[c["provider"]] = c["providerCountry"] or ""

    for use in sdk_uses or []:
        if use.provider not in ("local model", "unknown provider"):
            providers.setdefault(use.provider, country_of(use.provider) or "")

    unnamed = sorted({c["file"] for c in bom.get("llmApiCalls", []) if c["provider"] == "unknown provider"
                      and c["content"] != "fixed" and c.get("likelyProvider") in (None, "local model") and not TEST_FILE.search(c["file"])})
    sent = {f["category"] for c in bom.get("llmApiCalls", []) if c["provider"] != "local model" for f in c["personalFields"]}
    seen = sorted(name for name, ids in CATEGORIES.items() if ids & sent)
    files = [f for f in bom.get("personalData", []) if f["personalColumns"]]
    for f in files or [None]:
        columns = f["personalColumns"] if f else []
        ids = {c["category"] for c in columns}
        if f:
            shown = ", ".join(c["column"] for c in columns[:8]).replace("\n", " ")
            lines += [f"    - nome: {q(f['path'], ensure_ascii=False)}",
                      f"      dados: {q(f['path'], ensure_ascii=False)}   # colunas: {shown}"]
        else:
            lines += ["    - nome: \"\"",
                      "      dados: \"\"             # arquivo do projeto; se estiverem fora dele, use:",
                      f"      categorias: []        # {', '.join(sorted(CATEGORIES))}"]
        if seen and not f:
            lines.append(f"      # o código parece enviar a uma IA: {', '.join(seen)}")
        lines += ["      finalidade: \"\"        # para quê, com quais dados e para quem",
                  "      base_legal:"]
        if any(c["sensitive"] for c in columns):
            lines.append("      base_legal_sensiveis: # há dado sensível: precisa estar no art. 11")
        lines.append("      retencao_ate:         # data, como 2027-12-31")
        if "birth" in ids or not f:
            lines.append("      ha_menores:           # true ou false")
        lines.append("      decisao_automatizada: {usa: , canal_revisao: \"\"}")
        if providers or unnamed:
            lines.append("      compartilhado_com:    # apague quem não recebe estes dados")
            for name, country in sorted(providers.items()):
                where = sorted({c["region"] for c in bom.get("llmApiCalls", []) if c["provider"] == name and c.get("region")})
                lines.append(f"        - {{quem: {q(name)}, pais: {q(country)}, processado_em: \"\", mecanismo: }}"
                             + (f"   # o código usa a região {', '.join(where)}" if where else ""))
            if unnamed:
                lines += ["        # uma IA que o veribom não identificou: diga qual é",
                          f"        - {{quem: \"\", pais: \"\", processado_em: \"\", mecanismo: , onde: {q(unnamed, ensure_ascii=False)}}}"]
    if providers:
        lines += ["  # Provedores que não recebem dado pessoal nenhum, com o motivo:",
                  "  apis_sem_dados_pessoais: []   # - {quem: OpenAI, motivo: \"...\"}"]
    lines += ["  # Campos apontados por engano, com o motivo:",
              "  nao_pessoais: []              # - {campo: email_template, motivo: \"...\"}"]
    return "\n".join(lines) + "\n"
