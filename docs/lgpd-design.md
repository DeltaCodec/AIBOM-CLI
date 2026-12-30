# veribom — LGPD: requisitos e arquitetura

Status: **fases 1, 2 e 4 implementadas**, em caráter experimental; o resto é proposta
(30/12/2026). As regras não passaram por revisão jurídica.

O veribom levanta evidências e aponta lacunas. Ele **não emite parecer jurídico** e nunca
deve dizer "em conformidade com a LGPD". O catálogo abaixo precisa de revisão de um
advogado ou encarregado antes de virar produto.

## 1. Como ler a lista

Boa parte da LGPD trata de decisões da empresa, que não aparecem no código. Cada requisito
tem um tipo de cobertura:

| Sigla | Cobertura | Exemplo |
|---|---|---|
| **D** | **Detecta** no projeto, sozinho | coluna `cpf` em um CSV |
| **P** | **Pergunta**: a pessoa declara no `aibom.yaml`, e a ferramenta cobra o que falta e aponta contradições | finalidade, base legal |
| **G** | **Gera** um documento com o que foi detectado e declarado | registro do art. 37 |
| **F** | **Fora**: processo da empresa; vira só um lembrete no relatório | atender o titular no prazo |

## 2. Requisitos

### 2.1 A lei se aplica? (arts. 3 a 5 e 12)

| ID | Artigo | Requisito | Cobertura | Como entra |
|---|---|---|---|---|
| ESC-1 | 3 | Vale para tratamento no Brasil, oferta de bens ou serviços a pessoas no Brasil, ou dados coletados aqui | P | `lgpd.aplica` |
| ESC-2 | 4 | Exceções: uso particular não econômico, jornalístico, artístico, acadêmico (este ainda exige arts. 7 e 11), segurança pública | P | `lgpd.excecao`, com motivo |
| ESC-3 | 5, I | Identificar dado pessoal: informação de pessoa natural identificada ou identificável | D | detector de colunas |
| ESC-4 | 5, II | Identificar dado sensível: origem racial ou étnica, religião, opinião política, filiação a sindicato ou organização religiosa, filosófica ou política, saúde, vida sexual, genético, biométrico | D + P | detector, com categoria própria |
| ESC-5 | 5, VI, VII e IX | Definir quem é controlador e quem é operador | P | `lgpd.papel` |
| ESC-6 | 12 | Dado anonimizado sai da lei, **salvo se reversível com esforços razoáveis** | D + P | contradição: declarado anonimizado, mas com identificador ou hash de CPF |
| ESC-7 | 12, §2 | Perfil comportamental de pessoa identificada pode ser dado pessoal | P | pergunta quando houver modelo de perfil |

### 2.2 Princípios (art. 6)

| ID | Inciso | Princípio | Cobertura | Como entra |
|---|---|---|---|---|
| PRI-1 | I | Finalidade legítima, específica, explícita e informada | P | obrigatório por dataset; recusa texto genérico |
| PRI-2 | II | Adequação: uso compatível com a finalidade informada | P | finalidade da coleta × uso no treino |
| PRI-3 | III | Necessidade: mínimo de dados | D + P | lista colunas pessoais e pede justificativa; destaca as que o código não usa |
| PRI-4 | IV | Livre acesso | F | ver direitos |
| PRI-5 | V | Qualidade: exatidão e atualização | P | data e origem do dataset |
| PRI-6 | VI | Transparência | G | minuta do aviso (art. 9) |
| PRI-7 | VII | Segurança | D + P | ver SEG |
| PRI-8 | VIII | Prevenção de danos | D | CVEs e pickles, que já existem |
| PRI-9 | IX | Não discriminação | D + P | destaca raça, religião, gênero e possíveis substitutos, como CEP; não mede viés |
| PRI-10 | X | Responsabilização: provar que as medidas existem e funcionam | G | o próprio relatório, com data e versão |

### 2.3 Base legal

**Dados comuns (art. 7).** Exige ao menos uma: I consentimento · II obrigação legal ou
regulatória · III políticas públicas · IV órgão de pesquisa · V contrato · VI exercício
regular de direitos · VII proteção da vida · VIII tutela da saúde · IX legítimo interesse ·
X proteção do crédito.

**Dados sensíveis (art. 11).** Lista menor: I consentimento específico e destacado; ou, se
indispensável, II-a obrigação legal · b políticas públicas · c órgão de pesquisa ·
d exercício regular de direitos, inclusive em contrato · e proteção da vida · f tutela da
saúde · g prevenção à fraude e segurança do titular, em identificação e autenticação em
sistemas eletrônicos. **Legítimo interesse e proteção do crédito não estão aqui.**

| ID | Artigo | Requisito | Cobertura | Como entra |
|---|---|---|---|---|
| BAS-1 | 7 | Ter base legal para cada tratamento | P | `base_legal` por dataset |
| BAS-2 | 11 | Dado sensível só com as bases do art. 11 | D + P | contradição: coluna sensível + `legitimo_interesse` |
| BAS-3 | 7, §§3, 4 e 7 | Dado público também é protegido: respeitar finalidade, boa-fé e direitos | D + P | datasets raspados da web |
| BAS-4 | 7, §5 | Consentimento específico para compartilhar com outro controlador | P | se `compartilhado_com` e base = consentimento |
| BAS-5 | 8 | Consentimento comprovável, destacado, para fim determinado e revogável; o ônus da prova é do controlador | P | `consentimento.prova` e `.revogacao` |
| BAS-6 | 8, §6; 9, §2 | Avisar o titular se a finalidade mudar | P | compara finalidade entre dois BOMs |
| BAS-7 | 10 | Legítimo interesse: situação concreta, só dados estritamente necessários, com transparência | P + G | roteiro de avaliação |
| BAS-8 | 11, §4 | Proibido compartilhar dado de saúde para vantagem econômica, salvo exceções | P | alerta |
| BAS-9 | 11, §5 | Plano de saúde não pode usar dado de saúde para seleção de risco | P | alerta por setor |
| BAS-10 | 13 | Pesquisa em saúde pública: ambiente controlado, sem repasse a terceiros | P | só para órgão de pesquisa |

### 2.4 Crianças e adolescentes (art. 14)

| ID | Dispositivo | Requisito | Cobertura | Como entra |
|---|---|---|---|---|
| CRI-1 | caput | Melhor interesse da criança e do adolescente | D + P | detecta colunas como `data_nascimento`, `idade`, `escola`; pergunta se há menores |
| CRI-2 | §1 e §5 | Consentimento específico de um dos pais ou responsável, com esforço razoável de verificação | P | a ANPD admite outras bases, observado o melhor interesse (Enunciado 1/2023) |
| CRI-3 | §2 | Publicar tipos de dados, uso e como exercer direitos | G | seção do aviso |
| CRI-4 | §3 | Coleta sem consentimento só para contatar os pais (uso único, sem guardar) ou para proteção | P | alerta |
| CRI-5 | §4 | Não condicionar jogos e aplicativos a dados além do necessário | F | lembrete |
| CRI-6 | §6 | Informação simples e acessível | F | lembrete |

### 2.5 Término e eliminação (arts. 15 e 16)

| ID | Artigo | Requisito | Cobertura | Como entra |
|---|---|---|---|---|
| RET-1 | 15 | Encerrar quando a finalidade acabar, o prazo vencer, o titular pedir ou a ANPD determinar | P + D | `retencao_ate`; alerta se venceu e o arquivo ainda existe |
| RET-2 | 16 | Eliminar os dados, salvo obrigação legal, pesquisa, transferência a terceiro ou uso próprio anonimizado | P | `eliminacao` e motivo de guarda |
| RET-3 | 16 | Em IA: o que fazer com o **modelo** treinado com dados a eliminar | P | liga dataset → modelo; a lei não detalha este caso |

### 2.6 Direitos do titular (arts. 9 e 17 a 22)

| ID | Artigo | Direito ou dever | Cobertura | Como entra |
|---|---|---|---|---|
| DIR-1 | 9 | Aviso: finalidade, forma e duração, controlador, contato, compartilhamento, responsabilidades, direitos | G | minuta do aviso |
| DIR-2 | 18, I e II | Confirmação e acesso | F + G | mapa de onde estão os dados |
| DIR-3 | 18, III | Correção | F + G | idem |
| DIR-4 | 18, IV | Anonimização, bloqueio ou eliminação do excessivo ou irregular | F + G | usa PRI-3 |
| DIR-5 | 18, V | Portabilidade | F | lembrete |
| DIR-6 | 18, VI | Eliminação dos dados tratados com consentimento | F + G | mapa dataset → modelo |
| DIR-7 | 18, VII | Informar com quem os dados foram compartilhados | D + G | provedores de API detectados + declarados |
| DIR-8 | 18, VIII e IX | Informar sobre negar o consentimento e permitir revogar | P | ver BAS-5 |
| DIR-9 | 18, §6 | Avisar quem recebeu os dados sobre correção, eliminação, anonimização ou bloqueio | F + G | lista de destinatários |
| DIR-10 | 19 | Resposta imediata (simplificada) ou em até 15 dias (completa, com origem, critérios e finalidade) | F + G | rascunho da origem e dos critérios |
| DIR-11 | 20 | **Revisão de decisão tomada só por tratamento automatizado** e explicação dos critérios | P + G | `decisao_automatizada`; exige canal de revisão e critérios |
| DIR-12 | 21 | Não usar o exercício de direitos contra o titular | F | lembrete |

### 2.7 Transferência internacional (arts. 33 a 36; Resolução 19/2024)

| ID | Dispositivo | Requisito | Cobertura | Como entra |
|---|---|---|---|---|
| TRA-1 | 33 | Só transferir com um mecanismo previsto: país adequado, cláusulas-padrão, cláusulas específicas, normas corporativas, consentimento específico e demais casos | D + P | detecta API de LLM e nuvem no código; pede `mecanismo` |
| TRA-2 | 33, I; Res. 32/2026 | União Europeia reconhecida como adequada; não achei decisão para os EUA | D | tabela de países, com data e fonte |
| TRA-3 | Res. 19, art. 16 | Cláusulas-padrão adotadas na íntegra, sem alteração | P | link do contrato |
| TRA-4 | Res. 19, art. 17 | Entregar as cláusulas ao titular que pedir e publicar página em português sobre a transferência | G | minuta da página |
| TRA-5 | 36 | Comunicar à ANPD mudanças nas garantias | F | lembrete |

### 2.8 Governança e registro (arts. 37 a 41)

| ID | Artigo | Requisito | Cobertura | Como entra |
|---|---|---|---|---|
| GOV-1 | 37 | Registro das operações de tratamento, sobretudo com legítimo interesse | **G** | principal entrega |
| GOV-2 | 38 | Relatório de impacto (RIPD), quando a ANPD determinar: tipos de dados, metodologia de coleta e segurança, análise de medidas de mitigação | **G** | rascunho; a análise é humana |
| GOV-3 | 39 | Operador segue as instruções do controlador | P | contrato por fornecedor |
| GOV-4 | 41; Res. 18/2024 | Indicar encarregado e divulgar contato | P | `lgpd.encarregado` |

### 2.9 Segurança e incidentes (arts. 46 a 50)

| ID | Artigo | Requisito | Cobertura | Como entra |
|---|---|---|---|---|
| SEG-1 | 46 | Medidas técnicas e administrativas | D + P | **dado pessoal versionado no Git**, CVE grave, pickle inseguro; declara cifra e controle de acesso |
| SEG-2 | 46, §2 | Segurança desde a concepção | G | histórico de BOMs |
| SEG-3 | 47 | Segurança mesmo após o fim do tratamento | P | ver RET-2 |
| SEG-4 | 48; Res. 15/2024 | Comunicar incidente relevante à ANPD e ao titular em 3 dias úteis; guardar registro por 5 anos | F + G | dados que a comunicação pede já saem do registro |
| SEG-5 | 49 | Sistemas estruturados para segurança e boas práticas | D | veredito atual |
| SEG-6 | 50 | Programa de governança (**facultativo**, mas conta a favor na sanção: 52, §1, IX) | F | lembrete |

### 2.10 Regimes especiais

| ID | Dispositivo | Requisito | Cobertura | Como entra |
|---|---|---|---|---|
| ESP-1 | Res. 2/2022, arts. 9, 11, 14 e 15 | Pequeno porte: registro simplificado, encarregado dispensado (com canal de contato), prazos maiores | P | `lgpd.pequeno_porte` |
| ESP-2 | Res. 2/2022, arts. 3 e 4 | **Perde o benefício se houver alto risco**: um critério geral (larga escala, ou efeito significativo em direitos) + um específico (tecnologia emergente, vigilância pública, decisão só automatizada, dado sensível, de criança, adolescente ou idoso) | D + P | contradição importante para startup de IA |
| ESP-3 | 23 a 32 | Poder público: finalidade pública, publicidade, encarregado, limites a repasse para empresas | P | fora da primeira versão |
| ESP-4 | 42 a 45; 52 a 54 | Responsabilidade e sanções: até 2% do faturamento no Brasil, limite de R$ 50 milhões por infração, bloqueio, eliminação, suspensão | — | contexto no relatório; a ferramenta não calcula multa |

## 3. Arquitetura

```
 projeto ──► 1. Detectores ───► fatos ────┐
                                          ├─► 3. Regras ─► achados ─► 4. Saídas
 aibom.yaml ► 2. Declaração ─► respostas ─┘
```

**1. Detectores** — `aibom/scanner/personal_data.py`
- Lê **só nomes de colunas** por padrão: CSV, TSV, JSON e JSONL; Parquet com `pyarrow` opcional.
- `--inspecionar-amostra` (desligado por padrão) olha valores e valida, por exemplo, dígitos de CPF.
- **Nunca grava um valor** em BOM, log, cache ou mensagem de erro. Só categoria e contagem.
- Arquivo ilegível ou formato sem suporte vira "não verificado", nunca "sem dados pessoais".
- Texto livre, imagem e áudio: a ferramenta avisa que não analisa.

**2. Declaração** — seção `lgpd:` no `aibom.yaml`. O comando `veribom lgpd init` cria o
rascunho já com o que foi detectado.

```yaml
lgpd:
  papel: controlador
  pequeno_porte: true
  encarregado: {nome: "...", contato: "..."}
  tratamentos:
    - dataset: data/clientes.csv
      finalidade: "Treinar modelo de risco de inadimplência"
      base_legal: protecao_credito        # art. 7, X
      retencao_ate: 2027-12-31
      ha_menores: false
      decisao_automatizada: {usa: true, canal_revisao: "..."}
      compartilhado_com:
        - {quem: OpenAI, pais: US, mecanismo: clausulas_padrao}
```

**3. Regras** — `aibom/compliance/lgpd/`: um catálogo com os IDs acima (artigo, texto,
cobertura, versão da norma) e uma função pura por regra. Estados possíveis:

| Estado | Significa | Veredito geral |
|---|---|---|
| Contradição | fato e declaração não batem | ACTION REQUIRED |
| Pendente | falta uma resposta exigida | NEEDS ATTENTION |
| Não verificado | a checagem não pôde rodar | NOT VERIFIED |
| Declarado | respondido, sem prova técnica | — |
| Evidência | confirmado no projeto | — |
| Não se aplica | com o motivo registrado | — |

"Declarado" e "Evidência" ficam sempre separados, para o relatório não tratar uma resposta
como fato comprovado.

**4. Saídas** — `veribom lgpd report`, em português: registro (art. 37), lista de
pendências e contradições, rascunho de RIPD (art. 38) e minuta do aviso (art. 9).

### O que a fase 2 verifica

Regras em `aibom/compliance/lgpd/rules.py`: ESC-3, ESC-6, PRI-1, BAS-1, BAS-2, BAS-5, BAS-7,
CRI-1, CRI-2, RET-1, DIR-7, DIR-11, TRA-1, TRA-2, GOV-4, ESP-1, ESP-2 e SEG-1. Os demais
requisitos da seção 2 ainda não têm regra.

Diferenças em relação ao desenho original:
- "A confirmar" virou um estado próprio, para o que o código sugere mas não prova.
- "Declarado" e "Evidência" não aparecem como estados: o relatório lista só o que falta ou não
  bate, e o arquivo ou a chamada guarda em `declaredBy` o tratamento que o declara.
- `nao_pessoais` permite descartar um campo apontado por engano, com motivo registrado.

Verificação: o rascunho foi gerado e completado em 487 projetos públicos sem falha. Alterando de
propósito 74 pontos das regras, os testes perceberam todas as alterações que mudam o resultado.

### Contradições: o diferencial

1. Coluna sensível + base `legitimo_interesse` ou `protecao_credito` (arts. 7 × 11).
2. "Anonimizado" + CPF em hash. São no máximo 1 bilhão de CPFs válidos, então um hash sem
   segredo se reverte testando todos (art. 12).
3. "Sem dados pessoais" + coluna `cpf` ou `email`.
4. API de LLM fora do Brasil no código + nenhuma transferência declarada (art. 33).
5. Pequeno porte + critérios de alto risco (Res. 2/2022).
6. Prazo de retenção vencido + arquivo ainda presente (art. 15).
7. Decisão automatizada + sem canal de revisão (art. 20).
8. Dado pessoal versionado no Git (art. 46).

Os itens 4 e 5 geram "a confirmar", não acusação: ver a chamada à API não prova que dados
pessoais passam por ela.

## 4. O que corrigir no código atual

- `cnpj` conta como risco ALTO, mas identifica empresa, não pessoa natural.
- `brasil`, `brazil` e `banco` marcam o dataset como LGPD sem indicar dado pessoal.
- Dado pessoal e dado sensível se misturam: CPF e saúde recebem o mesmo nível.
- Datasets raspados da web (Reddit, LAION, The Pile) estão com GDPR = sim e LGPD = não.
  O dado público também é protegido (art. 7, §3).
- O dashboard lê `lgpdFlags`, que o BOM nunca grava: a tabela LGPD fica sempre vazia.

## 5. Fases

| Fase | Entrega | Requisitos |
|---|---|---|
| 1 | Correções da seção 4 e detector de colunas | ESC-3, ESC-4, SEG-1 |
| 2 | Declaração, catálogo e contradições | ESC, BAS, CRI, RET, GOV-4, ESP |
| 3 | Relatório: registro e pendências; depois RIPD e aviso | GOV-1, GOV-2, DIR-1 |
| 4 | Detecção de API de LLM e transferência internacional | TRA, DIR-7 |

### Teste da fase 1 contra LLMs

Tarefa: classificar nomes de colunas em pessoal, sensível ou não pessoal. Nenhum dado real foi
usado. O conjunto final (144 colunas, 12 temas) foi criado por um LLM que não participou da
comparação e só foi usado depois de fechar o vocabulário. O gabarito também é desse LLM, sem
revisão humana.

| | Encontrou | Acertou ao marcar | Sensíveis reconhecidas |
|---|---|---|---|
| veribom | 87% | 87% | 4 de 12 |
| Llama 3.3 70B | 94% | 94% | 8 de 12 |
| Mistral Small 24B | 90% | 92% | 7 de 12 |
| Gemma 3 27B | 90% | 97% | 8 de 12 |

O vocabulário fixo falha mais nos dados sensíveis. Em 12 mensagens de chat inventadas, a busca
por padrões achou 3 das 8 com dado pessoal; os cinco LLMs testados acharam as 8. Um classificador por LLM,
opcional e enviando só nomes de colunas, é candidato para uma próxima fase.

### Dados enviados a APIs de LLM

`aibom/scanner/llm_apis.py` lê a árvore sintática do código, sem executá-lo, e segue os valores
até a chamada: atribuições, listas, laços, arquivos de dados e funções do próprio projeto.

| Conteúdo da chamada | Quando | Veredito |
|---|---|---|
| Pessoal | um campo com nome de dado pessoal chega à chamada | NEEDS ATTENTION |
| Não determinado | não deu para seguir, ou passa por função de mascaramento | NOT VERIFIED |
| Fixo | só textos escritos no código | — |

O país é o da sede do provedor, e não prova onde os dados são processados. Modelo em endereço
local não conta como envio.

Validação em repositórios públicos que o detector nunca tinha visto:

| Lote inédito | Projetos | Alertas que procedem | O que mudou depois |
|---|---|---|---|
| 1 a 3 | 20, na maioria tutoriais | 49 de 65 | dado lido em execução aparecia como "fixo" |
| 4 | 57 aplicativos | 29 de 37 campos | `_client` lido como pessoa |
| 5 | 97 aplicativos | 49 de 73 campos | buscas, comparações e estatísticas |
| 6 | 98 aplicativos | 26 de 55 | endereço de hotel, repetido em 23 chamadas |
| 7 | 104 aplicativos | 24 de 61 | SMS pelo Twilio confundido com LLM |
| **8 (versão atual)** | **131 aplicativos** | **39 de 48 (81%)** | **nada** |

- No lote 8, todas as 145 chamadas que a busca textual de referência encontrou foram achadas.
- Um LLM avaliou 60 casos "não determinado" do lote 8: nenhum tinha dado pessoal evidente. Quase
  todos são texto livre do usuário.
- O resultado varia muito de um lote para outro, porque um único projeto pode concentrar os
  erros. Espere algo perto de 4 em cada 5 alertas corretos, não uma garantia.
- Erros que restam vêm de nomes como `email_playbooks`, uma tabela de modelos de mensagem.
- Os alertas foram conferidos pelo Claude, sem revisão humana, lendo nomes e trechos do código.

### Origem dos dados de treino de um modelo

Não dá para descobrir com o que um modelo foi treinado olhando os pesos. Só existe o que o
autor publica. Levantamento dos **3.373.667 modelos** públicos do Hugging Face (base
`cfahlgren1/hub-stats`, 29/12/2026), pelo campo `datasets` do cartão:

| Grupo | Modelos | Declaram | Herdam do modelo-base | Nada no campo |
|---|---|---|---|---|
| Todos | 3.373.667 | 259.914 (7,7%) | 135.061 (4,0%) | 88,3% |
| Geração de texto | 464.221 | 67.222 (14,5%) | 25.589 (5,5%) | 80,0% |
| Geração de texto, 1.000 mais baixados | 1.000 | 110 (11,0%) | 17 (1,7%) | 87,3% |

- "Declaram" exclui 11.944 modelos cujo campo só tem valores genéricos, como `imagefolder`.
- O número é otimista: um modelo ajustado costuma listar só os dados do ajuste, não os do
  treino original.
- Alguns autores descrevem os dados só no texto. Em 200 páginas sorteadas entre os modelos de
  texto com 10 mil downloads ou mais por mês e campo vazio, 12 (6%) citavam dados específicos.
  A triagem foi feita por um LLM e revisada nos casos positivos.

Cada informação leva a fonte e um nível de evidência:

| Nível | Fonte | Situação |
|---|---|---|
| Declarado | metadado `datasets` do cartão | implementado |
| Herdado | cartão do modelo-base, até 3 níveis acima | implementado |
| Documentado | resumo público exigido pela UE, artigo ou texto do cartão, com link e trecho | proposto |
| Informado pelo usuário | `aibom.yaml`, com link do documento | proposto |
| Não listado | nenhuma das anteriores; o texto do cartão ainda não é lido | implementado |

Regras:
- "Não listado" não quer dizer que o autor esconde: ele pode descrever no texto. É um resultado, não uma falha do projeto, e não muda o veredito.
- Palpite pela família do modelo fica no BOM como `INFERRED`, sem gerar alerta.
- Dado declarado de treino é informação (`origin: model_training`), sem mudar o veredito.
- Um modelo ajustado pelo próprio projeto é outro caso: os arquivos de treino são do usuário
  e passam pelo detector de colunas.

## 6. Decisões em aberto

Decidido: relatório para o encarregado, com o desenvolvedor rodando a ferramenta; só nomes de
colunas por padrão; lançamento experimental enquanto não houver revisão jurídica.

1. Quem revisa juridicamente o catálogo?
2. Pendência de LGPD deve bloquear o CI por padrão?

## 7. Fontes

- LGPD compilada pela ANPD, já com a Lei 15.352/2026 (em inglês, no portal gov.br/anpd);
  arts. 23 a 54 lidos também em transcrição em português de terceiros. O texto oficial no
  Planalto não pôde ser acessado: **conferir as citações nele antes de publicar**.
- Resoluções CD/ANPD 2/2022 e 19/2024: lidas no portal da ANPD.
- Resoluções 15/2024, 18/2024 e 32/2026 e Enunciado 1/2023: por fontes secundárias.
- A Agenda Regulatória 2027-2028 (Resolução 37/2026) prevê regras sobre legítimo interesse
  em IA generativa. O catálogo precisa guardar a versão da norma para acompanhar.
