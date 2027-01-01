<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/hero-pt-dark.png">
    <img src="docs/images/hero-pt-light.png" alt="veribom. O app envia o que as pessoas digitam, incluindo dados de saúde, para a OpenAI. Ao lado, as duas linhas de código por onde o dado entra e sai." width="100%">
  </picture>
</p>

<p align="center">
  <a href="README.md">English</a> · <b>Português</b> · <a href="https://deltacodec.github.io/veribom/">Site</a> · <a href="docs/reference.md">Referência (em inglês)</a> · <a href="CHANGELOG.md">Mudanças</a>
</p>

<p align="center">
  <a href="https://github.com/DeltaCodec/veribom/actions/workflows/ci.yml"><img src="https://github.com/DeltaCodec/veribom/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="https://pypi.org/project/veribom/"><img src="https://img.shields.io/pypi/v/veribom.svg?color=131313" alt="Versão no PyPI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/licen%C3%A7a-MIT-131313.svg" alt="Licença MIT"></a>
</p>

**O veribom lista a IA que existe no seu projeto: os modelos, as empresas e os dados que cada uma recebe, com a linha do código.**
É um AI-BOM (lista de materiais de IA) feito só lendo o código, sem conta e sem chave de API. Também aponta quais bibliotecas
atualizar primeiro e compara o que você declara para a LGPD com o que o código faz.

> Isto é um alpha. Veja [o que ele ainda não faz](#o-que-ele-ainda-não-faz).

## Experimente

**Windows**, no PowerShell:

```powershell
irm https://raw.githubusercontent.com/DeltaCodec/veribom/main/install.ps1 | iex
```

**Mac e Linux:**

```bash
curl -LsSf https://raw.githubusercontent.com/DeltaCodec/veribom/main/install.sh | sh
```

Depois, em qualquer pasta:

```bash
veribom
```

Não precisa ter Python. O [script](install.ps1) instala o [uv](https://docs.astral.sh/uv) se faltar, e o veribom com ele. Se preferir não rodar o script,
`uv tool install veribom` e `pipx install veribom` fazem o mesmo.

**Para atualizar:** escolha no menu quando o veribom avisar que saiu uma versão nova, ou rode `veribom update`. Se você tem a versão 0.2.0, que ainda não tem
isso, rode de novo a linha de instalação.

Ele abre no terminal inteiro, e você escolhe com as setas: escanear, ver o que corrigir, ver a IA do projeto ou abrir o painel no navegador.
Os resultados ficam em `~/.veribom`, fora do seu projeto.

<img src="docs/images/terminal-pt.png" alt="O veribom no terminal inteiro, com um pequeno krill cor-de-rosa: para onde vão os dados, os modelos encontrados, as falhas nas bibliotecas, a LGPD e um menu com o que fazer." width="100%">

O painel é uma página HTML que funciona sem servidor e sem internet. Se preferir comandos, use `veribom scan .` e `veribom dashboard`.

## O que você vê

### Resumo: uma frase, e o caminho por trás dela

<img src="docs/images/overview-pt.png" alt="A aba Resumo: uma frase diz o que é enviado e para quem, e um desenho vai do que as pessoas digitam, passando por cada arquivo, até a OpenAI, a Groq e a Anthropic." width="100%">

### IA: cada empresa, seus modelos e o que ela recebe

<img src="docs/images/ai-pt.png" alt="A aba IA: OpenAI, Groq e Anthropic, cada uma com o modelo usado, o arquivo em que ele está e os dados que recebe." width="100%">

### A prova: clique em um caminho e leia o código

<img src="docs/images/proof-pt.png" alt="Um painel sobre a página com o código de app/atendimento.py. A linha por onde o dado entra e a linha por onde ele sai estão marcadas." width="100%">

<table>
  <tr>
    <td width="50%" valign="top"><b>Pendências</b><br>O que corrigir, do mais urgente ao menos.<br><br><img src="docs/images/todo-pt.png" alt="A aba Pendências, com cinco tarefas em ordem de urgência."></td>
    <td width="50%" valign="top"><b>Bibliotecas</b><br>Cada biblioteca, suas falhas conhecidas e sua licença.<br><br><img src="docs/images/packages-pt.png" alt="A aba Bibliotecas, com uma barra de falhas por gravidade em cada biblioteca."></td>
  </tr>
</table>

### Privacidade: a LGPD, os arquivos e cada verificação

<img src="docs/images/privacy-pt.png" alt="A aba Privacidade: contradições e respostas pendentes da declaração da LGPD, um arquivo com dado pessoal que está no Git e o resultado de cada verificação." width="100%">

<sub>As imagens são de um scan de verdade em um projeto inventado. Ninguém nele existe.</sub>

## O que ele confere

| | |
|---|---|
| **Modelos** | Os nomes de modelos no código, em listas, valores padrão e arquivos de configuração, quando estão ligados a um uso. Python, JavaScript e TypeScript |
| **Dados enviados à IA** | O que as pessoas digitam, falam ou enviam, e campos pessoais como `sintomas` ou `cpf`, seguidos até a chamada que os envia. Python, JavaScript, TypeScript e fluxos do n8n |
| **Quem recebe** | A empresa, o país dela, a região que o código pede e o que a empresa publica sobre onde processa os dados |
| **Arquivos com dado pessoal** | Colunas de arquivos CSV, JSON, Parquet e SQL, e se o arquivo está no Git |
| **Bibliotecas** | Falhas conhecidas, começando pelas que já são usadas em ataques, e a versão que corrige. Licenças também |
| **Com o que os modelos foram treinados** | Para modelos do Hugging Face, os datasets e o resumo público que cada um e os modelos de origem declaram |
| **Arquivos de modelo e datasets** | Pickles inseguros, arquivos adulterados, classe de risco na lei europeia de IA, origem dos dados de treino |
| **LGPD** | `veribom lgpd init` cria um rascunho. Você responde, e cada scan compara as respostas com o código |

Ele grava um arquivo JSON e, com `--spdx`, um no padrão SPDX 3.0.1.

## Quanto dá para confiar

Rodamos o veribom em projetos públicos que ele nunca tinha visto, com as respostas certas anotadas antes de cada rodada ou, nos modelos, sem ver qual ferramenta tinha dado cada nome.
Estes são os resultados da primeira rodada, sem nenhuma correção:

| Pergunta | Acertos |
|---|---|
| Quais modelos de IA o projeto usa? | 148 de 156 modelos (95%), em 126 projetos sorteados por linguagem e data |
| O projeto é um servidor MCP? | 67 de 72 servidores (93%), em 95 projetos |
| Que ferramentas esse servidor oferece? | Uma lista para 57 desses 67 (85%), que pode não estar completa |
| O projeto envia dados das pessoas a uma empresa de IA? | 149 de 173 projetos (86%) |
| A frase do topo está toda certa e completa? | 24 de 45 projetos (53%) |
| Quais colunas têm dado pessoal? | 112 de 129 colunas (87%) |
| Falhas conhecidas, comparadas com `npm audit` e `pip-audit` | 5.473 de 5.476, em 72 projetos |

- Primeiro publicamos 30 de 45 (67%) para a frase. Ao reler o código, vimos que as nossas próprias respostas tinham sido tolerantes demais: 4 dessas frases
  diziam "o que as pessoas digitam" de um conteúdo que vem de outro lugar, e 2 deixavam de fora o mais importante, como um contrato inteiro enviado ao Google.
- Das outras 15 frases, 10 citavam a empresa e diziam que o código não deixa ver o que é enviado, e 5 deixavam algo de fora.
- Dos 176 nomes de modelo que ele listou nesses 126 projetos, 7 não eram modelos (4%), e 21 são discutíveis, como pesos que o próprio projeto treina. O lote anterior teve 22% de nomes errados, e levou às últimas correções.
- Os resultados de modelos e de MCP foram julgados com ajuda de uma IA, por quem faz o veribom. Ninguém de fora revisou.
- **Não é parecer jurídico.** Nenhum advogado revisou as verificações de LGPD, GDPR e lei europeia de IA.
- Ele lê o código e não acompanha o programa rodando, então não vê tudo. Ele costuma dizer quando não sabe, mas nem sempre: confira as linhas que ele aponta.

## O que ele ainda não faz

- Só alguns agentes são reconhecidos, e as ferramentas de um servidor MCP com nome criado enquanto ele roda não são vistas.
- Um modelo escolhido só nas configurações de um servidor, e não no código, não é visto.
- Ele exporta em SPDX, e ainda não em CycloneDX.
- Modelos de bibliotecas pouco comuns, principalmente de voz e vídeo, podem escapar.

Se você precisa disso hoje, veja o [cdxgen](https://github.com/cdxgen/cdxgen), o [ai-bom da Trusera](https://github.com/Trusera/ai-bom) e o
[AI BOM da Cisco](https://github.com/cisco-ai-defense/aibom). Para seguir dados pessoais em empresas grandes, o [HoundDog.ai](https://github.com/hounddogai/hounddog).

## O que sai da sua máquina

O seu código não sai. Para consultar falhas e licenças, o veribom pergunta ao OSV, NVD, PyPI, npm e Hugging Face pelos nomes e versões das
suas bibliotecas e modelos. `--no-cve --no-pypi --no-hub` desliga isso.

Uma vez por dia, quando abre no terminal inteiro, ele também pergunta ao PyPI se saiu um veribom novo. `VERIBOM_NO_UPDATE_CHECK=1` desliga isso.

A única exceção é `--ai-review`, desligada por padrão: ela envia código ao modelo de linguagem que você escolher, que pode ser um na sua máquina.

## No CI

```bash
veribom scan . --fail-on action-required
```

Opções, configurações e o formato da saída estão na [referência](docs/reference.md), em inglês.

## Contribuir

Veja [CONTRIBUTING.md](CONTRIBUTING.md). Para relatar uma vulnerabilidade, siga o [SECURITY.md](SECURITY.md) e, por favor, não abra uma issue pública.

## Licença

MIT, veja [LICENSE](LICENSE). A página inclui as fontes [Schibsted Grotesk](https://github.com/schibsted/schibsted-grotesk) e
[Spline Sans Mono](https://github.com/SorkinType/SplineSansMono) (OFL 1.1), ícones do [Lobe Icons](https://github.com/lobehub/lobe-icons) (MIT)
e bandeiras do [flag-icons](https://github.com/lipis/flag-icons) (MIT), com as licenças em `aibom/panel/assets`.
Nomes e logos pertencem às suas empresas. O veribom não tem ligação com elas.
