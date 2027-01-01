<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/hero-en-dark.png">
    <img src="docs/images/hero-en-light.png" alt="veribom. The app sends what people type, including health data, to OpenAI. Beside it, the two lines of code where the data comes in and goes out." width="100%">
  </picture>
</p>

<p align="center">
  <b>English</b> · <a href="README.pt-BR.md">Português</a> · <a href="https://deltacodec.github.io/veribom/">Website</a> · <a href="docs/reference.md">Reference</a> · <a href="CHANGELOG.md">Changelog</a>
</p>

<p align="center">
  <a href="https://github.com/DeltaCodec/veribom/actions/workflows/ci.yml"><img src="https://github.com/DeltaCodec/veribom/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="https://pypi.org/project/veribom/"><img src="https://img.shields.io/pypi/v/veribom.svg?color=131313" alt="PyPI version"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-131313.svg" alt="MIT license"></a>
</p>

**veribom lists the AI inside your project: the models, the companies, and the data each one receives, with the line of code.**
It is an AI bill of materials (AI-BOM) made by reading the code, with no account and no API key. It also says which packages to
upgrade first, and compares what you declare under the LGPD, the Brazilian privacy law, with what the code does.

> This is an alpha. See [what it does not do yet](#what-it-does-not-do-yet).

## Try it

**Windows**, in PowerShell:

```powershell
irm https://raw.githubusercontent.com/DeltaCodec/veribom/main/install.ps1 | iex
```

**macOS and Linux:**

```bash
curl -LsSf https://raw.githubusercontent.com/DeltaCodec/veribom/main/install.sh | sh
```

Then, in any folder:

```bash
veribom
```

You do not need Python. The [script](install.ps1) installs [uv](https://docs.astral.sh/uv) if it is missing, and veribom with it. If you would rather not run it,
`uv tool install veribom` and `pipx install veribom` do the same.

**To update:** choose it in the menu when veribom says there is a new version, or run `veribom update`. If you have version 0.2.0, which does not have it, run the
install line again.

It opens in the whole terminal, and you choose with the arrows: scan, see what to fix, see the AI of the project, or open the dashboard in the browser.
The results are kept in `~/.veribom`, outside your project.

<img src="docs/images/terminal-en.png" alt="veribom in the whole terminal, with a small pink krill: where the data goes, the models found, the flaws in the packages, the LGPD, and a menu of what to do." width="100%">

The dashboard is one HTML page that works without a server and without the internet. If you prefer commands, use `veribom scan .` and `veribom dashboard`.

## What you see

### Overview: one sentence, and the path behind it

<img src="docs/images/overview-en.png" alt="The Overview tab: a sentence says what is sent and to whom, and a diagram goes from what people type, through each file, to OpenAI, Groq and Anthropic." width="100%">

### AI: each company, its models and what it receives

<img src="docs/images/ai-en.png" alt="The AI tab: OpenAI, Groq and Anthropic, each with the model in use, the file where it is, and the data it receives." width="100%">

### The proof: click on a path and read the code

<img src="docs/images/proof-en.png" alt="A panel over the page with the code of app/intake.py. The line where the data comes in and the line where it goes out are highlighted." width="100%">

<table>
  <tr>
    <td width="50%" valign="top"><b>To do</b><br>What to fix, the most urgent first.<br><br><img src="docs/images/todo-en.png" alt="The To do tab, with five tasks in order of urgency."></td>
    <td width="50%" valign="top"><b>Packages</b><br>Every package, its known flaws and its license.<br><br><img src="docs/images/packages-en.png" alt="The Packages tab, with a bar of flaws by severity for each package."></td>
  </tr>
</table>

### Privacy: the LGPD, the files and every check

<img src="docs/images/privacy-en.png" alt="The Privacy tab: contradictions and pending answers of the LGPD declaration, a file with personal data that is in Git, and the result of each check." width="100%">

<sub>The pictures are of a real scan of an invented project. Nobody in it exists.</sub>

## What it checks

| | |
|---|---|
| **Models** | Names of models in the code, in lists, defaults and settings files, when they are linked to a use. Python, JavaScript and TypeScript |
| **Data sent to AI** | What people type, say or upload, and personal fields such as `symptoms` or `cpf`, followed to the call that sends them. Python, JavaScript, TypeScript and n8n workflows |
| **Who receives it** | The company, its country, the region the code asks for, and what the company publishes about where it processes the data |
| **Files with personal data** | Columns of CSV, JSON, Parquet and SQL files, and whether the file is in Git |
| **Packages** | Known flaws, the ones already used in attacks first, and the version that fixes them. Licenses too |
| **What models were trained on** | For Hugging Face models, the datasets and the public summary that each one and the models it was made from declare |
| **Model files and datasets** | Unsafe pickles, tampered files, EU AI Act risk class, origin of the training data |
| **LGPD** | `veribom lgpd init` writes a draft. You answer, and each scan compares the answers with the code |

It writes a JSON file, and a standard SPDX 3.0.1 one with `--spdx`.

## How far to trust it

We scanned public projects that veribom had never seen, and wrote down the right answers before each run or, for the models, without seeing which tool had named each one.
These are the results of the first run, before any correction:

| Question | Right |
|---|---|
| Which AI models does the project use? | 148 of 156 models (95%), in 126 projects drawn by language and date |
| Is the project an MCP server? | 67 of 72 servers (93%), in 95 projects |
| Which tools does that server give? | A list for 57 of those 67 (85%), and it may not be complete |
| Does the project send people's data to an AI company? | 149 of 173 projects (86%) |
| Is the whole sentence at the top right and complete? | 24 of 45 projects (53%) |
| Which columns hold personal data? | 112 of 129 columns (87%) |
| Known flaws, against `npm audit` and `pip-audit` | 5,473 of 5,476, in 72 projects |

- We published 30 of 45 (67%) for the sentence at first. Reading the code again showed that our own answers had been too lenient: 4 of those sentences said
  "what people type" of content that comes from somewhere else, and 2 left out the most important part, such as a whole contract sent to Google.
- Of the other 15 sentences, 10 named the company and said the code does not show what is sent, and 5 left something out.
- Of the 176 model names it listed in those 126 projects, 7 were not models (4%), and 21 are open to discussion, such as weights that the project trains itself. The batch before had 22% of wrong names, which led to the last corrections.
- The results for models and MCP were judged with the help of an AI, by those who make veribom. Nobody from outside has reviewed them.
- **It is not legal advice.** No lawyer has reviewed the LGPD, GDPR and EU AI Act checks.
- It reads code and does not watch it run, so it cannot see everything. It usually says so when it does not know, but not always: check the lines it points to.

## What it does not do yet

- Only some agents are recognised, and tools of an MCP server with a name made while it runs are not seen.
- A model chosen only in the settings of a server, and not in the code, is not seen.
- It exports SPDX, and not CycloneDX yet.
- Models of less common libraries, mostly of voice and video, may be missed.

If you need that today, see [cdxgen](https://github.com/cdxgen/cdxgen), [ai-bom by Trusera](https://github.com/Trusera/ai-bom) and
[AI BOM by Cisco](https://github.com/cisco-ai-defense/aibom). To follow personal data in large companies, [HoundDog.ai](https://github.com/hounddogai/hounddog).

## What leaves your machine

Your code does not. To look up flaws and licenses, veribom asks OSV, NVD, PyPI, npm and Hugging Face about the names and versions of
your packages and models. `--no-cve --no-pypi --no-hub` turns that off.

Once a day, when it opens in the whole terminal, it also asks PyPI whether there is a new veribom. `VERIBOM_NO_UPDATE_CHECK=1` turns that off.

The only exception is `--ai-review`, off by default: it sends code to the language model you choose, which can be one on your machine.

## In CI

```bash
veribom scan . --fail-on action-required
```

Options, settings and the format of the output are in the [reference](docs/reference.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). To report a vulnerability, follow [SECURITY.md](SECURITY.md) and please do not open a public issue.

## License

MIT, see [LICENSE](LICENSE). The page includes the fonts [Schibsted Grotesk](https://github.com/schibsted/schibsted-grotesk) and
[Spline Sans Mono](https://github.com/SorkinType/SplineSansMono) (OFL 1.1), icons from [Lobe Icons](https://github.com/lobehub/lobe-icons) (MIT)
and flags from [flag-icons](https://github.com/lipis/flag-icons) (MIT), with their licenses in `aibom/panel/assets`.
Names and logos belong to their companies. veribom is not affiliated with them.
