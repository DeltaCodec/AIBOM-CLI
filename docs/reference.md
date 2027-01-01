# veribom reference

Every command, option and setting. For what veribom is and how it looks, see the [README](../README.md).

## Commands

### `veribom scan [PROJECT_PATH]`

| Flag | Default | Description |
|---|---|---|
| `--config / -c` | `aibom.yaml` | Config file path |
| `--output / -o` | auto-named | Output JSON path |
| `--output-dir` | `.` | Directory for auto-named output |
| `--spdx` | — | Also write a standard SPDX 3.0.1 JSON-LD document to this path |
| `--use-environment` | off | Take versions from the packages installed next to veribom, when it runs in the project's own environment |
| `--inspect-values` | off | Also look for CPFs, emails and phones in a sample of data values |
| `--fail-on` | — | Exit with code 1 when the verdict is this or worse: `action-required`, `needs-attention` or `not-verified` |
| `--allowlist` | — | Extra SPDX IDs to allow (repeatable) |
| `--no-audit` | off | Skip writing the audit trail |
| `--no-pypi` | off | Skip PyPI license lookups |
| `--no-hub` | off | Skip HuggingFace Hub API enrichment |
| `--no-cache` | off | Skip HuggingFace local cache scan |
| `--no-cve` | off | Skip OSV CVE enrichment |
| `--ai-review` | off | Send the code that uses AI to a language model, which says what personal data it sends |
| `--ai-max-requests` | 100 | `--ai-review` never makes more requests than this, retries included |
| `--yes`, `-y` | off | Send without asking first. Needed in CI |
| `--ai-url`, `--ai-model` | - | Where `--ai-review` sends the code (OpenAI-compatible) and the model to use |
| `--details` | off | Print every table instead of the one-screen report |
| `--lang` | system | Language of the report: `pt` or `en` |
| `--quiet / -q` | off | Suppress all terminal output |

`--output` and `--output-dir` take precedence over `output.path` in the config file.

#### Verdicts

| Verdict | Meaning |
|---|---|
| `ACTION REQUIRED` | Urgent: a flaw already used in real attacks (CISA's KEV list), a critical one with a fix in a package the project chose and its code imports, a tampered model, an unsafe pickle, or an LGPD contradiction |
| `NEEDS ATTENTION` | Something a person has to look at: other CVEs, licenses outside the allowlist, privacy flags, or datasets to review |
| `NOT VERIFIED` | Nothing wrong was found, but some check could not run: a lookup failed or was skipped, a dependency has no exact version, a license is unknown, or a pickle could not be cleared |
| `COMPLIANT` | Every check ran and found nothing |

Flaws of low severity, and anything only used to develop the project, are recorded without
changing the verdict. By default the report is one screen: up to five things to do first, what is in the project, and
what could not be checked. It is in Portuguese or English, by the system's language, `language`
in `aibom.yaml` or `--lang`. Use `--details` for every table.

### What personal data goes to which AI

The report opens with each AI provider and the personal data it receives. Fixed rules, with no
language model, follow data in Python code from where it comes in to the call that sends it:

- fields with personal names, such as `cpf` or `diagnosis`, columns of data files and SQL queries
- what people type, say or upload: web forms and APIs, Streamlit, Gradio, chat apps, e-mail, microphone.
  This works whatever the variable is called, and the report shows where it comes in and goes out

A message may or may not hold personal data, so by default it is to review. Say in `aibom.yaml` what
it means in your project. It is always listed, whatever you choose:

```yaml
user_input: review     # review (default) | personal (a clinic) | ignore (a tool for developers)
```

This is done in Python, JavaScript and TypeScript. What cannot be followed is shown as unknown, and the
verdict is then never `COMPLIANT`. A language model can read the rest:

```bash
# A model on your own machine: the code does not leave it
veribom scan . --ai-review --ai-url http://localhost:11434/v1 --ai-model llama3.3
```

With a remote address, **source code is sent to that company**: the files that use AI and the ones
that call them, with recognised keys and passwords removed. Data files are not sent. The key goes in
`VERIBOM_AI_KEY`. These settings are read only from the command line and the environment, never from
the project's `aibom.yaml`.

A finding counts as evidence only when the lines the model quotes exist in the code, the provider is
seen there too, and a second question confirms it. Even so it is an opinion to check. The model can add findings, but
never clear a file.

Set `license_policy: strict` in `aibom.yaml` to make a license outside the allowlist
`ACTION REQUIRED`.

To block a CI pipeline:

```bash
veribom scan . --fail-on not-verified
```

With `--fail-on action-required` or `needs-attention`, a `NOT VERIFIED` result does
not fail the build. Commit a lock file or pin your dependencies: a version range alone
cannot be checked for CVEs.

#### Personal data (LGPD / GDPR)

`scan` reads the column names of CSV, TSV, JSON, JSONL and Parquet files (Parquet needs
`pyarrow`) and reports the ones that look like personal or sensitive data, in Portuguese
or English, and whether the file is committed to git. Reports never contain data values.

This is a first pass, not a legal opinion. Unusual abbreviations are missed, and sensitive
columns more often than others. Free text, such as chat logs used for fine-tuning, is marked
for review: `--inspect-values` finds numbers and emails in it, but not a name or an illness
written in prose.

#### AI services

Hosted models are part of the supply chain too. `scan` lists each provider and model a project
uses as a component of the BOM and of the SPDX export: who supplies it, where that company is
based, who trained the model, whether the version is pinned, and whether personal data was found
going to it. Python, JavaScript and TypeScript are analyzed.

#### Data sent to LLM APIs

`scan` finds calls to LLM APIs in Python files and notebooks, JavaScript and TypeScript (OpenAI, Anthropic, Google,
Bedrock, Azure, Mistral, LangChain, LiteLLM and OpenAI-compatible endpoints, among others)
and follows what the code puts in them, including through your own helper functions. Each
finding gives the file and line, the provider, the country where that company is based, the
model, and the personal data fields, judging by their names.

- Calling an LLM is not a problem in itself. Only personal data that may be sent to an
  external provider changes the verdict to `NEEDS ATTENTION`.
- Content that cannot be followed is "not determined".
- The provider's country is not proof of where data is processed. Check your contract.
- When the code does not show the whole path, a finding is marked as likely. It may be wrong.
- When a project holds a conversation with people and calls an AI, but the path between the two
  is not seen, the report says exactly that.
- How often these rules are right is in the [README](../README.md#how-far-to-trust-it). Read the finding before acting on it.
- Bundled or minified JavaScript and other languages are not followed.

### `veribom lgpd init [PROJECT_PATH]`

Adds a draft `lgpd:` section to the project's `aibom.yaml`, with the files, sensitive data and
LLM providers a scan finds. A person completes it: role, purpose, legal basis, retention, who
receives the data and by which transfer mechanism. Use `--stdout` to only print it.

From then on, `veribom scan` compares the answers with the code and reports, in Portuguese:

| Status | Example | Verdict |
|---|---|---|
| Contradição | Health data declared under legitimate interest, which art. 11 does not allow | `ACTION REQUIRED` |
| A confirmar | The code sends data to a provider that is not declared, or what people type to one declared as receiving no personal data | `NEEDS ATTENTION` |
| Pendente | No legal basis given | `NEEDS ATTENTION` |

Answers can be written naturally: `Execução de contrato`, `31/12/2028`, `EUA`, `ChatGPT`. What is not understood is asked
again, never guessed. `pais` is the country of the company, and
`processado_em` where the data is processed, according to the contract: the code shows at most the region it asks for.
When it asks for none, veribom shows what the company publishes, with the link and the day it was read.
When the code does not say which AI it calls, tell it with the file: `onde: src/llm/client.ts`.

Declared files and calls no longer count as findings on their own. Fields flagged by mistake can
be listed under `nao_pessoais`, with a reason that is kept in the BOM.

This is experimental and is not legal advice. The rules have not been reviewed by a lawyer, a
declaration is what someone states and not proof, and most LGPD duties cannot be checked in code.

### `veribom resolve MODEL_ID [MODEL_ID ...]`

Resolves one or more vendor model-id strings (as found in code, config, or
IaC) into their model provider, hosting provider, and whether the id is a
floating alias that can silently resolve to a different model version. Pure
string parsing — no network access, no vendor SDK or API key required. Exits
non-zero if any id is a floating alias, has hosting indirection (governed by
a different entity than its trainer, e.g. Bedrock -> AWS), or is unresolvable.

```bash
veribom resolve claude-3-5-sonnet-latest us.anthropic.claude-3-5-sonnet-20241022-v2:0
```

### `veribom dashboard [BOM_FILE]`

Writes the result as one HTML page, in Portuguese and English, and opens it. The page shows who receives
the data, the lines of code that prove it, what to fix first, every package and the LGPD checks. It works
without a server and without the internet, and sends nothing anywhere.

| Flag | Default | Description |
|---|---|---|
| `--output / -o` | `veribom-report.html` | Where to write the page |
| `--share` | off | Leave the lines of code out, to send the page to someone else |
| `--project` | `.` | The scanned project, where the lines of code are read |
| `--lang` | the system's | `pt` or `en`. It can also be changed in the page |
| `--no-browser` | off | Only write the page |

The flag beside each company is the country of the company, not where the data is processed. Names and logos
belong to their companies; veribom is not affiliated with them.

---

### `veribom update`

Installs the last version of veribom from PyPI, in the same way it was installed: uv, pipx or pip. On Windows it happens in another window, because
an open program cannot be replaced there. `--lang` sets the language of the messages.

The full-screen program also asks PyPI, at most once a day, whether there is a new version. Set `VERIBOM_NO_UPDATE_CHECK=1` to turn that off. It is
always off when `CI` is set.

## `aibom.yaml` config reference

```yaml
# aibom.yaml — place in your project root or pass with -c

project:
  name: my-ml-project        # defaults to directory name
  version: "1.0.0"

output:
  path: null                  # a .json file inside the project; null = auto-named aibom-<name>-<timestamp>.json

# Manual model entries — supplement auto-detection
models:
  - name: bert-base-uncased
    source: huggingface
    source_id: google-bert/bert-base-uncased
    license: Apache-2.0
    version: "1.0"
    path: models/bert/pytorch_model.bin
    expected_hash: <sha256-hex>   # triggers tamper detection

# Manual dataset entries — supplement auto-detection
datasets:
  - name: squad
    source: https://huggingface.co/datasets/rajpurkar/squad
    version: "1.1"
    license: CC-BY-4.0
    gdpr_relevant: false
    lgpd_relevant: false
    confidential: false

# "review" (default) or "strict": what a license outside the allowlist means
license_policy: review

# Extra SPDX license IDs to allow beyond the default permissive list
license_allowlist:
  - LicenseRef-custom-internal
  - CC-BY-4.0

# Extra keywords that trigger GDPR/LGPD flagging
gdpr_sources:
  - internal-survey-responses
  - customer-clickstream

# Override the default ~/.cache/huggingface/hub location
hf_cache_dir: null
```

---

## Output format

The main output is `veribom`'s own JSON format, which the dashboard reads. It borrows
SPDX vocabulary but is not a conformant SPDX document; use `--spdx` for one. The
SPDX export leaves out what the standard has no place for: verdicts, privacy
reasons and the audit trail.

The main output contains:

- `elements` — one entry per dependency, dataset, model, and AI service
- `cvesByPackage` — full CVE detail with CVSS scores and fix suggestions
- `gdprFlags` — per-dataset privacy flags with risk level and regulation
- `provenanceGaps` — models with no traceable dataset origin
- `summary` — aggregate counts for quick dashboard consumption
- `scanIssues` — dependency declarations that could not be read
- `auditTrail` — timestamped record of every scan step

A model of Hugging Face has two more fields:

- `trainingLine` — what the model and those it was made from say of their training. `models` starts with the model itself, and each one has a `state`
  (`declares`, `silent` or `not read`), its `datasets`, those only `citedInText` as training data, the `summary` it publishes, the models it was `madeFrom` and how, and `copy` when it is only
  another format of the same model. `verdict` is `all`, `part`, `none` or `not read`; `cut` says that the line was longer than 8 generations or 30 models
- `trainingSummary` — the public summary of training content, of the model or of the closest one it was made from: `published`, `not found` or `not read`, and when it was checked

It is what the authors wrote on Hugging Face, and it cannot be checked that it is all they used.
A page that describes several models at once may give one of them data that was only for another.

With `--spdx`, the same goes out in the words of the standard: `trainedOn` (marked `incomplete`), `descendantOf`, `hasVariant` for a copy, and the public summary
as `documentation`. The models that others were made from are listed too, outside what the project contains.

## Answering what the code does not say

Some calls to an AI take their model from a setting, a database or the person who uses the project, and no reading of the code can tell it.

```
veribom ask                 # one question for each call with no answer, with the code around it
veribom ask --all           # also for those with a likely model, or several
veribom ask --check         # asks nothing, and exits with 1 if a call has no answer: for a pull request
```

The answers are kept in `veribom-answers.yaml`. Save it with the code. An answer belongs to the text of the call, not to its line: it follows the call when it moves, and
the question comes back when the call, or a line about the model just below it, changes. What the code confirms by itself is never replaced by an answer.
The file holds the first line of each call and no name of who answered.

An assistant can do the reading and leave the decision to a person:

```
veribom ask --json                                                         # the questions, with an id and the code
veribom answer 532a0de7 --model gemini-2.5-flash --by claude --why "vercel.json:12"
```

With `--by claude` it is a suggestion: the call still has no answer until a person accepts it in `veribom ask`. veribom cannot tell who types a command, so look at the file in the pull request.
An answer can also be `--varies`, when whoever uses the project chooses, or `--not-ai`.

In the result, each call in `modelOfCalls` has an `id` and a `state`: `named`, `likely`, `choice`, `setting`, `unknown`, `answered`, `suggested` or `not_ai`.
