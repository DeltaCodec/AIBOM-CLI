# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.1] - 2027-01-01

### Security

- **Update if you scan projects of other people.** A scanned project could act on the computer of who scans it. Programs, files to write and links that come from the project are no longer trusted, and `veribom update` does not depend on the folder it runs in
- Requirement files outside the Git repository of the project are not read
- Names with control characters no longer reach the terminal
- Java files made to take very long to read no longer do

### Changed

- `output.path` in `aibom.yaml` is relative to the scanned project, must be a `.json` file inside it, and never replaces a file that is not a result of veribom. `-o` still writes anywhere

## [0.3.0] - 2027-01-01

### Added

- MCP: the servers that the project offers, with their tools, and those of others that it uses, with where each one comes from, whether its version is fixed and the names of the keys it receives. Servers made with the common libraries or written by hand are found in Python, JavaScript, TypeScript, Go, Rust, Java, Kotlin, C#, C, C++, Swift, Ruby and PHP
- The packages that bring MCP into a project that does not use it itself, from the lock files
- The programs that run models on the machines of the project, such as Ollama and vLLM, and their versions
- The license of every model with a public page, in the results and in the dashboard
- Models are found in any language, by a catalogue of 44,000 that exist, which comes with veribom and works offline. A version newer than the catalogue is recognised by its family
- Each call to an AI says which model it receives: identified, one of several, set outside the code, or not known, with the place in the code (`modelOfCalls`)
- `veribom ask` asks only about the calls that the code does not explain, and keeps the answers in `veribom-answers.yaml`. The same questions are in the full-screen program.
  `ask --json` and `answer` let an assistant such as Claude suggest answers, which count when a person accepts them. `ask --check` fails when a call has no answer
- For each Hugging Face model, what it and every model it was made from say about their training: the datasets they list, those that the text of their page says they were trained on, and the public summary the EU AI Act asks for. One sentence says whether it is declared along the whole line, in part or not at all, and the dashboard opens the line
- The SPDX export says what each model descends from and what it was trained on
- `veribom update` installs the last version, in the same way veribom was installed: uv, pipx or pip
- The full-screen program says when there is a new version and offers to install it. It asks PyPI at most once a day; `VERIBOM_NO_UPDATE_CHECK=1` turns that off

### Changed

- A project that only has the configuration of an MCP server of its own authors is said to use it
- In SPDX, a license out of its list, such as `gemma`, is written as `LicenseRef-gemma`

### Fixed

- A `.bin` file is a model only when its name, its first bytes or the configuration beside it say so. Any of them was listed before: keys, a BIOS, what a compiler leaves
- Classes, audio formats, companies, styles of a page, electronic parts and files of the Pkl language are no longer taken for models
- The folder of somebody's computer is left out of the name of a model
- A dataset or a Space downloaded from Hugging Face is no longer listed as a model

## [0.2.0] - 2026-12-30

### Added

- One-line installers for Windows, macOS and Linux, which leave the `veribom` command ready in any folder and do not need Python
- Every known flaw can be read in the program and in the dashboard: CVE, severity, whether it is used in attacks, the version that fixes it and its public advisory
- `veribom` with no command opens a full-screen program: choose the folder, scan, see what to fix and the AI of the project, with the arrows. In CI and in pipes it still prints the help
- The dashboard has an AI tab, with each company, its models and what it receives, and the bill of materials at the top
- The models of a project are found in lists, defaults and settings files, and not only in the call that loads them. Each one says where it is written, where it is used when the code makes it clear, and whether it is used or an option to choose from
- A new screen for `veribom scan`: each check and what it found, the next step with one command for the upgrades that go together, and a krill that reads the project with you. It stays out of CI, files and terminals that cannot draw it
- The LGPD rules compare the declaration with what the code sends to each AI: kinds of data that nobody declared, free text sent to a company declared as receiving none, and health projects
- A README of its own, in English and Portuguese, with pictures of every tab; every option is in `docs/reference.md`
- The sentence at the top says more: files that reach the AI by a search index, what is typed next to the personal data in it, and the companies to choose from when a setting decides
- AI in n8n workflows, in the agents library of OpenAI, and in older OpenAI clients for JavaScript
- SQL files that fill tables are read, each table on its own; surveys with questions for a header are read too
- When the code chooses no region, what each AI company publishes about where it processes the data, with the official page and the day it was read
- The region of an AI service, when the code writes it, apart from the country of the company; `processado_em` in the LGPD declaration says where the data is processed, and is compared with it
- The LGPD answers can be written naturally, with dates as 31/12/2028 and countries by name
- The version advised for an upgrade is checked too: it is never one with a serious flaw that has a fix
- A flaw whose details could not be fetched is asked for again, and the report says so when it still fails
- Which packages of a pnpm project are only for development

- `veribom dashboard` writes one HTML page that works without a server and without the internet, in Portuguese and English: who receives the data, with the lines of code that prove it, what to do first, packages and LGPD checks. `--share` leaves the code out. It says only what was seen: calls with fixed text, or no recognised call, are not reported as "no personal data". It replaces the Dash dashboard and the `veribom[dashboard]` extra
- The verdict and the LGPD findings are also in Portuguese
- A project that says it is about health has its conversations marked as possible health data
- What people type, say or upload is followed to the AI call in Python, JavaScript and TypeScript, by fixed rules, and shown with where it comes in and goes out (`userContent` in `llmApiCalls`)
- `user_input` in `aibom.yaml`: whether that content is to review, personal or not reviewed
- Sensitive columns are recognised with the help of the other columns of the table, including the abbreviations of public health data
- Files saved as UTF-16 are read; a list of packages that cannot be read is no longer shown as empty
- The report opens with each AI provider and the personal data it receives, or says that this is unknown
- `scan --ai-review`: a language model reads the code that uses AI, and its answers are checked against the code (BOM section `aiReview`). It shows how much will be sent and asks first, unless the model is on the same machine, and never goes over `--ai-max-requests`
- Signs of AI use in more languages and in calls without an SDK. Files whose data could not be followed are in `aiNotAnalyzed`, and the verdict is then never `COMPLIANT`
- One-screen report in Portuguese or English (`--lang`): up to five things to do first, what is in the project and what could not be checked. `--details` prints every table
- Flaws already used in real attacks, from CISA's KEV list, come first
- Whether the project's code imports each package
- Whether each package was chosen by the project and whether it is only used for development
- `license_policy: strict` in `aibom.yaml`
- Dependencies from subfolders, from `uv.lock`, `poetry.lock`, `pdm.lock`, `Pipfile.lock` and `setup.py`, and from npm, pnpm and Yarn lock files and `package.json`
- AI services as supply chain components: provider, country, model, who trained it, pinned version and personal data, in the terminal, BOM, SPDX export and dashboard, including providers used from JavaScript and TypeScript
- LGPD declaration: `lgpd:` section in `aibom.yaml`, `veribom lgpd init` to draft it, and rules that compare it with the scan (BOM section `lgpd`, dashboard and verdict)
- `aibom.yaml` is also read from the scanned project when there is none in the current directory; if it cannot be read, the verdict is at least `NOT VERIFIED`
- `NOT VERIFIED` verdict for scans where a check could not run
- `scan --fail-on` to fail CI on a given verdict (the default exit code is still 0)
- `scan --spdx` to export standard SPDX 3.0.1 JSON-LD
- Poetry dependencies, `-r` includes, and environments without pip
- `resolve`: Bedrock ids without region, other geographies and providers, ARNs; bare `o1`/`o3`

- Personal and sensitive data columns in data files, in the terminal, BOM (`personalData`), dashboard and verdict
- Calls to LLM APIs in Python code and the personal data they may send, in the terminal, BOM (`llmApiCalls`), dashboard and verdict
- `scan --inspect-values` to look for CPFs, emails and phones in a sample of values

### Fixed

- A scan of another folder no longer uses the `aibom.yaml` of the folder where the command runs
- The dashboard painted a package with known flaws green when only its license was fine, and drew a chart up to 17 thousand pixels tall
- An id used only to look up a record was shown as sent to the AI
- Packages installed next to veribom were listed as the project's when it had no Python manifest in its root folder, which could end in "no vulnerabilities found". They are only used with `--use-environment` now
- The same flaw listed under GHSA, PYSEC and CVE ids counts once
- More spellings of permissive licenses are recognised; "see license in" counts as unknown
- Training data is no longer inferred from a model's architecture or tags, nor added to what its model card declares
- Guesses about training data no longer raise privacy flags, and what a model's author declares is informational: neither changes the verdict
- Training data is also read from the model card of the base model
- Public web datasets are flagged under the LGPD as they already were under the GDPR; added `brWaC`
- `cnpj`, `brasil` and `banco` in a dataset name no longer count as personal data
- The dashboard's LGPD table was always empty
- Fix versions are now read from OSV; every CVE used to be shown as "No fix available"
- Failed OSV lookups are no longer reported as "None found"
- Declared dependencies that are not installed are no longer dropped, and exact pins win over the version installed next to `ai-bom`
- Dangerous pickles are detected in every protocol, in `.bin`/`.joblib` files and without a `config.json`; unsafe ones now fail the verdict
- License expressions are evaluated (`AND`/`OR`/`WITH`); `GPL-3.0-only AND BSD-3-Clause` used to pass as BSD
- `--output` and `--output-dir` win over `output.path` in the config file

### Changed

- The dashboard opens with where the data goes and what to do first. Its history section, which never had data, is gone
- `ACTION REQUIRED` now means something urgent: exploited in real attacks, or critical, fixable and in use. A single license outside the allowlist, or a flaw without a fix, is `NEEDS ATTENTION`
- The package and the command are now `veribom` (were `ai-bom`, a PyPI name that belongs to another project). The `aibom.yaml` config file, the `aibom` Python module and the `aibom-*.json` output names are unchanged. If you installed from source, run `pip uninstall ai-bom` first
- `nonCompliantLicenses` no longer counts unknown licenses, now in `unknownLicenses`
- The CLI and the dashboard share the same verdict logic

## [0.1.0] - 2026-05-09

### Added

- Dependency scanning via `pip freeze` with requirements.txt / pyproject.toml / setup.cfg support
- CVE enrichment via OSV batch API with GHSA and NVD CVSS fallback
- Fix version suggestions and "no fix available" warnings per CVE
- HuggingFace model inspection: architecture, parameter count, context length, dtype, tokenizer type
- Pickle safety scanning: 14 dangerous opcode patterns detected without executing the file
- Safetensors header validation
- SHA-256 integrity fingerprinting per model with tamper detection against expected hashes
- EU AI Act risk classification (HIGH / LIMITED / MINIMAL / UNKNOWN) from pipeline tag, model tags, and architecture inference
- HuggingFace Hub API enrichment: license, base model lineage, training datasets, pipeline tag
- HuggingFace local cache scanning (`~/.cache/huggingface/hub/`)
- Dataset provenance detection: code imports, config files, model card `training_datasets`, known family lineage
- 21 model family lineage patterns (LLaMA, Mistral, Falcon, Gemma, Phi, Qwen, Granite, and more)
- LGPD / GDPR privacy flagging with HIGH / MEDIUM / LOW risk levels and safe-list suppression
- ML framework detection split into orchestration frameworks (Ray, DeepSpeed, vLLM, MLflow, W&B…) and ML libraries (PyTorch, TensorFlow, JAX, Transformers…)
- Confidence-graded dataset provenance: CONFIRMED (from model card), INFERRED (from lineage), UNKNOWN
- Provenance gap detection for models with no traceable dataset origin
- SPDX 3.0 JSON output with full element graph, CVE detail, GDPR flags, audit trail
- Rich terminal output: summary panel, dependency table, CVE table, model inspection table, dataset table, ML libraries & frameworks table, privacy flags panel, compliance summary
- Compliance summary with five categories (Licenses, Vulnerabilities, Privacy, Datasets, Models) and overall pass/fail verdict
- Disk cache for PyPI, OSV, and NVD responses with configurable TTL
- `aibom.yaml` config file support for manual model/dataset entries, license allowlist, GDPR keywords
- Atomic cache writes to prevent file corruption under concurrent scans
- `ai-bom dashboard` command launching a Dash web UI
- Scan duration and output path printed after every scan

[Unreleased]: https://github.com/DeltaCodec/veribom/compare/v0.3.1...HEAD
[0.3.1]: https://github.com/DeltaCodec/veribom/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/DeltaCodec/veribom/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/DeltaCodec/veribom/releases/tag/v0.2.0
[0.1.0]: https://github.com/DeltaCodec/veribom/releases/tag/v0.1.0
