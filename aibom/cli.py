import codecs
import gc
import json
import os
import re
import sys
import time
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Optional

import click
import rich.box
import yaml
from rich.console import Console
from rich.markup import escape
from rich.padding import Padding
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
from rich.rule import Rule
from rich.table import Table

from aibom import __version__, answers
from aibom.banner import print_banner
from aibom.compliance import (
    FAIL_ON,
    check_licenses,
    check_upgrades,
    enrich_cves,
    evaluate,
    first_actions,
    flag_gdpr,
    known_exploited,
    scan_cves_direct,
    summarize_vulnerabilities,
    without_details,
)
from aibom.compliance.cve import has_no_fix
from aibom.compliance.lgpd import apply_declaration, draft_section
from aibom.compliance.priorities import ACT, RECORD, REVIEW, SOON, priority_of
from aibom.messages import lgpd_text, page
from aibom.output import (
    AuditTrail,
    add_ai_services,
    count_user_content_as_personal,
    generate_spdx,
    to_spdx3,
)
from aibom.report import LANGUAGES, default_language, describe, text
from aibom.safe import Refused, output_of_project, plain, write
from aibom.scanner import (
    catalog,
    classify_eu_ai_act,
    detect_frameworks,
    enrich_datasets_from_model_cards,
    enrich_models,
    get_provenance_gaps,
    infer_from_model_lineage,
    read_licenses,
    scan_code_refs,
    scan_datasets,
    scan_dependencies,
    scan_hf_cache,
    scan_models,
    trace_training,
)
from aibom.scanner.ai_review import MAX_REQUESTS, Plan, about_health, review_ai_use
from aibom.scanner.ai_traces import find_ai_traces
from aibom.scanner.dep_check import check_missing_deps
from aibom.scanner.deps import Dependency, _pip_freeze
from aibom.scanner.hf_cache import resolve_hf_model_snapshot, scan_single_model_dir
from aibom.scanner.llm_apis import name_likely_providers, scan_llm_apis
from aibom.scanner.mcp import find_mcp
from aibom.scanner.mcp_libraries import find_mcp_libraries
from aibom.scanner.model_names import model_refs
from aibom.scanner.model_search import NAMED, calls_of, models_of_calls, search
from aibom.scanner.models import ModelFile
from aibom.scanner.personal_data import scan_personal_data
from aibom.scanner.usage import mark_imported
from aibom.terminal import LEVEL_COLOR, Steps, print_report

_PLAIN = {"→": "->", "─": "-", "━": "=", "│": "|", "✓": "v", "✗": "x", "≥": ">=", "≤": "<=", "⚠": "!", "●": "*", "○": "o", "└": "-", "·": "-"}


def _in_plain_characters(error: UnicodeError) -> tuple[str, int]:
    if not isinstance(error, UnicodeEncodeError):
        raise error
    return "".join(_PLAIN.get(c, "?") for c in error.object[error.start:error.end]), error.end


codecs.register_error("veribom", _in_plain_characters)
for _stream in (sys.stdout, sys.stderr):
    # An old Windows encoding has no "→": write "->" instead of stopping the scan
    if (getattr(_stream, "encoding", "") or "").lower().replace("-", "") != "utf8" and hasattr(_stream, "reconfigure"):
        _stream.reconfigure(errors="veribom")

console = Console()

# ── library_name → required pip packages ─────────────────────────────────────
_LIB_PACKAGES: dict[str, list[str]] = {
    "transformers":          ["transformers", "torch", "tokenizers", "safetensors", "huggingface_hub"],
    "sentence-transformers": ["sentence-transformers", "transformers", "torch", "tokenizers", "huggingface_hub"],
    "diffusers":             ["diffusers", "transformers", "torch", "accelerate", "huggingface_hub"],
    "peft":                  ["peft", "transformers", "torch"],
    "trl":                   ["trl", "transformers", "torch"],
    "timm":                  ["timm", "torch"],
    "keras":                 ["tensorflow", "keras"],
    "tf-keras":              ["tensorflow", "tf-keras"],
    "onnx":                  ["onnxruntime"],
    "openvino":              ["openvino"],
    "llama-cpp-python":      ["llama-cpp-python"],
    "mlx":                   ["mlx"],
}


def _pypi_latest_version(pkg: str) -> Optional[str]:
    """Return the latest PyPI release version for pkg, cached for 24 h."""
    import requests

    from aibom.cache import pypi_cache

    cache_key = f"latest-{pkg}"
    cached = pypi_cache.get(cache_key)
    if cached is not None:
        return cached
    try:
        resp = requests.get(f"https://pypi.org/pypi/{pkg}/json", timeout=8)
        resp.raise_for_status()
        ver = resp.json().get("info", {}).get("version")
        if ver:
            pypi_cache.set(cache_key, ver)
        return ver
    except Exception:
        return None


def _fetch_requires_dist(pkg: str, version: str, wanted: set[str]) -> dict[str, str]:
    """Fetch requires_dist from PyPI for pkg==version and return {dep: min_version}
    for each dep whose name is in *wanted*."""
    import requests
    from packaging.requirements import Requirement

    from aibom.cache import pypi_cache

    wanted_norm = {w.lower().replace("-", "_") for w in wanted}
    cache_key = f"{pkg}-{version}"
    cached = pypi_cache.get(cache_key)
    if cached is not None:
        requires_dist = cached
    else:
        try:
            resp = requests.get(
                f"https://pypi.org/pypi/{pkg}/{version}/json", timeout=12
            )
            resp.raise_for_status()
            requires_dist = resp.json().get("info", {}).get("requires_dist") or []
            pypi_cache.set(cache_key, requires_dist)
        except Exception:
            return {}

    result: dict[str, str] = {}
    for req_str in requires_dist:
        try:
            req = Requirement(req_str)
            key = req.name.lower().replace("-", "_")
            if key not in wanted_norm:
                continue
            # Skip optional/extra deps (e.g. requires = torch ; extra == "torch")
            if req.marker and "extra" in str(req.marker):
                continue
            # Use the minimum >= / ~= / == bound as the pinned version
            for spec in sorted(req.specifier, key=lambda s: s.version):
                if spec.operator in (">=", "==", "~="):
                    result[req.name] = spec.version
                    break
        except Exception:
            continue
    return result


def _infer_snapshot_deps(snapshot: Path) -> list[Dependency]:
    """Infer runtime requirements from model snapshot files + config.json.

    Version resolution order (per package):
      1. Locally installed (pip freeze)
      2. config.json hint  (transformers_version)
      3. PyPI requires_dist of the anchor package  ← pins transitive deps
      4. "unknown" fallback
    """
    packages: set[str] = set()
    cfg: dict = {}

    config_path = snapshot / "config.json"
    if config_path.exists():
        try:
            cfg = json.loads(config_path.read_text(encoding="utf-8", errors="ignore"))
        except Exception:
            pass

    lib = (cfg.get("library_name") or "").lower()
    if lib in _LIB_PACKAGES:
        packages.update(_LIB_PACKAGES[lib])
    elif cfg.get("transformers_version") or cfg.get("architectures") or cfg.get("model_type"):
        packages.update(_LIB_PACKAGES["transformers"])

    # File-presence signals
    files: set[str] = set()
    subdirs: set[str] = set()
    if snapshot.is_dir():
        for item in snapshot.iterdir():
            (files if item.is_file() else subdirs).add(item.name)
    suffixes = {Path(f).suffix for f in files}

    if ".safetensors" in suffixes:
        packages.add("safetensors")
    if "tokenizer.json" in files:
        packages.add("tokenizers")
    if "sentence_bert_config.json" in files or "1_Pooling" in subdirs:
        packages.update(_LIB_PACKAGES["sentence-transformers"])
    if suffixes & {".pt", ".pth", ".bin", ".ckpt"}:
        packages.add("torch")
    if ".onnx" in suffixes:
        packages.add("onnxruntime")
    if config_path.exists():
        packages.add("huggingface_hub")

    if not packages:
        return []

    # ── version resolution ────────────────────────────────────────────────────
    installed = _pip_freeze()
    transformers_v = cfg.get("transformers_version")

    # Determine the anchor package + version to pull transitive requirements from
    anchor_pkg: str | None = None
    anchor_ver: str | None = None
    if transformers_v and "transformers" in packages:
        anchor_pkg, anchor_ver = "transformers", transformers_v
    elif lib in _LIB_PACKAGES:
        anchor_pkg = lib

    # Seed known versions
    pinned: dict[str, str] = {}
    if transformers_v:
        pinned["transformers"] = transformers_v

    # Fetch requires_dist of anchor to pin transitive packages
    if anchor_pkg and anchor_ver:
        transitive = _fetch_requires_dist(anchor_pkg, anchor_ver, packages)
        for name, ver in transitive.items():
            norm = name.lower().replace("-", "_")
            if norm not in {k.lower().replace("-", "_") for k in pinned}:
                pinned[name] = ver

    # Build final Dependency list
    deps = []
    for pkg in sorted(packages):
        pkg_norm = pkg.lower().replace("-", "_")

        # 1. locally installed
        version = (
            installed.get(pkg)
            or installed.get(pkg.replace("-", "_"))
            or installed.get(pkg.replace("_", "-"))
        )
        # 2. config.json / transitive pin
        if not version:
            version = next(
                (v for k, v in pinned.items() if k.lower().replace("-", "_") == pkg_norm),
                None,
            )
        # 3. importlib.metadata — finds packages installed in any venv on sys.path
        if not version:
            try:
                import importlib.metadata as _ilm
                version = _ilm.version(pkg)
            except Exception:
                try:
                    version = _ilm.version(pkg.replace("-", "_") if "-" in pkg else pkg.replace("_", "-"))
                except Exception:
                    pass
        # 4. PyPI latest release — last resort when not locally installed
        if not version:
            version = _pypi_latest_version(pkg)
        # 5. unknown
        deps.append(Dependency(name=pkg, version=version or "unknown", direct=True))

    return deps


def _grouped(issues: list[str]) -> list[str]:
    """The same problem once, with how many times it happened."""
    count = Counter(issues)
    return [issue if n == 1 else f"{issue} ({n} times)" for issue, n in count.items()]


@click.group(invoke_without_command=True)
@click.version_option(__version__, prog_name="veribom")
@click.pass_context
def main(ctx: click.Context):
    """Lists the AI inside a project, and the data each company receives.

    With no command, in a terminal, it opens as a full-screen program.
    """
    if ctx.invoked_subcommand:
        return
    if sys.stdin.isatty() and sys.stdout.isatty() and os.environ.get("TERM") != "dumb":
        from aibom.app import start
        start()
    else:
        click.echo(ctx.get_help())


def _accepts(plan: Plan, lang: str) -> bool:
    """Ask before sending code to a service that may charge for it."""
    count = f"{plan.tokens:,}"
    if lang == "pt":
        count = count.replace(",", ".")
        text = (f"\nO --ai-review vai enviar código deste projeto para {plan.host} (modelo {plan.model}):\n"
                f"  {plan.files} arquivo(s), em pelo menos {plan.requests} pedidos e no máximo {plan.limit}\n"
                f"  cerca de {count} tokens só na primeira leitura; as respostas e as conferências somam mais\n"
                "O veribom não sabe o preço. Se o serviço for pago, a cobrança vai para a sua conta.")
        question = "Enviar? [s/N]"
    else:
        text = (f"\n--ai-review will send code of this project to {plan.host} (model {plan.model}):\n"
                f"  {plan.files} file(s), in at least {plan.requests} requests and at most {plan.limit}\n"
                f"  about {count} tokens in the first reading alone; answers and checks add more\n"
                "veribom does not know the price. If the service is paid, it is charged to your account.")
        question = "Send? [y/N]"
    click.echo(text, err=True)
    try:
        answer = click.prompt(question, default="", show_default=False, err=True)
        return answer.strip().lower() in {"s", "sim", "y", "yes"}
    except click.Abort:            # nobody to answer, as in CI: --yes is needed
        click.echo("", err=True)
        return False


@main.command()
@click.argument("project_path", default=".", type=click.Path(exists=True))
@click.option("--config", "-c", default="aibom.yaml", help="Config file path")
@click.option("--output", "-o", default=None, help="Output JSON path (default: auto-named)")
@click.option("--output-dir", default=None, help="Directory to store output (default: current dir)")
@click.option("--allowlist", multiple=True, help="Extra allowed SPDX license IDs")
@click.option("--no-audit", is_flag=True, help="Skip writing audit trail")
@click.option("--no-pypi", is_flag=True, help="Skip PyPI license lookups (use local metadata only)")
@click.option("--no-hub", is_flag=True, help="Skip HuggingFace Hub API enrichment")
@click.option("--no-cache", is_flag=True, help="Skip HuggingFace local cache scanning")
@click.option("--no-cve", is_flag=True, help="Skip OSV CVE enrichment")
@click.option("--spdx", "spdx_output", default=None, type=click.Path(dir_okay=False),
              help="Also write a standard SPDX 3.0.1 JSON-LD document to this path")
@click.option("--fail-on", type=click.Choice(list(FAIL_ON)), default=None,
              help="Exit with code 1 when the verdict is this or worse (default: always exit 0)")
@click.option("--use-environment", is_flag=True,
              help="Take versions from the packages installed next to veribom. Only for when it "
                   "runs in the project's own environment")
@click.option("--inspect-values", is_flag=True,
              help="Also look for CPFs, emails and phones in a sample of data values "
                   "(values are never stored; default: column names only)")
@click.option("--ai-review", is_flag=True,
              help="Send the code that uses AI to a language model, which says what personal data it "
                   "sends. Needs --ai-url and --ai-model; the key goes in VERIBOM_AI_KEY")
@click.option("--ai-url", envvar="VERIBOM_AI_URL", default=None,
              help="OpenAI-compatible address, e.g. http://localhost:11434/v1 for a local model")
@click.option("--ai-model", envvar="VERIBOM_AI_MODEL", default=None, help="Model used by --ai-review")
@click.option("--ai-max-requests", type=click.IntRange(min=1), default=MAX_REQUESTS, show_default=True,
              help="--ai-review never makes more requests than this, retries included")
@click.option("--yes", "-y", is_flag=True, help="Send the code to the --ai-url service without asking first")
@click.option("--details", is_flag=True, help="Print every table instead of the one-screen report")
@click.option("--lang", type=click.Choice(LANGUAGES), default=None,
              help="Language of the report (default: `language` in the config, or the system's)")
@click.option("--quiet", "-q", is_flag=True, help="Suppress progress output")
def scan(
    project_path: str,
    config: str,
    output: Optional[str],
    output_dir: Optional[str],
    allowlist: tuple,
    no_audit: bool,
    no_pypi: bool,
    no_hub: bool,
    no_cve: bool,
    no_cache: bool,
    spdx_output: Optional[str],
    fail_on: Optional[str],
    use_environment: bool,
    ai_review: bool,
    ai_url: Optional[str],
    ai_model: Optional[str],
    ai_max_requests: int,
    yes: bool,
    details: bool,
    lang: Optional[str],
    inspect_values: bool,
    quiet: bool,
):
    """Scan a project directory and generate an AI-BOM."""
    # The collector goes over the trees of all the files again and again, and finds nothing to free: a third of the time of a large project
    if gc.isenabled():
        gc.disable()
        click.get_current_context().call_on_close(gc.enable)

    # Only from the user: a scanned project must not choose where its code, or a key, is sent
    if ai_review and not (ai_url and ai_model):
        raise click.UsageError("--ai-review needs --ai-url and --ai-model")
    _scan_start = time.perf_counter()
    if details and not quiet:
        print_banner(console)
    config_issues: list[str] = []
    cfg = _load_config(_find_config(config, project_path), config_issues)
    if lang is None:
        lang = cfg.get("language") if cfg.get("language") in LANGUAGES else default_language()
    project_name = cfg.get("project", {}).get("name") or plain(Path(project_path).resolve().name)
    project_version = cfg.get("project", {}).get("version") or "0.0.0"
    # Command-line flags win over the config file
    wanted = cfg.get("output")
    wanted = None if output or output_dir or not isinstance(wanted, dict) else wanted.get("path")
    config_output = None
    if wanted:
        try:
            config_output = str(output_of_project(wanted, Path(project_path)))
        except Refused as exc:
            config_issues.append(f"aibom.yaml: {exc}; the usual name was used")
    output_path = output or config_output or _auto_output_name(project_name, output_dir)

    scan_issues: list[str] = config_issues
    license_policy = cfg.get("license_policy", "review")
    if license_policy not in ("review", "strict"):
        scan_issues.append("aibom.yaml: license_policy must be review or strict; strict was used")
        license_policy = "strict"
    user_input = cfg.get("user_input", "review")
    if user_input not in ("review", "personal", "ignore"):
        scan_issues.append("aibom.yaml: user_input must be review, personal or ignore; review was used")
        user_input = "review"
    audit = AuditTrail()
    audit.record("scan_started", project=project_name, path=project_path)

    project_p = Path(project_path).resolve()
    is_model_dir_scan = _is_model_dir(project_p)

    # Also treat models--org--name cache dirs as single-model scans
    _hf_snapshot: Path | None = None
    if not is_model_dir_scan:
        _hf_snapshot = resolve_hf_model_snapshot(project_p)
        if _hf_snapshot:
            is_model_dir_scan = True

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        TimeElapsedColumn(),
        console=console,
        disable=quiet or not details,
    ) as progress, Steps(console, project_name, lang, quiet or details) as steps:
        steps.now("libraries")
        t = progress.add_task("Scanning dependencies...", total=None)
        if is_model_dir_scan:
            scan_target = _hf_snapshot or project_p
            # Only use scan_dependencies when requirements.txt is explicitly present —
            # otherwise it falls back to the full env and bleeds every installed package.
            has_reqs = any(scan_target.glob("requirements*.txt"))
            if has_reqs:
                deps = scan_dependencies(str(scan_target), scan_issues, use_environment)
            else:
                progress.update(t, description="Inferring model runtime requirements...")
                deps = _infer_snapshot_deps(scan_target)
            progress.update(t, description=f"Found {len(deps)} inferred requirement(s)")
        else:
            deps = scan_dependencies(project_path, scan_issues, use_environment)
            progress.update(t, description=f"Found {len(deps)} packages")
            mark_imported(project_path, deps)
        audit.record("deps_scanned", count=len(deps))

        steps.now("models")
        progress.update(t, description="Scanning source code for model/dataset references...")
        model_code_refs, dataset_code_refs = scan_code_refs(project_path)
        model_search = None
        if not is_model_dir_scan:
            model_search = search(project_path)
            model_code_refs = model_refs(model_search.models, model_code_refs)
        audit.record("code_refs_scanned", models=len(model_code_refs), datasets=len(dataset_code_refs))

        hf_cache_models = []
        if not no_cache:
            if is_model_dir_scan:
                scan_target = _hf_snapshot or project_p
                progress.update(t, description="Inspecting model directory...")
                m = scan_single_model_dir(scan_target)
                if m:
                    hf_cache_models = [m]
            else:
                referenced = {r.name for r in model_code_refs if r.source == "huggingface"}
                if referenced:
                    progress.update(t, description=f"Scanning HF cache for {len(referenced)} referenced model(s)...")
                    hf_cache_models = scan_hf_cache(cfg.get("hf_cache_dir"), filter_ids=referenced)
                elif not model_code_refs:
                    progress.update(t, description="Scanning HuggingFace local cache...")
                    hf_cache_models = scan_hf_cache(cfg.get("hf_cache_dir"))
            audit.record("hf_cache_scanned", count=len(hf_cache_models))

        # When scanning a specific model dir/snapshot, restrict file scanning to that dir
        effective_scan_path = str(_hf_snapshot or project_p) if is_model_dir_scan else project_path

        progress.update(t, description="Scanning datasets...")
        datasets = scan_datasets(effective_scan_path, cfg.get("datasets"), dataset_code_refs)
        audit.record("datasets_scanned", count=len(datasets))

        progress.update(t, description="Scanning models...")
        models = scan_models(effective_scan_path, cfg.get("models"), model_code_refs, hf_cache_models)
        audit.record("models_scanned", count=len(models))

        # A model known only by its name, and not from the Hub, has no card, training data or packages to check
        with_card = [m for m in models if m.source == "huggingface" and m.level != "option" or not m.level]
        hub_cards = {}
        if not no_hub:
            hf_count = sum(1 for m in with_card if m.source == "huggingface" and m.source_id)
            if hf_count:
                progress.update(t, description=f"Fetching HuggingFace metadata for {hf_count} model(s)...")
                hub_cards = enrich_models(with_card)
                audit.record("hub_enriched", count=len(hub_cards))
            trace_training(models, hub_cards, read_licenses(models, hub_cards))

        # Enrich datasets from model card metadata (CONFIRMED) + known lineage (INFERRED)
        progress.update(t, description="Enriching dataset provenance...")
        card_datasets = enrich_datasets_from_model_cards(datasets, with_card, hub_cards)
        datasets.extend(card_datasets)
        lineage_datasets = infer_from_model_lineage(with_card, hub_cards, datasets)
        datasets.extend(lineage_datasets)
        provenance_gaps = get_provenance_gaps(with_card, hub_cards)
        if card_datasets or lineage_datasets:
            audit.record("dataset_provenance_enriched",
                         card=len(card_datasets), lineage=len(lineage_datasets),
                         gaps=len(provenance_gaps))

        inspected = sum(1 for m in models if m.inspection is not None)
        if inspected:
            progress.update(t, description=f"Classifying EU AI Act risk for {inspected} model(s)...")
            for m in models:
                if m.inspection:
                    card = hub_cards.get(m.source_id) if m.source_id else None
                    pipeline = card.pipeline_tag if card else None
                    tags = card.tags if card else []
                    risk, reasons = classify_eu_ai_act(pipeline, tags, m.inspection.architecture)
                    m.inspection.eu_ai_act_risk = risk
                    m.inspection.eu_ai_act_reasons = reasons
            audit.record("eu_ai_act_classified", count=inspected)

        progress.update(t, description="Detecting frameworks...")
        pkg_map = {d.name: d.version for d in deps}
        frameworks = detect_frameworks(project_path, pkg_map, dep_names={d.name for d in deps})
        audit.record("frameworks_detected", names=[f.name for f in frameworks])

        missing_deps = check_missing_deps(with_card, {d.name: d.version for d in deps if d.installed})

        steps.now("licenses")
        progress.update(t, description="Fetching licenses from PyPI..." if not no_pypi else "Checking licenses...")
        extra_allows = set(allowlist) | set(cfg.get("license_allowlist", []))
        from aibom.compliance.licenses import DEFAULT_ALLOWLIST
        license_results = check_licenses(
            deps,
            DEFAULT_ALLOWLIST | extra_allows if extra_allows else None,
            use_pypi=not no_pypi,
        )
        audit.record("licenses_checked")

        steps.now("data")
        progress.update(t, description="Flagging GDPR risks...")
        gdpr_extra = cfg.get("gdpr_sources", [])
        gdpr_flags = flag_gdpr(datasets, gdpr_extra)
        audit.record("gdpr_flagged", count=len(gdpr_flags))

        progress.update(t, description="Looking for personal data columns...")
        personal_data = scan_personal_data(effective_scan_path, inspect_values)
        audit.record("personal_data_scanned", files=len(personal_data), values=inspect_values)

        progress.update(t, description="Looking for LLM API calls...")
        sdk_uses: list = []
        analyzed: set[str] = set()
        llm_calls = scan_llm_apis(effective_scan_path, personal_data, scan_issues, sdk_uses, analyzed)
        traces, addresses = find_ai_traces(effective_scan_path)
        known = {(u.provider, u.file) for u in sdk_uses} | {(c.provider, c.file) for c in llm_calls}
        sdk_uses += [u for u in addresses if (u.provider, u.file) not in known]
        name_likely_providers(llm_calls, sdk_uses)
        not_analyzed = sorted(set(traces) - analyzed)
        call_models = models_of_calls(model_search, llm_calls, {f: traces[f] for f in not_analyzed}) if model_search else []
        confirmed = {(a.file, a.line, a.provider): a.models[0] for a in call_models if a.state == NAMED}
        for c in llm_calls:
            c.model = c.model or confirmed.get((c.file, c.line, c.provider))
        # What was answered by hand, for the calls that the code does not explain
        model_of_calls = [a.as_dict() for a in call_models]
        if old := answers.apply(project_p, model_of_calls, scan_issues):
            scan_issues.append(f"{answers.FILE}: {old} answer(s) match no call of the code any more")
        listed = {m.name.lower() for m in models if m.level != "option"}
        for name, file, line in answers.models_said(model_of_calls):
            if name.lower() not in listed:
                listed.add(name.lower())
                models = [m for m in models if m.name.lower() != name.lower()]
                models.append(ModelFile(name=name, path=file, size_bytes=0, source_id=name, detection_method="answer", level="used", line=line, used_at=f"{file}:{line}"))
        mcp = find_mcp(effective_scan_path)
        mcp_libraries = find_mcp_libraries(effective_scan_path)
        audit.record("mcp_scanned", libraries=len(mcp_libraries), servers=len(mcp.servers), runners=len(mcp.runners))
        audit.record("llm_apis_scanned", calls=len(llm_calls), notAnalyzed=len(not_analyzed))
        review = None
        if ai_review and traces:
            def approve(plan: Plan) -> bool:
                if not (yes or plan.local):
                    running = progress if details else steps
                    running.stop()
                    accepted = _accepts(plan, lang)
                    running.start()
                    if not accepted:
                        return False
                steps.now("review", plan.host)
                progress.update(t, description=f"Sending code that uses AI to {plan.host}...")
                return True

            review = review_ai_use(
                effective_scan_path, traces, {u.provider for u in sdk_uses} | {c.provider for c in llm_calls},
                ai_url, ai_model, os.environ.get("VERIBOM_AI_KEY"), ai_max_requests, approve)
            if review is None:
                scan_issues.append("--ai-review was not run: the code was not sent")
        if review:
            if review.limit_reached:
                scan_issues.append(f"The language model review stopped at the limit of {ai_max_requests} request(s) "
                                   "(--ai-max-requests): it is incomplete")
            if review.errors:
                scan_issues.append(f"The language model did not answer {len(review.errors)} request(s) "
                                   f"({', '.join(sorted(set(review.errors)))})")
            if review.files_left_out:
                scan_issues.append(f"{review.files_left_out} file(s) were not read by the language model")
            audit.record("ai_review", host=review.host, model=ai_model, files=review.files_read)

        if not no_cve and deps:
            steps.now("flaws")
            progress.update(t, description=f"Querying OSV for CVEs ({len(deps)} package(s))...")
            scan_cves_direct(deps)

        cves_by_package = {}
        if any(d.vulnerabilities for d in deps):
            progress.update(t, description="Enriching CVE details from OSV...")
            cves_by_package = enrich_cves(deps)
            if missing := without_details(cves_by_package):
                scan_issues.append(f"The details of {missing} known flaw(s) could not be fetched, so their severity is unknown. "
                                   "Scan again later")
            if known_exploited() is None:
                scan_issues.append("The list of flaws used in real attacks (CISA KEV) could not be read")
            audit.record("cves_enriched", count=sum(len(v) for v in cves_by_package.values()))

        # After enrichment, which fills in the fix versions
        vuln_summary = summarize_vulnerabilities(deps)
        vuln_summary.by_package = cves_by_package
        audit.record("vulns_summarized", count=vuln_summary.total_vulnerabilities)

        steps.now("result")
        progress.update(t, description="Generating AI-BOM...")
        audit.record("bom_generated", output=output_path)

        bom = generate_spdx(
            project_name=project_name,
            project_version=project_version,
            dependencies=deps,
            datasets=datasets,
            models=models,
            frameworks=frameworks,
            license_results=license_results,
            gdpr_flags=gdpr_flags,
            vuln_summary=vuln_summary,
            audit_trail=[] if no_audit else audit.to_list(),
            hub_cards=hub_cards,
            cves_by_package=cves_by_package,
            provenance_gaps=provenance_gaps,
            scan_issues=scan_issues,
            personal_data=personal_data,
            llm_calls=llm_calls,
        )

        bom["scanIssues"] = _grouped(bom["scanIssues"])
        bom["aiNotAnalyzed"] = not_analyzed
        bom["modelOfCalls"] = model_of_calls
        if mcp.servers:
            bom["mcpServers"] = [s.as_dict() for s in mcp.servers]
        if mcp_libraries:
            bom["mcpLibraries"] = [x.as_dict() for x in mcp_libraries]
        if mcp.runners:
            bom["modelRunners"] = [r.as_dict() for r in mcp.runners]
        if review:
            bom["aiReview"] = review.to_dict()
        bom["summary"]["userInput"] = user_input
        bom["summary"]["aboutHealth"] = about_health(Path(effective_scan_path))
        if user_input == "personal":
            count_user_content_as_personal(bom)
        if cfg.get("lgpd") is not None:
            apply_declaration(bom, cfg["lgpd"], sdk_uses=sdk_uses)
        add_ai_services(bom, sdk_uses)
        bom["summary"]["licensePolicy"] = license_policy
        bom["firstActions"] = first_actions(bom)
        if not no_cve:
            check_upgrades(bom["firstActions"])

        bom = plain(bom)
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        if output:
            out.write_text(json.dumps(bom, indent=2))
        else:
            write(out, json.dumps(bom, indent=2))
        if spdx_output:
            spdx_path = Path(spdx_output)
            spdx_path.parent.mkdir(parents=True, exist_ok=True)
            spdx_path.write_text(json.dumps(to_spdx3(bom), indent=2), encoding="utf-8")
        try:
            Path.home().joinpath(".aibom_last_scan").write_text(str(out.resolve()), encoding="utf-8")
        except OSError:
            pass
        if not no_audit:
            try:
                audit.flush_to_history(output_path)
            except Refused as exc:
                console.print(f"[#f0c070]Warning:[/] {escape(plain(str(exc)))}")
        _scan_elapsed = time.perf_counter() - _scan_start
        progress.update(t, description=f"[green]Done → {out.resolve()}[/]")

    verdict = evaluate(bom)
    if not quiet and not details:
        print_report(console, bom, verdict.overall, _STATUS_STYLE[_VERDICT_STATUS[verdict.overall]][1], project_name, lang, str(out), project_path)
    if not quiet and details:
        _print_summary(bom, license_results, gdpr_flags, vuln_summary, provenance_gaps, missing_deps, lang)
        _print_compliance_summary(verdict)
        console.print(
            f"\n[dim]Scan completed in {_scan_elapsed:.1f}s  ·  {out.resolve()}[/]"
        )

    if fail_on and verdict.overall in FAIL_ON[fail_on]:
        click.echo(f"veribom: verdict is {verdict.overall} (--fail-on {fail_on})", err=True)
        sys.exit(1)
    sys.exit(0)


def _latest_bom_file() -> Optional[str]:
    """Return the path of the last scan written by this CLI, falling back to newest aibom-*.json in cwd."""
    pointer = Path.home() / ".aibom_last_scan"
    if pointer.exists():
        p = Path(pointer.read_text(encoding="utf-8").strip())
        if p.exists():
            return str(p)
    candidates = sorted(Path(".").glob("aibom-*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
    return str(candidates[0]) if candidates else None


@main.command()
@click.argument("bom_file", default=None, required=False, type=click.Path())
@click.option("--output", "-o", default="veribom-report.html", type=click.Path(dir_okay=False), help="Where to write the page")
@click.option("--project", default=".", type=click.Path(exists=True, file_okay=False), help="The scanned project, to show the lines of code of each path")
@click.option("--share", is_flag=True, help="Leave the lines of code out, to send the page to someone else")
@click.option("--no-browser", is_flag=True, help="Only write the page")
@click.option("--lang", type=click.Choice(LANGUAGES), default=None,
              help="Language of the page (default: the system's). It can be changed in the page")
def dashboard(bom_file: Optional[str], output: str, project: str, share: bool, no_browser: bool, lang: Optional[str]):
    """Write the result of a scan as one HTML page and open it.

    The page needs no server and no internet, and sends nothing anywhere.

    BOM_FILE defaults to the most recently generated aibom-*.json in the current directory.
    """
    import webbrowser
    print_banner(console)

    if bom_file is None:
        bom_file = _latest_bom_file()
        if bom_file is None:
            console.print("[#e06c6c]Error:[/] No aibom-*.json found in current directory. "
                          "Run [bold]veribom scan[/] first, or pass a BOM file path.")
            sys.exit(1)
        console.print(f"[dim]Using latest scan:[/] {bom_file}")

    if not Path(bom_file).exists():
        console.print(f"[#e06c6c]Error:[/] File not found: {bom_file}")
        sys.exit(1)

    # Validate BOM before launching
    import json as _json
    try:
        bom_data = _json.loads(Path(bom_file).read_text(encoding="utf-8"))
        if "spdxVersion" not in bom_data:
            console.print(f"[#e06c6c]Error:[/] {bom_file} does not look like a valid SPDX BOM (missing spdxVersion)")
            sys.exit(1)
    except _json.JSONDecodeError as exc:
        console.print(f"[#e06c6c]Error:[/] {bom_file} is not valid JSON: {exc}")
        sys.exit(1)

    from aibom.panel import render
    target, page = Path(output), render(plain(bom_data), lang or default_language(), None if share else Path(project))
    if click.get_current_context().get_parameter_source("output") == click.core.ParameterSource.COMMANDLINE:
        target.write_text(page, encoding="utf-8")
    else:
        try:
            write(target, page)
        except Refused as exc:
            raise click.ClickException(str(exc)) from None
    console.print(f"[#7dd3b0]Page written to[/] [bold]{escape(str(target))}[/]")
    if not share:
        console.print("[dim]It may hold lines of your code. Use --share to leave them out before sending it.[/]")
    if not no_browser:
        webbrowser.open(target.resolve().as_uri())


@main.command()
@click.option("--lang", type=click.Choice(LANGUAGES), default=None, help="Language of the messages (default: the system's)")
def update(lang: Optional[str]):
    """Install the last version of veribom."""
    from aibom import updates
    from aibom.report import default_language
    lang = lang or default_language()
    found = updates.latest(timeout=15)
    if not found:
        raise click.ClickException("Não consegui consultar o PyPI" if lang == "pt" else "PyPI could not be reached")
    if not updates.is_newer(found):
        click.echo(f"Você já tem a versão mais nova, {__version__}" if lang == "pt" else f"You already have the last version, {__version__}")
        return
    click.echo(f"{__version__} → {found}")
    sys.exit(updates.update(lang))


@main.command()
@click.argument("model_ids", nargs=-1, required=True)
def resolve(model_ids: tuple[str, ...]):
    """Resolve one or more vendor model-id strings.

    Parses each MODEL_ID (as found in code, config, or IaC) and reports its
    model provider, hosting provider, and whether it's a floating alias that
    can silently resolve to a different model version. Pure string parsing —
    no network access, no vendor SDK or API key required.
    """
    from aibom.scanner.vendor_resolver import resolve_model_id

    print_banner(console)
    _section("MODEL IDENTIFIER RESOLUTION")

    exit_code = 0
    for model_id in model_ids:
        r = resolve_model_id(model_id)
        console.print(f"  [bold white]{r.raw}[/]")
        if not r.resolved:
            exit_code = 1
            console.print(f"    [#e06c6c]unresolved[/] — {r.note}")
            console.print()
            continue

        provider_line = f"    provider: [bold]{r.model_provider}[/]"
        if r.hosting_provider and r.hosting_provider != r.model_provider:
            provider_line += f"  (governed by: [bold]{r.hosting_provider}[/])"
        console.print(provider_line)

        if r.floating_alias:
            exit_code = 1
            console.print("    [#e0b96c]floating alias[/] — no pinned snapshot")
        elif r.snapshot:
            console.print(f"    pinned snapshot: {r.snapshot}")

        if r.note:
            console.print(f"    [dim]{r.note}[/]")
        console.print()

    sys.exit(exit_code)


@main.command()
@click.argument("project_path", default=".", type=click.Path(exists=True, file_okay=False))
@click.option("--all", "every", is_flag=True, help="Ask also about the calls that have a likely model, or several")
@click.option("--json", "as_json", is_flag=True, help="Print the questions with the code around each one, for another program to answer")
@click.option("--check", is_flag=True, help="Ask nothing: exit with 1 if a call to an AI has no answer")
@click.option("--lang", type=click.Choice(LANGUAGES), default=None, help="Language of the questions")
def ask(project_path: str, every: bool, as_json: bool, check: bool, lang: Optional[str]):
    """Ask only what the code does not say: the model of each call to an AI that has none.

    The answers are kept in veribom-answers.yaml, in the project.
    """
    root, lang, issues = Path(project_path).resolve(), lang or default_language(), []
    calls, models = calls_of(str(root))
    answers.apply(root, calls, issues)
    left = answers.questions(root, calls, models, every)
    for issue in issues:
        click.echo(issue, err=True)
    if as_json:
        click.echo(json.dumps({"calls": len(calls), "questions": left}, ensure_ascii=False, indent=1))
    elif not check and left and sys.stdin.isatty() and sys.stdout.isatty() and os.environ.get("TERM") != "dumb":
        from aibom.app import start_asking
        start_asking(root, left, lang)
    elif not left:
        click.echo("Todas as chamadas de IA têm resposta." if lang == "pt" else "Every call to an AI has an answer.")
    else:
        for q in left:
            click.echo(f"{q['id']}  {q['file']}:{q['line']}" + (f"  {q['setting']}" if q.get("setting") else ""))
    if check and (left or issues):
        sys.exit(1)


@main.command()
@click.argument("question")
@click.option("--model", "models", multiple=True, help="The model it receives; repeat it for each one it may receive")
@click.option("--varies", is_flag=True, help="The person who uses the project chooses, or it changes outside the code")
@click.option("--not-ai", is_flag=True, help="It is not a call to an AI")
@click.option("--by", type=click.Choice([answers.PERSON, answers.CLAUDE]), default=answers.PERSON, show_default=True,
              help="Who says it. From claude it is a suggestion, that counts when a person accepts it")
@click.option("--why", default="", help="Where it was seen, in a few words")
@click.option("--path", "project_path", default=".", type=click.Path(exists=True, file_okay=False), help="Folder of the project")
def answer(question: str, models: tuple[str, ...], varies: bool, not_ai: bool, by: str, why: str, project_path: str):
    """Answer one QUESTION of `veribom ask`, by its id."""
    root = Path(project_path).resolve()
    calls, _ = calls_of(str(root))
    answers.identify(root, calls)
    call = next((c for c in calls if c["id"] == question), None)
    if call is None:
        raise click.ClickException(f"no call to an AI has the id {question}; `veribom ask` lists them")
    try:
        answers.save(root, call, by=by, models=models, varies=varies, not_ai=not_ai, why=why)
    except answers.BadAnswer as error:
        raise click.ClickException(str(error)) from None
    unknown = [m for m in models if not catalog.known(m)]
    click.echo(f"{call['file']}:{call['line']}: {'suggested' if by == answers.CLAUDE else 'saved'} in {answers.FILE}"
               + (f" (not in the catalogue of models: {', '.join(unknown)})" if unknown else ""))


@main.group()
def lgpd():
    """Declare how personal data is used, for the LGPD checks."""


@lgpd.command("init")
@click.argument("project_path", default=".", type=click.Path(exists=True, file_okay=False))
@click.option("--stdout", is_flag=True, help="Print the draft instead of writing it")
def lgpd_init(project_path: str, stdout: bool):
    """Add a draft `lgpd:` section to the project's aibom.yaml, from what a scan finds."""
    root = Path(project_path)
    target = root / "aibom.yaml"
    issues: list[str] = []
    cfg = _load_config(target, issues)
    if issues or cfg.get("lgpd") is not None:
        reason = "could not be read" if issues else "already has an lgpd section"
        raise click.ClickException(f"{target} {reason}; nothing was changed")

    files = scan_personal_data(project_path)
    sdk_uses: list = []
    bom = {
        "personalData": [f.to_dict() for f in files],
        "llmApiCalls": [c.to_dict() for c in scan_llm_apis(project_path, files, sdk_uses=sdk_uses)],
    }
    draft = draft_section(bom, sdk_uses)
    if stdout:
        click.echo(draft, nl=False)
        return
    before = target.read_text(encoding="utf-8") if target.exists() else ""
    if before and not before.endswith("\n"):
        before += "\n"
    try:
        write(target, before + ("\n" if before else "") + draft)
    except Refused as exc:
        raise click.ClickException(str(exc)) from None
    console.print(f"[#7dd3b0]Rascunho adicionado a[/] {escape(str(target))}\n"
                  "Complete os campos vazios e rode [bold]veribom scan[/] de novo.")


_MODEL_WEIGHT_SUFFIXES = {".safetensors", ".bin", ".pt", ".pth", ".ckpt", ".onnx", ".h5"}


def _is_model_dir(path: Path) -> bool:
    """True when path looks like a model snapshot directory."""
    if not path.is_dir():
        return False
    if not (path / "config.json").exists():
        return False
    return any(f.suffix in _MODEL_WEIGHT_SUFFIXES for f in path.iterdir() if f.is_file())


def _auto_output_name(project_name: str, output_dir: Optional[str]) -> str:
    safe = re.sub(r"[^a-zA-Z0-9_-]", "-", project_name).strip("-")
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    filename = f"aibom-{safe}-{ts}.json"
    if output_dir:
        return str(Path(output_dir) / filename)
    return filename


DEFAULT_CONFIG = "aibom.yaml"


def _find_config(path: str, project_path: str) -> Path:
    """The given path, or a file of that name in the scanned project. The file of the folder where the command runs
    is not of the project: it would give it another name, another policy and another LGPD declaration."""
    p = Path(path)
    in_project = Path(project_path) / path
    if path == DEFAULT_CONFIG:
        return in_project
    return in_project if not p.exists() and not p.is_absolute() and in_project.exists() else p


def _load_config(p: Path, issues: list[str]) -> dict:
    if not p.exists():
        return {}
    try:
        cfg = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
        if not isinstance(cfg, dict):
            raise ValueError("expected key: value pairs")
        return plain(cfg)
    except Exception as exc:
        issues.append(f"{p.name}: could not be read, so nothing declared in it was used")
        console.print(f"[#f0c070]Warning:[/] could not parse config {escape(plain(str(p)))}: {escape(plain(str(exc)))}")
        return {}


_SEVERITY_COLOR = {
    "CRITICAL": "#e06c6c",
    "HIGH":     "#e06c6c",
    "MODERATE": "#f0c070",
    "MEDIUM":   "#f0c070",
    "LOW":      "#7dd3b0",
    "UNKNOWN":  "dim",
}


def _target_version(suggestion: str) -> str:
    if suggestion.startswith("Upgrade to "):
        return f"[green]{suggestion[len('Upgrade to'):].strip()}[/]"
    if "No fix" in suggestion:
        return "[red]no fix[/]"
    if has_no_fix(suggestion):
        return "[red]none confirmed[/]"
    return "[dim]—[/]"


_CONFIDENCE_COLOR = {"CONFIRMED": "#7dd3b0", "INFERRED": "#f0c070", "UNKNOWN": "#e06c6c"}
_SOURCE_TYPE_LABEL = {
    "web_scrape": "web scrape",
    "licensed":   "licensed",
    "synthetic":  "synthetic",
    "internal":   "internal",
    "unknown":    "unknown",
}


def _section(title: str) -> None:
    console.print()
    console.print(f"[bold white]{title}[/]")
    console.print(Rule(style="dim"))


def _print_summary(bom: dict, license_results, gdpr_flags, vuln_summary, provenance_gaps: list | None = None, missing_deps=None,
                   lang: str = "pt"):
    s = bom["summary"]

    # ── Summary panel ─────────────────────────────────────────────────────────
    total_cves = s.get("totalCVEs") or vuln_summary.total_vulnerabilities
    cve_part = (
        f"  [dim]·[/]  CVEs [bold #e06c6c]{total_cves}[/]"
        if total_cves else
        "  [dim]·[/]  CVEs [dim]0[/]"
    )
    fw_count  = s.get("totalFrameworks", 0)
    lib_count = s.get("totalLibraries", 0)
    fw_part = (
        f"Frameworks [bold white]{fw_count}[/]  [dim]·[/]  Libraries [bold white]{lib_count}[/]"
        if fw_count or lib_count else
        f"Frameworks [bold white]{s.get('totalFrameworks', 0)}[/]"
    )
    stats = (
        f"Packages [bold white]{s['totalDependencies']}[/]  [dim]·[/]  "
        f"Datasets [bold white]{s['totalDatasets']}[/]  [dim]·[/]  "
        f"Models [bold white]{s['totalModels']}[/]  [dim]·[/]  "
        f"AI services [bold white]{s.get('totalAiServices', 0)}[/]  [dim]·[/]  "
        f"{fw_part}"
        f"{cve_part}"
    )
    console.print()
    console.print(Panel(
        f"[bold white]AI-BOM Summary[/]\n{stats}",
        box=rich.box.ROUNDED,
        border_style="#7dd3b0",
        padding=(0, 2),
    ))

    _print_first_actions(bom)

    # ── Dependencies table ────────────────────────────────────────────────────
    if license_results:
        _section("DEPENDENCIES")
        cves_by_package = bom.get("cvesByPackage", {})
        cve_count: dict[str, int] = {}
        for pinned, cve_list in cves_by_package.items():
            pkg = pinned.partition("==")[0]
            cve_count[pkg.lower()] = cve_count.get(pkg.lower(), 0) + len(cve_list)

        dt = Table(show_header=True, header_style="bold white", box=rich.box.SIMPLE)
        dt.add_column("Package",    no_wrap=True)
        dt.add_column("Version",    no_wrap=True)
        dt.add_column("License",    no_wrap=True)
        dt.add_column("Compliance", no_wrap=True)
        dt.add_column("CVEs",       no_wrap=True, justify="right")

        shown = sorted(license_results, key=lambda x: x.package.lower())
        if len(shown) > 60:
            # Real projects lock hundreds of packages: show the ones that need a look
            urgent = {p.partition("==")[0] for p, cves in cves_by_package.items()
                      if any(priority_of(c) in (ACT, SOON) for c in cves)}
            shown = [r for r in shown if r.package in urgent]
        for r in shown:
            if r.allowed:
                comp = "[#7dd3b0]compliant[/]"
            elif r.spdx_id:
                comp = "[#f0c070]non-compliant[/]"
            else:
                comp = "[dim]unknown[/]"

            lic = r.spdx_id or r.license or "[dim]UNKNOWN[/]"
            if r.copyleft:
                lic = f"[#f0c070]{lic}[/]"

            n_cve = cve_count.get(r.package.lower(), 0)
            cve_cell = f"[#f0c070]{n_cve}[/]" if n_cve else "[dim]—[/]"

            ver = r.version if r.version != "unknown" else "[dim]unknown[/]"
            dt.add_row(r.package, ver, lic, comp, cve_cell)

        console.print(dt)
        if len(shown) < len(license_results):
            console.print(f"[dim]{len(license_results) - len(shown)} other packages "
                          "are listed in the BOM file[/]")

    # ── Scan issues ───────────────────────────────────────────────────────────
    if bom.get("scanIssues"):
        _section("NOT VERIFIED")
        for issue in bom["scanIssues"]:
            console.print(f"  [#78b4f0]?[/] {escape(issue)}")

    # ── CVE details ───────────────────────────────────────────────────────────
    cves_by_package = bom.get("cvesByPackage", {})
    if cves_by_package:
        _section("VULNERABILITIES")
        sev_counts = s.get("cveSeverityCounts", {})
        _sev_order = ["CRITICAL", "HIGH", "MODERATE", "MEDIUM", "LOW", "UNKNOWN"]
        sev_parts = "  ".join(
            f"[{_SEVERITY_COLOR.get(k, 'white')}]{k}: {v}[/]"
            for k, v in sorted(sev_counts.items(),
                key=lambda x: _sev_order.index(x[0]) if x[0] in _sev_order else 99)
        )
        console.print(f"Total [bold white]{s.get('totalCVEs', 0)}[/]  {sev_parts}")
        console.print()

        t = Table(show_header=True, header_style="bold white", box=rich.box.SIMPLE)
        t.add_column("Package",    no_wrap=True)
        t.add_column("Installed",  no_wrap=True)
        t.add_column("Update To",  no_wrap=True)
        t.add_column("Vuln ID",    no_wrap=True)
        t.add_column("CVE ID",     no_wrap=True)
        t.add_column("Severity",   no_wrap=True)

        # A real project can have hundreds: the table shows the ones to act on, or else to review
        rows = [(pinned, c) for pinned, cve_list in sorted(cves_by_package.items()) for c in cve_list]
        count = {p: sum(priority_of(c) == p for _, c in rows) for p in (ACT, SOON, REVIEW, RECORD)}
        level = next((p for p in count if count[p]), RECORD)
        shown = [r for r in rows if priority_of(r[1]) == level][:40]
        for pinned, c in shown:
            pkg, _, ver = pinned.partition("==")
            sev = c["severity"]
            t.add_row(
                pkg, ver or c["installedVersion"], _target_version(c["suggestion"]),
                c["vulnId"], c["cveId"] or "[dim]—[/]",
                f"[{_SEVERITY_COLOR.get(sev, 'white')}]{sev}[/]",
            )
        console.print(f"[#e06c6c]{count[ACT]} to fix now[/]  ·  [#f0c070]{count[SOON]} soon[/]  ·  [#f0c070]{count[REVIEW]} to review[/]  ·  "
                      f"[dim]{count[RECORD]} minor or in development tools[/]")
        console.print(t)
        if len(shown) < len(rows):
            console.print(f"[dim]Showing {len(shown)} of {len(rows)}. All are in the BOM file[/]")

    # ── Model inspection ──────────────────────────────────────────────────────
    _print_model_inspections(bom)

    # ── Non-compliant licenses ────────────────────────────────────────────────
    non_compliant = [r for r in license_results if not r.allowed and r.spdx_id]
    if non_compliant:
        _section("NON-COMPLIANT LICENSES")
        t = Table(show_header=True, header_style="bold white", box=rich.box.SIMPLE)
        t.add_column("Package", no_wrap=True)
        t.add_column("License", no_wrap=True)
        for r in non_compliant[:20]:
            t.add_row(f"{r.package}=={r.version}", r.spdx_id or r.license or "UNKNOWN")
        console.print(t)

    # ── Datasets table ────────────────────────────────────────────────────────
    datasets_elements = [e for e in bom.get("elements", []) if e.get("type") == "dataset"]
    if datasets_elements:
        _section("DATASETS")
        dst = Table(show_header=True, header_style="bold white", box=rich.box.SIMPLE)
        dst.add_column("Name",        no_wrap=True)
        dst.add_column("Confidence",  no_wrap=True)
        dst.add_column("Source Type", no_wrap=True)
        dst.add_column("GDPR Risk",   no_wrap=True)
        dst.add_column("Privacy",     no_wrap=True)
        dst.add_column("Flags",       no_wrap=True)

        _gdpr_risk_col = {"HIGH": "#e06c6c", "MEDIUM": "#f0c070", "LOW": "dim white"}

        for e in sorted(datasets_elements, key=lambda x: (
            {"CONFIRMED": 0, "INFERRED": 1, "UNKNOWN": 2}.get(x.get("confidence", "UNKNOWN"), 2),
            x.get("name", "").lower()
        )):
            conf = e.get("confidence", "UNKNOWN")
            cc = _CONFIDENCE_COLOR.get(conf, "dim")
            conf_cell = f"[{cc}]{conf}[/]"

            src_type = _SOURCE_TYPE_LABEL.get(e.get("sourceType", "unknown"), e.get("sourceType", "—"))

            gdpr_risk = e.get("gdprRisk")
            risk_cell = (
                f"[{_gdpr_risk_col.get(gdpr_risk, 'dim')}]{gdpr_risk}[/]"
                if gdpr_risk else "[dim]—[/]"
            )

            gdpr = e.get("gdprRelevant", False)
            lgpd = e.get("lgpdRelevant", False)
            if gdpr and lgpd:
                privacy = "[#78b4f0]GDPR+LGPD[/]"
            elif gdpr:
                privacy = "[#78b4f0]GDPR[/]"
            elif lgpd:
                privacy = "[#78b4f0]LGPD[/]"
            else:
                privacy = "[dim]—[/]"

            flags = []
            if e.get("reviewRequired"):
                flags.append("[#f0c070]REVIEW_REQUIRED[/]")
            flags_cell = " ".join(flags) if flags else "[dim]—[/]"

            dst.add_row(e.get("name", ""), conf_cell, src_type, risk_cell, privacy, flags_cell)

        console.print(dst)

    _print_personal_data(bom)
    _print_ai_services(bom)
    _print_llm_calls(bom)
    _print_lgpd(bom, lang)

    # ── Provenance gaps ───────────────────────────────────────────────────────
    if provenance_gaps:
        _section("TRAINING DATA NOT LISTED")
        for gap_model in provenance_gaps[:10]:
            console.print(
                f"  [#e06c6c]•[/] [bold white]{gap_model}[/]  "
                f"[dim]no datasets listed in its Hugging Face metadata; check the model page[/]"
            )

    # ── Missing dependencies ──────────────────────────────────────────────────
    if missing_deps:
        _section("MISSING DEPENDENCIES")
        for result in missing_deps:
            console.print(
                f"  [bold #e06c6c]⚠  {result.model_name}[/]  "
                f"[dim](family: {result.family})[/]"
            )
            mt = Table(show_header=True, header_style="dim", box=rich.box.SIMPLE,
                       padding=(0, 2))
            mt.add_column("Package",  no_wrap=True, style="bold white")
            mt.add_column("Required for", no_wrap=False, style="dim")
            mt.add_column("Install", no_wrap=True, style="#78b4f0")
            for pkg, reason in result.missing.items():
                mt.add_row(pkg, reason, f"pip install {pkg}")
            console.print(mt)

    # ── ML Libraries & Frameworks table ──────────────────────────────────────
    pkg_elem = next(
        (e for e in bom.get("elements", [])
         if e.get("SPDXID", "").startswith("SPDXRef-Package-")
         and "aiExtension" in e),
        None,
    )
    ae = (pkg_elem or {}).get("aiExtension", {}) if pkg_elem else {}
    # Frameworks first, then libraries — alphabetical within each group
    fw_items = sorted(
        ae.get("frameworks", []), key=lambda x: x.get("name", "").lower()
    ) + sorted(
        ae.get("mlLibraries", []), key=lambda x: x.get("name", "").lower()
    )
    if fw_items:
        _section("ML LIBRARIES & FRAMEWORKS")
        ft = Table(show_header=True, header_style="bold white", box=rich.box.SIMPLE)
        ft.add_column("Name",        no_wrap=True)
        ft.add_column("Type",        no_wrap=True)
        ft.add_column("Version",     no_wrap=True)
        ft.add_column("Detected In", no_wrap=True)
        for fw in fw_items:
            kind = fw.get("kind", "library")
            type_cell = (
                "[#78b4f0]framework[/]" if kind == "framework"
                else "[#7dd3b0]library[/]"
            )
            ver = fw.get("version") or "—"
            if fw.get("inDeps") and ver not in ("—", "unknown"):
                ver_cell = f"{ver} [dim](in deps)[/]"
            elif fw.get("inDeps"):
                ver_cell = "[dim](in deps)[/]"
            else:
                ver_cell = ver if ver != "unknown" else "[dim]unknown[/]"
            detected = fw.get("detectedIn") or []
            if not detected:
                det_cell = "[dim]—[/]"
            elif detected[0] == "(no source files scanned)":
                det_cell = "[dim]no source files scanned[/]"
            elif detected[0] == "(installed, not imported)":
                det_cell = "[#f0c070]⚠ installed only — verify if needed[/]"
            else:
                first = detected[0]
                det_cell = first if len(detected) == 1 else f"{first} +{len(detected) - 1}"
            ft.add_row(fw.get("name", ""), type_cell, ver_cell, det_cell)
        console.print(ft)

    # ── Privacy flags panel ───────────────────────────────────────────────────
    if gdpr_flags:
        console.print()
        _risk_color = {"HIGH": "#e06c6c", "MEDIUM": "#f0c070", "LOW": "dim white"}

        # Deduplicate by dataset name, keeping highest risk entry
        seen: dict[str, object] = {}
        for f in gdpr_flags:
            name = f.dataset_name
            if name not in seen:
                seen[name] = f
            elif getattr(f, "risk_level", "") == "HIGH":
                seen[name] = f

        lines = []
        for name, f in sorted(seen.items()):
            rc = _risk_color.get(getattr(f, "risk_level", "MEDIUM"), "#f0c070")
            lines.append(
                f"[{rc}]{getattr(f, 'risk_level', 'MEDIUM')}[/]  "
                f"[bold white]{name}[/]  [dim]·[/]  {f.reason}"
                + ("  [dim](training data of a model you use; information only)[/]"
                   if f.origin == "model_training" else "")
            )

        console.print(Panel(
            "\n".join(lines),
            title="[bold white]Privacy Flags[/]",
            border_style="#f0c070",
            box=rich.box.ROUNDED,
            padding=(0, 2),
        ))


def _print_first_actions(bom: dict) -> None:
    if bom.get("firstActions"):
        _section("START HERE")
        _print_actions(bom["firstActions"], "en")


def _print_actions(actions: list[dict], lang: str) -> None:
    for i, action in enumerate(actions, 1):
        item = describe(action, lang)
        color = LEVEL_COLOR[item.level]
        console.print(f"  [bold white]{i}. {escape(item.title)}[/]  [{color}]{text(item.level, lang)}[/]")
        for line in [item.why, *item.how.splitlines()]:
            style = "white" if line == item.why else "dim"
            console.print(Padding(f"[{style}]{escape(line)}[/]", (0, 0, 0, 5)))


def _print_personal_data(bom: dict) -> None:
    files = [f for f in bom.get("personalData", [])
             if f["personalColumns"] or f["freeTextColumns"] or f["status"] == "not_analyzed"]
    if not files:
        return
    _section("PERSONAL DATA IN FILES")
    # Files with a finding come first; the rest may be hundreds of test samples
    files.sort(key=lambda f: not f["personalColumns"])
    findings = sum(bool(f["personalColumns"]) for f in files)
    limit = max(5, min(findings, 15))
    for f in files[:limit]:
        in_git = "  [#e06c6c]committed to git[/]" if f["trackedByGit"] and f["personalColumns"] else ""
        console.print(f"  [bold white]{escape(f['path'])}[/]{in_git}")
        if f["status"] == "not_analyzed":
            console.print(f"    [#78b4f0]?[/] not analyzed: {escape(f['reason'])}")
        for c in f["personalColumns"]:
            color, kind = ("#e06c6c", "SENSITIVE") if c["sensitive"] else ("#f0c070", "personal")
            found_by = " [dim](found in values)[/]" if c["evidence"] == "values" else ""
            console.print(f"    [{color}]{kind}[/]  {escape(c['column'])} — {c['label']}{found_by}")
        if f["freeTextColumns"]:
            hint = "" if f["valuesInspected"] else "; try --inspect-values"
            console.print(f"    [#78b4f0]?[/] free text, may hold personal data{hint}: "
                          f"{escape(', '.join(f['freeTextColumns'][:5]))}")
    if len(files) > limit:
        console.print(f"  [dim]... and {len(files) - limit} more in the BOM file[/]")


_LGPD_STATUS = {
    "contradiction": ("Contradiction", "#e06c6c"),
    "confirm": ("To confirm", "#f0c070"),
    "pending": ("Pending", "#78b4f0"),
}


def _print_lgpd(bom: dict, lang: str = "pt") -> None:
    lgpd = bom.get("lgpd")
    if lgpd is None:
        found = any(f["personalColumns"] for f in bom.get("personalData", [])) or any(
            c["content"] == "personal" and c["provider"] != "local model"
            for c in bom.get("llmApiCalls", []))
        if found:
            console.print("\n[dim]Personal data found. Run [bold]veribom lgpd init[/] to declare "
                          "its purpose and legal basis (LGPD).[/]")
        return
    _section("LGPD")
    findings = lgpd["findings"]
    if not findings:
        console.print("  Nenhuma pendência nos pontos verificados. Isto não é parecer jurídico." if lang == "pt" else
                      "  Nothing pending in the points checked. This is not legal advice.")
    for status, (label, color) in _LGPD_STATUS.items():
        for f in (f for f in findings if f["status"] == status):
            where = f" {escape(f['treatment'])}:" if f["treatment"] else ""
            console.print(f"  [{color}]{page(label, lang)}[/]{where} {escape(lgpd_text(f['message'], lang))} [dim]({escape(f['article'])})[/]")
            for e in f["evidence"][:4]:
                console.print(f"      [dim]{escape(e)}[/]")
    for d in lgpd["dismissed"]:
        console.print(f"  [dim]{'Marcado como não pessoal' if lang == 'pt' else 'Marked as not personal'}: {escape(d['field'])} "
                      f"({d['occurrences']}x) — {escape(d['reason'])}[/]")


def _print_ai_services(bom: dict) -> None:
    services = [e for e in bom.get("elements", []) if e.get("type") == "ai_service"]
    if not services:
        return
    _section("AI SERVICES")
    t = Table(show_header=True, header_style="bold white", box=rich.box.SIMPLE)
    for name in ("Provider", "Based in", "Model", "Version", "Personal data", "Seen in"):
        t.add_column(name, overflow="fold")
    version = {True: "[#7dd3b0]pinned[/]", False: "[#f0c070]unpinned[/]", None: "[dim]unknown[/]"}
    for s in services:
        model = escape(s["model"]) if s["model"] else "[dim]not determined[/]"
        if s["modelProvider"] and s["modelProvider"] != s["provider"]:
            model += f" [dim](by {escape(s['modelProvider'])})[/]"
        data = {"found": "[#f0c070]yes[/]", "none found": "none found"}.get(
            s["personalData"], "[#78b4f0]not determined[/]")
        if s["sensitiveData"]:
            data = "[#e06c6c]yes, sensitive[/]"
        seen = escape(s["detectedIn"][0])
        if len(s["detectedIn"]) > 1:
            seen += f" [dim]+{len(s['detectedIn']) - 1}[/]"
        if s["testOnly"]:
            seen += " [dim](tests only)[/]"
        t.add_row(escape(s["provider"]), s["providerCountry"] or "[dim]—[/]", model,
                  version[s["versionPinned"]], data, seen)
    console.print(t)


def _print_llm_calls(bom: dict) -> None:
    calls = bom.get("llmApiCalls", [])
    if not calls:
        return
    _section("DATA SENT TO LLM APIS")
    by_provider: dict[str, list[dict]] = {}
    for c in calls:
        by_provider.setdefault(c["provider"], []).append(c)
    for provider, group in sorted(by_provider.items()):
        country = group[0]["providerCountry"]
        based = f"  [dim]company based in {country}[/]" if country else ""
        console.print(f"  [bold white]{escape(provider)}[/]{based}")
        # Findings first: a long list of undetermined calls must not hide them
        order = {"personal": 0, "user_content": 1, "undetermined": 2, "fixed": 3}
        group = sorted(group, key=lambda c: (order[c["content"]], c["file"], c["line"]))
        # The same data often reaches several calls: show it once
        merged: dict[tuple, list[dict]] = {}
        for c in group:
            fields = tuple((f["field"], f["seenAt"]) for f in c["personalFields"])
            merged.setdefault((c["content"], fields, c["model"] if fields else c["file"]), []).append(c)
        group = [same[0] | {"others": len(same) - 1} for same in merged.values()]
        for c in group[:15]:
            where = f"{escape(c['file'])}:{c['line']}"
            if c["others"]:
                where += f" and {c['others']} more call{'s' if c['others'] > 1 else ''}"
            model = escape(c["model"] or "model not determined")
            extra = f", region {escape(c['region'])}" if c["region"] else ""
            if c["floatingAlias"]:
                extra += ", [#f0c070]unpinned version[/]"
            console.print(f"    {where}  [dim]{model}{extra}[/]")
            for f in c["personalFields"]:
                color, kind = ("#e06c6c", "SENSITIVE") if f["sensitive"] else ("#f0c070", "personal")
                source = f" from {escape(f['source'])}" if f["source"] else ""
                seen = f["seenAt"]
                seen = f"  [dim]seen at {escape(seen)}[/]" if seen != f"{c['file']}:{c['line']}" else ""
                console.print(f"      [{color}]{kind}[/]  {escape(f['field'])}{source} — {f['label']}{seen}")
            for o in c.get("userContent", []) if c["content"] == "user_content" else []:
                what = {"typed": "what people type", "message": "messages", "file": "uploaded files",
                        "voice": "voice", "page": "content of the open page"}.get(o["kind"], o["kind"])
                how = "" if o["proven"] else ", path to this call not seen" if not o.get("linked", True) else ", likely connected, not proven"
                console.print(f"      [#f0c070]from people[/]  {what}, comes in at {escape(o['where'])}{how}")
            if c["content"] == "undetermined":
                console.print("      [#78b4f0]?[/] content not determined"
                              + (" (goes through a masking function, not checked)"
                                 if c["maskingFunction"] else ""))
        if len(group) > 15:
            console.print(f"    [dim]... and {len(group) - 15} more in the BOM file[/]")


_EU_RISK_COLOR = {"high": "#e06c6c", "limited": "#f0c070", "minimal": "dim white", "unknown": "dim"}
_PICKLE_COLOR = {"safe": "#7dd3b0", "unsafe": "#e06c6c", "unverified": "#78b4f0", "skipped": "dim"}
_STATUS_STYLE = {
    "green":      ("✓", "#7dd3b0"),
    "amber":      ("⚠", "#f0c070"),
    "red":        ("✗", "#e06c6c"),
    "unverified": ("?", "#78b4f0"),
}
_VERDICT_STATUS = {
    "COMPLIANT": "green", "NEEDS ATTENTION": "amber",
    "ACTION REQUIRED": "red", "NOT VERIFIED": "unverified",
}


def _print_compliance_summary(verdict) -> None:
    _section("COMPLIANCE SUMMARY")

    t = Table(show_header=False, box=rich.box.SIMPLE, padding=(0, 1))
    t.add_column("Label", style="dim white", width=20, no_wrap=True)
    t.add_column("Value")

    for row in verdict.rows:
        sym, col = _STATUS_STYLE[row.status]
        t.add_row(row.label, f"[{col}]{sym}  {escape(row.text)}[/]")

    sym, col = _STATUS_STYLE[_VERDICT_STATUS[verdict.overall]]
    t.add_row("", "")
    t.add_row("[bold white]Overall[/]", f"[bold {col}]{sym}  {verdict.overall}[/]")

    console.print(t)


def _fmt_params(n: Optional[int]) -> str:
    if n is None:
        return "[dim]—[/]"
    if n >= 1_000_000_000:
        return f"{n / 1_000_000_000:.1f}B"
    if n >= 1_000_000:
        return f"{n / 1_000_000:.0f}M"
    return str(n)


def _print_model_inspections(bom: dict) -> None:
    inspected = [
        e for e in bom.get("elements", [])
        if e.get("type") == "ai_model" and e.get("inspection")
    ]
    if not inspected:
        return

    _section("MODEL INSPECTION")

    t = Table(show_header=True, header_style="bold white", box=rich.box.SIMPLE)
    t.add_column("Model",        no_wrap=True)
    t.add_column("Architecture", no_wrap=True)
    t.add_column("Params",       no_wrap=True, min_width=6)
    t.add_column("Context",      no_wrap=True, min_width=7)
    t.add_column("Dtype",        no_wrap=True, min_width=7)
    t.add_column("Framework",    no_wrap=True)
    t.add_column("Pickle",       no_wrap=True, min_width=14)
    t.add_column("EU AI Act",    no_wrap=True, min_width=9)
    t.add_column("Integrity",    no_wrap=True, min_width=19)

    inspected.sort(key=lambda e: (e["inspection"].get("pickleSafe") != "unsafe", not e.get("tamperDetected")))
    for elem in inspected[:15]:
        insp = elem["inspection"]
        arch = insp.get("architecture") or insp.get("modelType") or "[dim]—[/]"
        params = _fmt_params(insp.get("paramCountEstimate"))
        ctx = str(insp.get("contextLength")) if insp.get("contextLength") else "[dim]—[/]"
        dtype = insp.get("torchDtype") or "[dim]—[/]"

        ps = insp.get("pickleSafe") or "skipped"
        if ps == "safetensors":
            pickle_cell = "[#7dd3b0]safetensors ✓[/]"
        else:
            pc = _PICKLE_COLOR.get(ps, "dim")
            pickle_cell = f"[{pc}]{ps}[/]"
            if insp.get("pickleThreats"):
                noun = "threat(s)" if ps == "unsafe" else "unknown import(s)"
                pickle_cell += f" [{pc}]({len(insp['pickleThreats'])} {noun})[/]"

        risk = insp.get("euAiActRisk") or "unknown"
        rc = _EU_RISK_COLOR.get(risk, "dim")
        eu_cell = f"[{rc}]{risk.upper()}[/]"

        lib = (
            insp.get("libraryName")
            or elem.get("hubMetadata", {}).get("libraryName")
        )
        fw_cell = f"[#78b4f0]{lib}[/]" if lib else "[dim]unknown[/]"

        sha = elem.get("checksums", [{}])[0].get("checksumValue") if elem.get("checksums") else None
        if elem.get("tamperDetected") is True:
            sha_str = f"[dim white]{sha[:8]}...[/] " if sha else ""
            integrity = f"{sha_str}[#e06c6c]TAMPERED[/]"
        elif elem.get("tamperDetected") is False:
            sha_str = f"[dim white]{sha[:8]}...[/] " if sha else ""
            integrity = f"{sha_str}[#7dd3b0]VERIFIED[/]"
        elif sha:
            integrity = f"[dim white]{sha[:8]}...[/] [dim]UNVERIFIED[/]"
        else:
            integrity = "[dim]—[/]"

        t.add_row(elem["name"], arch, params, ctx, dtype, fw_cell, pickle_cell, eu_cell, integrity)

    console.print(t)

    for elem in inspected:
        if elem.get("tamperDetected") is True:
            console.print(f"[#e06c6c bold]TAMPER ALERT:[/] {elem['name']} — SHA256 mismatch vs expected hash")

    if len(inspected) > 15:
        console.print(f"[dim]... and {len(inspected) - 15} more in the BOM file[/]")
    for elem in inspected[:15]:
        threats = elem["inspection"].get("pickleThreats", [])
        if threats:
            unsafe = elem["inspection"].get("pickleSafe") == "unsafe"
            title = "Pickle threats in" if unsafe else "Pickle imports to review in"
            console.print(f"[{'#e06c6c' if unsafe else '#78b4f0'}]{title} {elem['name']}:[/]")
            for thr in threats:
                console.print(f"  • {escape(thr)}")


if __name__ == "__main__":
    main()
