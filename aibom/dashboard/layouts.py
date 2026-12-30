"""The page: what matters first, then the parts of the project that exist."""
from __future__ import annotations

from collections.abc import Callable

from dash import html

from aibom.compliance.priorities import ACT, REVIEW, SOON
from aibom.compliance.verdict import evaluate
from aibom.messages import lgpd_text, page, verdict_text
from aibom.report import ai_use, country, describe, gaps, text

from .charts import count_by_package, cve_donut, flaws_bar
from .components import (
    VERDICT_COLORS,
    bi_table,
    chart_box,
    compliance_table,
    empty_state,
    level_pill,
    metrics_strip,
    risk_pill,
    section_anchor,
    subtitle,
    td,
    th,
    tr,
)
from .theme import AMBER, DIM, EU_HEX, RED, TEAL, TEXT_MUTED, WHITE


def _pad(*children) -> html.Div:
    return html.Div(list(children), style={"padding": "0 24px 18px"})


def _row(*cols) -> html.Div:
    return html.Div(list(cols), style={
        "display": "grid", "gridTemplateColumns": "repeat(auto-fit, minmax(360px, 1fr))", "gap": "16px", "padding": "0 24px 18px"})


def _elements(bom: dict, kind: str) -> list[dict]:
    return [e for e in bom.get("elements", []) if e.get("type") == kind]


def _packages(bom: dict) -> list[dict]:
    return [e for e in bom.get("elements", []) if e.get("SPDXID", "").startswith("SPDXRef-Dep-")]


def plain_name(name: str) -> str:
    return name.removeprefix("npm:")


# ── overview ──────────────────────────────────────────────────────────────────

def _overview(bom: dict, lang: str) -> html.Div:
    def say(t: str) -> str:
        return page(t, lang)

    lines = [html.Div([
        html.Span(name, style={"fontWeight": "700"}), html.Span(colon + rest, style={"color": TEXT_MUTED if not rest else WHITE}),
    ], style={"padding": "9px 14px", "fontSize": "0.95rem"}) for name, colon, rest in (
        line.partition(": ") for line in ai_use(bom, lang))]
    items = [describe(a, lang) for a in bom.get("firstActions", [])]
    first = bi_table(th("", say("What to do"), say("Why"), say("How")), [tr([
        td(level_pill(a.level, text(a.level, lang), {ACT: RED, SOON: AMBER, REVIEW: DIM}[a.level])),
        td(a.title, style={"fontWeight": "600"}), td(a.why, muted=True),
        td([x for part in a.how.split("\n") for x in (part, html.Br())][:-1], muted=True),
    ], idx=i) for i, a in enumerate(items)]) if items else empty_state(text("nothing", lang))
    unseen = gaps(bom, lang)
    return html.Div([
        section_anchor("overview", text("ai", lang)),
        _pad(html.Div(lines, className="card-box")),
        section_anchor("first", text("first", lang)),
        _pad(first),
        _row(
            html.Div([subtitle(say("Checks")), compliance_table(bom, lang)]),
            *([html.Div([subtitle(text("gaps", lang).capitalize()), html.Div([
                html.Div("? " + g, style={"padding": "7px 14px", "fontSize": "0.85rem"}) for g in unseen], className="card-box")])]
              if unseen else []),
        ),
    ])


# ── packages ──────────────────────────────────────────────────────────────────

def _packages_section(bom: dict, lang: str) -> html.Div:
    def say(t: str, **v) -> str:
        return page(t, lang, **v)

    deps = _packages(bom)
    flaws = count_by_package(bom)
    status = {"compliant": ("ok", TEXT_MUTED), "non-compliant": ("to review", AMBER)}

    def key(d: dict) -> tuple[str, str]:
        return d.get("name", ""), d.get("versionInfo", "")

    def table(some: list[dict]) -> html.Div:
        rows = []
        for i, d in enumerate(some):
            n = flaws.get(key(d), 0)
            label, color = status.get(d.get("complianceStatus", ""), ("unknown", DIM))
            rows.append(tr([
                td(plain_name(d.get("name", "—")), mono=True), td(d.get("versionInfo") or "—", muted=True, mono=True),
                td(html.Span(str(n) if n else "—", style={"color": RED if n else DIM, "fontWeight": "600"})),
                td(d.get("licenseConcluded") or "—", muted=True), td(html.Span(say(label), style={"color": color})),
            ], idx=i))
        return bi_table(th(say("Package"), say("Version"), say("Flaws"), say("License"), say("License status")), rows)

    deps = sorted(deps, key=lambda d: (-flaws.get(key(d), 0), plain_name(d.get("name", ""))))
    shown = [d for d in deps if flaws.get(key(d)) or d.get("complianceStatus") == "non-compliant"]
    rest = [d for d in deps if not (flaws.get(key(d)) or d.get("complianceStatus") == "non-compliant")]
    parts: list = [section_anchor("packages", say("Packages"))]
    if flaws:
        bar, height = flaws_bar(bom, lang)
        parts.append(_row(
            html.Div([subtitle(say("Packages with the most flaws")), chart_box(bar, height)]),
            html.Div([subtitle(say("Flaws by severity")), chart_box(cve_donut(bom, lang), max(height, 240))])))
    if not deps:
        parts.append(_pad(empty_state(say("No packages found"), "—")))
    elif shown:
        parts.append(_pad(table(shown)))
    else:
        parts.append(_pad(empty_state(say("No known flaws or licenses to review"))))
    if rest:
        parts.append(_pad(html.Details([
            html.Summary(say("Show the other {n} packages, with no known flaw or license to review", n=len(rest)),
                         style={"color": TEXT_MUTED, "cursor": "pointer", "fontSize": "0.85rem", "padding": "4px 0 10px"}),
            table(rest)])))
    return html.Div(parts)


# ── AI services and models ────────────────────────────────────────────────────

def _models_section(bom: dict, lang: str) -> html.Div:
    def say(t: str) -> str:
        return page(t, lang)

    children: list = [section_anchor("models", say("AI and models"))]
    services = [s for s in _elements(bom, "ai_service") if not s.get("testOnly")]
    if services:
        pinned = {True: "pinned", False: "unpinned", None: "not determined"}
        sent = {"undetermined": "not determined", "possible": "possible", "none found": "none found"}
        children += [_pad(subtitle(say("AI services")), bi_table(
            th(*map(say, ("Provider", "Based in", "Model", "Version", "Personal data", "Seen in"))), [tr([
                td(_provider(s["provider"], lang)), td(country(s["providerCountry"], lang) or "—", muted=True),
                td(s["model"] or say("not determined"), mono=bool(s["model"]), muted=not s["model"]),
                td(say(pinned[s["versionPinned"]]), muted=True),
                td(say(sent.get(s["personalData"], "yes, sensitive" if s["sensitiveData"] else "yes"))),
                td(_places(s["detectedIn"]), mono=True),
            ], idx=i) for i, s in enumerate(services)]))]
    models = [m for m in _elements(bom, "ai_model") if not m.get("isTrainingScript")]
    scripts = [m for m in _elements(bom, "ai_model") if m.get("isTrainingScript")]
    for some, name in ((models, "Model"), (scripts, "Script")):
        if some:
            children.append(_pad(subtitle(say("Models" if name == "Model" else "Training scripts")), bi_table(
                th(*map(say, (name, "Library", "Size", "Version", "Integrity"))),
                [_model_row(m, i, say) for i, m in enumerate(some)])))
    return html.Div(children)


def _model_row(m: dict, i: int, say: Callable[[str], str]) -> html.Tr:
    insp = m.get("inspection") or {}
    params = insp.get("paramCountEstimate")
    size = f"{params / 1e9:.1f}B" if params and params >= 1e9 else f"{params / 1e6:.0f}M" if params else "—"
    label, color = {True: ("TAMPERED", RED), False: ("OK", TEAL)}.get(m.get("tamperDetected"), ("NOT VERIFIED", DIM))
    return tr([
        td(m.get("name", "—"), mono=True),
        td(insp.get("libraryName") or (m.get("hubMetadata") or {}).get("library_name") or "—", muted=True),
        td(size, muted=True), td(m.get("versionInfo") or "—", muted=True, mono=True),
        td(html.Span(say(label), style={"color": color, "fontWeight": "600"})),
    ], idx=i)


def _provider(name: str, lang: str) -> str:
    return {"local model": "modelo local", "unknown provider": "não identificado"}.get(name, name) if lang == "pt" else name


def _places(where: list[str]) -> str:
    return where[0] + (f" (+{len(where) - 1})" if len(where) > 1 else "") if where else "—"


# ── datasets ──────────────────────────────────────────────────────────────────

def _datasets_section(bom: dict, lang: str) -> html.Div:
    def say(t: str) -> str:
        return page(t, lang)

    colors = {"CONFIRMED": TEAL, "INFERRED": AMBER, "UNKNOWN": DIM}
    rows = []
    for i, d in enumerate(_elements(bom, "dataset")):
        sure = (d.get("confidence") or "UNKNOWN").upper()
        sure = sure if sure in colors else "UNKNOWN"
        rows.append(tr([
            td(d.get("name", "—"), mono=True), td((d.get("sourceType") or d.get("datasetSource") or "—").replace("_", " "), muted=True),
            td(html.Span(say("not determined") if sure == "UNKNOWN" else say(sure), style={"color": colors[sure]})),
            td(str(d.get("sizeInfo") or "—"), muted=True),
            td(html.Span(say("REVIEW"), style={"color": AMBER}) if d.get("reviewRequired") else "—", muted=True),
        ], idx=i))
    return html.Div([
        section_anchor("datasets", say("Datasets")),
        _pad(bi_table(th(*map(say, ("Dataset", "Source", "Confidence", "Size", "Status"))), rows))])


# ── privacy ───────────────────────────────────────────────────────────────────

def _privacy_section(bom: dict, lang: str) -> html.Div:
    def say(t: str) -> str:
        return page(t, lang)

    children: list = []
    calls = [c for c in bom.get("llmApiCalls", []) if c["content"] in ("personal", "user_content")]
    if calls:
        children.append(_pad(subtitle(say("What is sent to each AI")), bi_table(
            th(*map(say, ("Provider", "Where", "What"))), [tr([
                td(_provider(c["provider"], lang)), td(f"{c['file']}:{c['line']}", mono=True),
                td(", ".join(f["field"] for f in c["personalFields"]) if c["content"] == "personal" else
                   say("what people send, may hold personal data")),
            ], idx=i) for i, c in enumerate(calls)])))
    files = [f for f in bom.get("personalData", []) if f["personalColumns"]]
    if files:
        children.append(_pad(subtitle(say("Personal data in files")), bi_table(
            th(*map(say, ("File", "Columns", "Sensitive", "In git"))), [tr([
                td(f["path"], mono=True), td(", ".join(c["column"] for c in f["personalColumns"]), mono=True),
                td(say("Yes") if any(c["sensitive"] for c in f["personalColumns"]) else "—", muted=True),
                td(say("Yes") if f.get("trackedByGit") else say("No") if f.get("trackedByGit") is False else "—", muted=True),
            ], idx=i) for i, f in enumerate(files)])))
    lgpd = bom.get("lgpd")
    if lgpd and lgpd["findings"]:
        labels = {"contradiction": ("Contradiction", RED), "confirm": ("To confirm", AMBER), "pending": ("Pending", DIM)}
        children.append(_pad(subtitle(say("LGPD declaration")), bi_table(
            th(*map(say, ("Status", "Treatment", "What was seen", "Article", "Where"))), [tr([
                td(html.Span(say(labels[f["status"]][0]), style={"color": labels[f["status"]][1]})),
                td(f["treatment"] or "—"), td(lgpd_text(f["message"], lang)), td(f["article"], muted=True),
                td("; ".join(f["evidence"][:4]) or "—", mono=True),
            ], idx=i) for i, f in enumerate(lgpd["findings"])])))
    flags = bom.get("gdprFlags", [])           # of both laws
    if flags:
        children.append(_pad(subtitle(say("Datasets to review")), bi_table(
            th(*map(say, ("Dataset", "Law", "Risk", "Reason"))), [tr([
                td(f.get("dataset", "—"), mono=True), td(f.get("regulation", "GDPR"), muted=True),
                td(risk_pill(f.get("riskLevel", ""), say)), td(f.get("reason", "—"), muted=True),
            ], idx=i) for i, f in enumerate(flags)])))
    risks = []
    for e in bom.get("elements", []):
        raw = e.get("euAiActRisk") or e.get("euRisk")
        level = (raw.get("level") or raw.get("riskLevel") or "unknown") if isinstance(raw, dict) else raw
        if level:
            risks.append((e.get("name", "—"), str(level).lower()))
    if risks:
        names = {"high": "HIGH RISK", "limited": "LIMITED", "minimal": "MINIMAL"}
        children.append(_pad(subtitle(say("EU AI Act risk")), bi_table(th(say("Model"), say("Risk")), [tr([
            td(name, mono=True), td(html.Span(say(names.get(level, "not determined")), style={"color": EU_HEX.get(level, DIM)})),
        ], idx=i) for i, (name, level) in enumerate(risks)])))
    return html.Div([section_anchor("privacy", say("Privacy")),
                     *(children or [_pad(empty_state(say("Nothing found about personal data"), "—"))])])


# ── page ──────────────────────────────────────────────────────────────────────

def _parts(bom: dict) -> list[tuple[str, str, Callable[[dict, str], html.Div]]]:
    parts = [("overview", "Overview", _overview), ("packages", "Packages", _packages_section)]
    if _elements(bom, "ai_service") or _elements(bom, "ai_model"):
        parts.append(("models", "AI and models", _models_section))
    if _elements(bom, "dataset"):
        parts.append(("datasets", "Datasets", _datasets_section))
    return [*parts, ("privacy", "Privacy", _privacy_section)]


def sections(bom: dict, lang: str) -> list[tuple[str, str]]:
    """(id, name) of the parts of the page, for the menu."""
    return [(key, page(name, lang)) for key, name, _ in _parts(bom)]


def page_layout(bom: dict, lang: str = "en") -> html.Div:
    verdict = evaluate(bom).overall
    created = bom.get("createdAt", "")[:16].replace("T", " ")
    return html.Div([
        metrics_strip(bom, lang, text(verdict, lang), VERDICT_COLORS[verdict]),
        *(build(bom, lang) for _, _, build in _parts(bom)),
        html.Div([
            html.Div(page("This is not legal advice. The legal checks were not reviewed by a lawyer.", lang)),
            html.Div(page("Generated on {date}", lang, date=created + " UTC")) if created else None,
        ], style={"padding": "14px 24px 28px", "color": TEXT_MUTED, "fontSize": "0.8rem"}),
    ])


def error_layout(message: str, lang: str = "en") -> html.Div:
    return html.Div([
        html.H4(page("Could not open the file", lang), style={"color": RED, "marginBottom": "8px"}),
        html.P(message, style={"color": TEXT_MUTED, "fontSize": "0.9rem", "fontFamily": "monospace"}),
    ], style={"textAlign": "center", "padding": "80px 20px"})


__all__ = ["error_layout", "page_layout", "plain_name", "sections", "verdict_text"]
