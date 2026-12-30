"""Reusable UI building blocks — dense BI-style."""
from __future__ import annotations

from dash import html

from aibom.compliance.verdict import evaluate
from aibom.messages import page, verdict_text

from .theme import (
    AMBER,
    BLUE,
    CHART_BG,
    DIM,
    GRIDLINE,
    RED,
    RISK_HEX,
    ROW_EVEN,
    ROW_ODD,
    TEAL,
    TEXT_MUTED,
    WHITE,
)

# ── primitive helpers ─────────────────────────────────────────────────────────

def pill(text: str, color: str) -> html.Span:
    return html.Span(text, style={
        "border": f"1px solid {color}", "color": color, "borderRadius": "3px", "padding": "1px 8px",
        "fontSize": "0.74rem", "fontWeight": "600", "whiteSpace": "nowrap",
    })


def level_pill(level: str, label: str, color: str) -> html.Span:
    return pill(label, color if level != "review" else BLUE)


def risk_pill(risk: str, say) -> html.Span:
    risk = risk.upper()
    return pill(say(risk), RISK_HEX[risk]) if risk in RISK_HEX else html.Span("—", style={"color": DIM})


def status_square(color: str) -> html.Span:
    return html.Span("", style={"width": "10px", "height": "10px", "backgroundColor": color, "borderRadius": "2px",
                                "marginRight": "9px", "flexShrink": "0"})


def subtitle(text: str) -> html.Div:
    return html.Div(text, style={"color": TEXT_MUTED, "fontSize": "0.85rem", "fontWeight": "600", "padding": "2px 0 7px"})


# ── table helpers ─────────────────────────────────────────────────────────────

_TH = {
    "backgroundColor": CHART_BG, "color": TEXT_MUTED,
    "fontSize": "0.76rem", "fontWeight": "700",
    "padding": "7px 12px", "textAlign": "left", "borderBottom": f"1px solid {GRIDLINE}",
    "whiteSpace": "nowrap",
}
_TD = {
    "color": WHITE, "fontSize": "0.86rem",
    "padding": "7px 12px", "borderBottom": f"1px solid {GRIDLINE}",
    "verticalAlign": "top",
}
_TD_MUTED = {**_TD, "color": TEXT_MUTED, "fontSize": "0.84rem"}


def th(*cols) -> html.Thead:
    return html.Thead(html.Tr([html.Th(c, style=_TH) for c in cols]))


def td(content, muted=False, mono=False, style=None) -> html.Td:
    base = _TD_MUTED if muted else _TD
    extra = {}
    if mono:
        extra = {"fontFamily": "monospace", "fontSize": "0.8rem"}
    return html.Td(content, style={**base, **(extra), **(style or {})})


def tr(cells: list, idx: int = 0, left_border: str | None = None) -> html.Tr:
    bg = ROW_ODD if idx % 2 else ROW_EVEN
    s  = {"backgroundColor": bg}
    if left_border:
        s["borderLeft"] = left_border
    return html.Tr(cells, style=s, className="bi-row")


def bi_table(head, rows, id: str | None = None) -> html.Div:
    kwargs = {"id": id} if id else {}
    return html.Div(
        html.Table([head, html.Tbody(rows)],
                   style={"width": "100%", "borderCollapse": "collapse"}, **kwargs),
        style={"overflowX": "auto", "borderRadius": "4px",
               "border": f"1px solid {GRIDLINE}"},
    )


# ── chart wrapper ─────────────────────────────────────────────────────────────

def chart_box(fig, height: int = 200) -> html.Div:
    from dash import dcc
    return html.Div(
        dcc.Graph(figure=fig, config={"displayModeBar": False},
                  style={"height": f"{height}px"}),
        style={"backgroundColor": CHART_BG, "borderRadius": "4px",
               "border": f"1px solid {GRIDLINE}"},
    )


# ── metrics strip ─────────────────────────────────────────────────────────────

def metrics_strip(bom: dict, lang: str, verdict: str, color: str) -> html.Div:
    s = bom.get("summary", {})
    flaws = sum(map(len, bom.get("cvesByPackage", {}).values()))
    services = {e["provider"] for e in bom.get("elements", []) if e.get("type") == "ai_service" and not e.get("testOnly")}
    chips = [("Verdict", verdict, color), ("AI services", len(services), WHITE), ("Packages", s.get("totalDependencies", 0), WHITE),
             ("Known flaws", flaws, RED if flaws else WHITE), ("Models", s.get("totalModels", 0), WHITE),
             ("Datasets", s.get("totalDatasets", 0), WHITE)]
    return html.Div([html.Div([
        html.Div(page(label, lang), style={"color": TEXT_MUTED, "fontSize": "0.78rem", "marginBottom": "4px"}),
        html.Div(str(value), style={"color": tint, "fontSize": "1.4rem", "fontWeight": "700", "lineHeight": "1.15"}),
    ]) for label, value, tint in chips if label in ("Verdict", "AI services", "Packages") or value],
        style={"display": "flex", "gap": "14px 40px", "flexWrap": "wrap", "padding": "18px 24px"})


# ── section header ────────────────────────────────────────────────────────────

def section_anchor(section_id: str, title: str) -> html.H2:
    return html.H2(title, id=f"section-{section_id}", style={
        "color": TEAL, "fontSize": "1.05rem", "fontWeight": "700", "margin": "0", "padding": "18px 24px 10px",
        "borderTop": f"1px solid {GRIDLINE}", "scrollMarginTop": "56px"})


# ── checks ────────────────────────────────────────────────────────────────────

STATUS_COLORS = {"green": TEAL, "amber": AMBER, "red": RED, "unverified": BLUE}
VERDICT_COLORS = {"ACTION REQUIRED": RED, "NEEDS ATTENTION": AMBER, "NOT VERIFIED": BLUE, "COMPLIANT": TEAL}


def compliance_table(bom: dict, lang: str) -> html.Div:
    # Green for "no models" would look like an approval of something
    kinds = {e.get("type") for e in bom.get("elements", [])}
    empty = {label for label, kind in (("Models", "ai_model"), ("Datasets", "dataset")) if kind not in kinds}
    return html.Div([html.Div([
        status_square(STATUS_COLORS[row.status]),
        html.Span(page(row.label, lang), style={"color": TEXT_MUTED, "width": "112px", "flexShrink": "0"}),
        html.Span(verdict_text(row.text, lang)),
    ], style={"display": "flex", "alignItems": "baseline", "padding": "7px 14px", "fontSize": "0.85rem"})
        for row in evaluate(bom).rows if row.label not in empty], className="card-box")


# ── empty state ───────────────────────────────────────────────────────────────

def empty_state(message: str, icon: str = "✓") -> html.Div:
    return html.Div(f"{icon} {message}" if icon != "—" else message, className="card-box", style={
        "color": TEAL if icon == "✓" else TEXT_MUTED, "fontSize": "0.9rem", "padding": "12px 14px"})
