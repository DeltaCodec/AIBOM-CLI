"""Charts of the dashboard."""
from __future__ import annotations

import plotly.graph_objects as go

from aibom.messages import page

from .theme import AXIS_STYLE, CHART_BG, CHART_STYLE, SEV_HEX, WHITE

_ORDER = ("CRITICAL", "HIGH", "MODERATE", "MEDIUM", "LOW", "UNKNOWN")
_TOP = 10


def count_by_package(bom: dict) -> dict[tuple[str, str], int]:
    """{(name, version): known flaws}: two versions of a package are two packages."""
    out = {}
    for key, flaws in bom.get("cvesByPackage", {}).items():
        name, _, version = key.partition("==")
        if flaws:
            out[(name, version)] = len(flaws)
    return out


def _severity(flaw: dict) -> str:
    s = str(flaw.get("severity") or "UNKNOWN").upper()
    return s if s in _ORDER else "UNKNOWN"


def cve_donut(bom: dict, lang: str) -> go.Figure:
    counts: dict[str, int] = {}
    for flaws in bom.get("cvesByPackage", {}).values():
        for f in flaws:
            counts[_severity(f)] = counts.get(_severity(f), 0) + 1
    shown = [s for s in _ORDER if counts.get(s)]
    fig = go.Figure(go.Pie(
        labels=[page(s, lang) for s in shown], values=[counts[s] for s in shown], sort=False, direction="clockwise",
        marker=dict(colors=[SEV_HEX[s] for s in shown], line=dict(color=CHART_BG, width=2)),
        hole=0.62, textinfo="value", textfont=dict(size=13, color="#fff"), hovertemplate="%{label}: %{value}<extra></extra>"))
    fig.add_annotation(text=f"<b>{sum(counts.values())}</b>", x=0.5, y=0.5, xref="paper", yref="paper", showarrow=False,
                       font=dict(size=24, color=WHITE))
    fig.update_layout(**{**CHART_STYLE, "margin": dict(t=14, b=14, l=10, r=10), "showlegend": True},
                      legend=dict(font=dict(size=12, color=WHITE), y=0.5, x=1))
    return fig


def flaws_bar(bom: dict, lang: str) -> tuple[go.Figure, int]:
    """The packages with the most flaws, split by severity, and the height that it needs."""
    counts = sorted(count_by_package(bom).items(), key=lambda x: (-x[1], x[0]))[:_TOP]
    names = [f"{name.removeprefix('npm:')} {version}" for (name, version), _ in counts]
    names = [n if len(n) <= 34 else n[:33] + "…" for n in names]
    flaws_of = {(k.partition("==")[0], k.partition("==")[2]): v for k, v in bom.get("cvesByPackage", {}).items()}
    by = [flaws_of[k] for k, _ in counts]
    fig = go.Figure()
    for s in _ORDER:
        values = [sum(_severity(f) == s for f in flaws) for flaws in by]
        if any(values):
            fig.add_trace(go.Bar(y=names, x=values, orientation="h", name=page(s, lang), marker=dict(color=SEV_HEX[s]),
                                 text=[v or "" for v in values], textposition="inside", insidetextanchor="middle",
                                 textangle=0, textfont=dict(color="#fff", size=11), hovertemplate="%{y}: %{x}<extra>" + page(s, lang) + "</extra>"))
    height = max(150, 28 * len(names) + 30)
    fig.update_layout(**{**CHART_STYLE, "margin": dict(t=12, b=12, l=10, r=16)}, barmode="stack", bargap=0.3,
                      xaxis=dict(visible=False), yaxis={**AXIS_STYLE, "autorange": "reversed", "automargin": True,
                                                       "tickfont": dict(size=12, color=WHITE), "showgrid": False})
    return fig, height
