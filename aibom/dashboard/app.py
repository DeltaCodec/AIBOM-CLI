"""Dash app factory — fixed navbar, jump-menu sidebar, single scrollable page."""
from __future__ import annotations

import json
from pathlib import Path

import dash
import dash_bootstrap_components as dbc
from dash import Input, Output, State, clientside_callback, dcc, html

from aibom.report import LANGUAGES

from .layouts import error_layout, page_layout, sections
from .theme import (
    BACKGROUND,
    BORDER,
    SIDEBAR_BG,
    SURFACE,
    TEAL,
    TEXT_MUTED,
    WHITE,
)

_SIDEBAR_STYLE = {
    "position": "fixed",
    "top":      "56px",
    "left":     "0",
    "width":    "180px",
    "height":   "calc(100vh - 56px)",
    "backgroundColor": SIDEBAR_BG,
    "borderRight": f"1px solid {BORDER}",
    "padding": "16px 0",
    "overflowY": "auto",
    "zIndex": "100",
}

_CONTENT_STYLE = {
    "marginLeft": "180px",
    "marginTop":  "56px",
    "backgroundColor": BACKGROUND,
    "minHeight":  "calc(100vh - 56px)",
}

_LINK_BASE = {
    "display": "block",
    "padding": "0.65rem 1.25rem",
    "color": TEXT_MUTED,
    "textDecoration": "none",
    "fontSize": "0.85rem",
    "fontWeight": "500",
    "borderLeft": "3px solid transparent",
    "cursor": "pointer",
}


def _menu(bom: dict, lang: str) -> list:
    return [html.A(name, href=f"#section-{key}", id=f"jump-{key}", style=_LINK_BASE) for key, name in sections(bom, lang)]


def _language_buttons(lang: str) -> html.Div:
    return html.Div([html.Button(name, id=f"_lang-{key}", title=title, className=_lang_class(key, lang), n_clicks=0) for key, name, title in (
        ("pt", "PT", "Português"), ("en", "EN", "English"))], style={"display": "flex", "gap": "6px"})


def _lang_class(key: str, lang: str) -> str:
    return "lang on" if key == lang else "lang"


def _title(bom: dict) -> str:
    """"clinic-chat" of "AI-BOM: clinic-chat v0.0.0"."""
    return bom.get("name", "").removeprefix("AI-BOM: ").removesuffix(" v0.0.0")


# ── scroll spy (clientside) ───────────────────────────────────────────────────

_SECTION_IDS   = str(["overview", "packages", "models", "datasets", "privacy"])
_SCROLL_SPY_JS = f"""
function(_n) {{
    var sectionIds = {_SECTION_IDS};
    var teal = '{TEAL}';
    var muted = '{TEXT_MUTED}';

    function update() {{
        var active = sectionIds[0];
        for (var i = 0; i < sectionIds.length; i++) {{
            var el = document.getElementById('section-' + sectionIds[i]);
            if (!el) continue;
            if (el.getBoundingClientRect().top <= 90) active = sectionIds[i];
        }}
        for (var j = 0; j < sectionIds.length; j++) {{
            var link = document.getElementById('jump-' + sectionIds[j]);
            if (!link) continue;
            if (sectionIds[j] === active) {{
                link.style.color = teal;
                link.style.fontWeight = '600';
                link.style.borderLeft = '3px solid ' + teal;
                link.style.backgroundColor = '#2a2a2a';
            }} else {{
                link.style.color = muted;
                link.style.fontWeight = '500';
                link.style.borderLeft = '3px solid transparent';
                link.style.backgroundColor = 'transparent';
            }}
        }}
    }}

    if (window._aibomScrollSpy) window.removeEventListener('scroll', window._aibomScrollSpy);
    window._aibomScrollSpy = update;
    window.addEventListener('scroll', update, {{ passive: true }});
    update();
    return window.dash_clientside.no_update;
}}
"""


# ── app factory ───────────────────────────────────────────────────────────────

def create_app(bom_file: str, lang: str = "en") -> dash.Dash:
    bom_path = Path(bom_file).resolve()

    def _read_bom() -> tuple[dict | None, str | None]:
        try:
            return json.loads(bom_path.read_text(encoding="utf-8")), None
        except json.JSONDecodeError as exc:
            return None, f"Invalid JSON in {bom_path}: {exc}"
        except OSError as exc:
            return None, str(exc)

    bom, _err = _read_bom()

    app = dash.Dash(
        __name__,
        external_stylesheets=[dbc.themes.DARKLY],
        title="veribom",
        suppress_callback_exceptions=True,
        update_title=None,
    )

    if bom is None:
        app.layout = html.Div(
            error_layout(_err, lang),
            style={"backgroundColor": BACKGROUND, "minHeight": "100vh"},
        )
        return app

    app.index_string = app.index_string.replace(
        "</head>",
        f"""<style>
body {{ background-color: {BACKGROUND}; }}
tr.bi-row:hover td {{ background-color: rgba(255,255,255,0.03) !important; }}
::-webkit-scrollbar {{ width: 6px; height: 6px; }}
::-webkit-scrollbar-track {{ background: {BACKGROUND}; }}
::-webkit-scrollbar-thumb {{ background: #333; border-radius: 3px; }}
#sidebar a:hover {{ color: {TEAL} !important; background-color: #242424; }}
html {{ scroll-behavior: smooth; }}
.card-box {{ background-color: {SURFACE}; border: 1px solid {BORDER}; border-radius: 4px; }}
.lang {{ background: none; border: 1px solid {BORDER}; border-radius: 3px; color: {TEXT_MUTED}; font-size: 0.8rem; padding: 2px 9px; }}
.lang.on {{ color: {TEAL}; border-color: {TEAL}; }}
.lang:hover {{ color: {WHITE}; border-color: {TEXT_MUTED}; }}
@media (max-width: 800px) {{ #sidebar {{ display: none; }} #page-content {{ margin-left: 0 !important; }} }}
</style></head>""",
    )

    app.layout = html.Div([
        # fires once to wire scroll spy, then every 3 s to check for file changes
        dcc.Interval(id="_scroll-init", interval=400, max_intervals=1),
        dcc.Interval(id="_file-poll",   interval=3000, max_intervals=-1),
        dcc.Store(id="_last-mtime", data={"mtime": bom_path.stat().st_mtime, "path": str(bom_path)}),
        dcc.Store(id="_lang", data=lang),
        html.Div([
            html.Span("veribom", style={"color": TEAL, "fontWeight": "800", "fontSize": "1.15rem"}),
            html.Span(_title(bom), id="_title", style={
                "color": WHITE, "marginLeft": "18px", "flex": "1", "overflow": "hidden", "textOverflow": "ellipsis", "whiteSpace": "nowrap"}),
            _language_buttons(lang),
        ], style={
            "backgroundColor": SIDEBAR_BG, "borderBottom": f"1px solid {BORDER}", "position": "fixed", "top": "0", "width": "100%",
            "zIndex": "200", "height": "56px", "display": "flex", "alignItems": "center", "padding": "0 20px"}),
        html.Div(_menu(bom, lang), style=_SIDEBAR_STYLE, id="sidebar"),
        html.Div(page_layout(bom, lang), style=_CONTENT_STYLE, id="page-content"),
    ], style={"backgroundColor": BACKGROUND})

    # ── scroll spy ────────────────────────────────────────────────────────────
    clientside_callback(
        _SCROLL_SPY_JS,
        Output("_scroll-init", "disabled"),
        Input("_scroll-init", "n_intervals"),
        prevent_initial_call=False,
    )

    _POINTER = Path.home() / ".aibom_last_scan"
    # Pointer file is user-writable; only follow it to paths under the directory
    # the dashboard was originally launched against, to prevent path traversal.
    _ALLOWED_ROOT = bom_path.parent.resolve()

    def _is_within_allowed_root(candidate: Path) -> bool:
        try:
            return candidate.resolve().is_relative_to(_ALLOWED_ROOT)
        except (OSError, ValueError):
            return False

    # ── new scan or other language ────────────────────────────────────────────
    @app.callback(
        Output("page-content", "children"),
        Output("sidebar", "children"),
        Output("_title", "children"),
        Output("_last-mtime", "data"),
        Output("_lang", "data"),
        *(Output(f"_lang-{key}", "className") for key in LANGUAGES),
        Input("_file-poll", "n_intervals"),
        *(Input(f"_lang-{key}", "n_clicks") for key in LANGUAGES),
        State("_last-mtime", "data"),
        State("_lang", "data"),
        prevent_initial_call=True,
    )
    def _refresh(*args):
        last_state, shown = args[-2:]
        asked = str(dash.ctx.triggered_id or "").removeprefix("_lang-")
        language = asked if asked in LANGUAGES else shown if shown in LANGUAGES else "en"
        classes = [_lang_class(key, language) for key in LANGUAGES]
        last_path = last_state.get("path", str(bom_path))
        # The state comes back from the browser: it chooses only among files of the launch folder
        current_path = last_path if _is_within_allowed_root(Path(last_path)) else str(bom_path)
        # follow the pointer to the newest scan file (constrained to the launch dir)
        if _POINTER.exists():
            pointed = _POINTER.read_text(encoding="utf-8").strip()
            if pointed and Path(pointed).exists() and _is_within_allowed_root(Path(pointed)):
                current_path = str(Path(pointed))
        try:
            mtime = Path(current_path).stat().st_mtime
            if (current_path, mtime, language) == (last_path, last_state.get("mtime", 0), shown):
                raise dash.exceptions.PreventUpdate
            new_bom = json.loads(Path(current_path).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return error_layout(str(exc), language), dash.no_update, dash.no_update, last_state, language, *classes
        return (page_layout(new_bom, language), _menu(new_bom, language), _title(new_bom),
                {"path": current_path, "mtime": mtime}, language, *classes)

    return app
