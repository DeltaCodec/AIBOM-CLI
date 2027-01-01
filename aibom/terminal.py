"""What veribom shows in a terminal: the krill, the steps of a scan, and its result on one screen."""
import os
import re
import time
from pathlib import Path, PurePosixPath

from rich import box
from rich.console import Console, Group
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from aibom import __version__, pieces
from aibom.compliance.priorities import ACT, MAX_ACTIONS, REVIEW, SOON
from aibom.panel import SAFE_COMMAND, sentence
from aibom.report import ai_use, contents, describe, gaps, text

PINK, MARK = "#ff8fa0", "bold #131313 on #ffe14d"
COMMAND = "bold #e5b800"        # readable on a dark and on a light background
LEVEL_COLOR = {ACT: "#e06c6c", SOON: "#f0c070", REVIEW: "#f0c070"}
GOOD, UNKNOWN = "#7dd3b0", "#78b4f0"

# Two pixels per character, one above the other. The eyes are holes
_KRILL = ("b...b......", ".b...b.....", ".bbbbbbb...", ".bkbbkbbb..", ".bkbbkbbbb.", ".bbbbbbbbb.", "..b.b.b.bbb", "..........b")
_POSES = {
    "calm": {},
    "right": {3: ".bbkbbkbb..", 4: ".bbkbbkbbb."},
    "blink": {3: ".bbbbbbbb.."},
}
_READING = ("calm",) * 6 + ("right",) * 6 + ("blink",)
# With no tool, it is the line to write in the file that lists the packages
_INSTALL = re.compile(r"^(?:(npm install|yarn add|pnpm add|uv add|poetry add|pdm add|pipenv install) )?([^\s:]+)$")


def krill(pose: str = "calm", step: int = 0) -> Text:
    rows = [_POSES[pose].get(i, r) for i, r in enumerate(_KRILL)]
    if step % 2:
        rows[6] = ".b.b.b..bbb"
    lines = ("".join({(1, 1): "█", (1, 0): "▀", (0, 1): "▄", (0, 0): " "}[a == "b", b == "b"] for a, b in zip(up, down))
             for up, down in zip(rows[::2], rows[1::2]))
    return Text("\n".join(lines), style=PINK, no_wrap=True)


def has_krill(console: Console) -> bool:
    """Only for a person looking at a terminal that can draw it."""
    return (console.is_terminal and not console.is_dumb_terminal and not console.legacy_windows and not console.no_color
            and console.color_system is not None and console.encoding.startswith("utf") and console.width >= 60
            and not os.environ.get("CI"))


def _beside(drawing: Text | None, *lines) -> Table:
    grid = Table.grid(padding=(0, 3, 0, 0))
    if drawing:
        grid.add_column(no_wrap=True, width=11)
    grid.add_column()
    body = Table.grid()
    for line in lines:
        body.add_row(line)
    grid.add_row(*([drawing] if drawing else []), body)
    return grid


# ── during the scan ───────────────────────────────────────────────────────────

_STEPS = {
    "libraries": ("Lendo as bibliotecas", "Reading the packages"),
    "models": ("Procurando modelos e datasets", "Looking for models and datasets"),
    "licenses": ("Conferindo as licenças", "Checking the licenses"),
    "data": ("Seguindo os dados até as IAs", "Following the data to the AIs"),
    "review": ("Enviando o código que usa IA para {}", "Sending the code that uses AI to {}"),
    "flaws": ("Consultando falhas conhecidas", "Looking up known flaws"),
    "result": ("Juntando o resultado", "Putting the result together"),
}


class Steps:
    """The step a scan is at. It leaves nothing behind, and prints nothing when nobody is looking."""
    listener = None             # who else wants to know: the full-screen program

    def __init__(self, console: Console, name: str, lang: str, quiet: bool = False):
        self._name, self._pt, self._began = name, lang == "pt", time.monotonic()
        self._krill, self._step, self._done, self._console, self._lang = has_krill(console), "", [], console, lang
        self._live = Live(console=console, get_renderable=self._draw, refresh_per_second=6, transient=True)
        self._on = console.is_terminal and not quiet

    def now(self, step: str, detail: str = "") -> None:
        if self._step:
            self._done.append(self._step)
        self._step = _STEPS[step][not self._pt].format(detail)
        if Steps.listener:
            Steps.listener(self._step)

    def start(self) -> None:
        if self._on:
            self._live.start()

    def stop(self) -> None:
        if self._on:
            self._live.stop()

    def __enter__(self) -> "Steps":
        self.start()
        return self

    def __exit__(self, *_) -> None:
        self.stop()

    def _draw(self) -> Group:
        seconds = time.monotonic() - self._began
        frame = int(seconds * 6)
        top = _opening(self._console, self._name, self._lang, Text(f"{seconds:.0f}s", style="dim"),
                       krill(_READING[frame % len(_READING)], frame // 2) if self._krill else None)
        return Group("", top, "", *(Text.assemble(("● ", GOOD), (d, "dim")) for d in self._done),
                     Text.assemble(("● " if frame // 3 % 2 else "○ ", PINK), (self._step + "." * (frame // 2 % 4), "bold")))


# ── the result ────────────────────────────────────────────────────────────────

def print_report(console: Console, bom: dict, verdict: str, color: str, name: str, lang: str, file: str, path: str) -> None:
    """One screen: what was checked, what each check found, and the next thing to do."""
    pt = lang == "pt"
    console.print()
    console.print(_opening(console, name, lang, Text(text(verdict, lang), style=f"bold {color}"), sent=bool(bom.get("aiReview"))))
    console.print()
    for title, level, found in _checks(bom, lang):
        console.print(Text.assemble(("● ", level), (title, "bold")))
        for i, line in enumerate(found):
            row = Table.grid(padding=(0, 1, 0, 0))
            row.add_row(Text("  └" if i == 0 else "   ", style="dim"), line)
            console.print(row)
        console.print()

    todo = _to_do(bom.get("firstActions", []), lang)
    project = "" if Path(path).resolve() == Path.cwd() else f' --project "{path}"'
    if todo:
        level, title, notes, commands = todo[0]
        console.print(Panel(Group(
            Text.assemble(("Próximo passo  " if pt else "Next step  ", "bold"), title, "  ", (text(level, lang), LEVEL_COLOR[level])),
            *(Text(n, style="dim") for n in notes)), box=box.ROUNDED, border_style="dim", width=_width(console), padding=(0, 1)))
        for command in commands:       # outside the box and never cut in lines: it is there to be copied
            console.print(Text(f"  {command}", style=COMMAND), soft_wrap=True)
        console.print()
    more = len(todo) - 1
    rest = "" if more < 1 else ("As outras pendências: " if pt else "The rest to do: ") if len(bom["firstActions"]) >= MAX_ACTIONS else (f"Mais {more} {'pendência' if more == 1 else 'pendências'}: " if pt else f"{more} more to do: ")
    console.print(Text.assemble((rest or ("Para ver tudo: " if pt else "To see everything: "), "dim"), (f"veribom dashboard{project}", COMMAND)), soft_wrap=True)
    console.print(Text(f"{'Lista completa' if pt else 'Full list'}: {file}", style="dim"), soft_wrap=True)


def _width(console: Console) -> int:
    return min(console.width, 84)


def _opening(console: Console, name: str, lang: str, status: Text, drawing: Text | None = None, sent: bool = False) -> Panel:
    drawing = drawing or (krill() if has_krill(console) else None)
    kept = "" if sent else "O código não sai da sua máquina" if lang == "pt" else "Your code does not leave this computer"
    lines = [Text.assemble(("veribom ", "bold"), (__version__, "dim")), Text(name), status, Text(kept, style="dim")]
    return Panel(_beside(drawing, *lines), box=box.ROUNDED, border_style=PINK if console.color_system else "", width=_width(console), padding=(1, 2))


def _checks(bom: dict, lang: str) -> list[tuple[str, str, list[Text]]]:
    """(what was checked, color, what was found)."""
    pt = lang == "pt"
    headline, also, state = sentence(bom, "projeto" if pt else "The project", lang)
    said = Text()
    for words, marked in headline:
        said.append(words, MARK if marked else "")
    # From the whole result: the list of first actions is cut, and what it leaves out is not fine
    priorities = {c.get("priority") for cves in bom.get("cvesByPackage", {}).values() for c in cves}
    upgrades = next((LEVEL_COLOR[x] for x in (ACT, SOON, REVIEW) if x in priorities), GOOD)
    findings = (bom.get("lgpd") or {}).get("findings", [])
    lgpd = LEVEL_COLOR[ACT] if any(f["status"] == "contradiction" for f in findings) else GOOD if bom.get("lgpd") and not findings else LEVEL_COLOR[SOON]
    bad = any(e.get("tamperDetected") or (e.get("inspection") or {}).get("pickleSafe") == "unsafe" for e in bom.get("elements", []))
    found = dict(contents(bom, lang))
    out = [("Segui os dados" if pt else "Followed the data", {"sends": LEVEL_COLOR[SOON], "unknown": UNKNOWN}.get(state, GOOD),
            [said, *([Text("".join(words for words, _ in also).strip(), style="dim")] if also else []),
             *(Text(line, style="dim") for line in (ai_use(bom, lang) if bom.get("aiReview") else []))])]     # said by the language model
    if value := found.get(text("models", lang)):
        out.append(("Procurei os modelos de IA" if pt else "Looked for AI models", LEVEL_COLOR[ACT] if bad else GOOD, [Text(value), *([Text(f"{text('calls', lang)}: {found[text('calls', lang)]}", style="dim")] if text("calls", lang) in found else [])]))
    if found_pieces := pieces.lines(bom, lang):
        out.append(("Procurei servidores MCP e programas de modelos" if pt else "Looked for MCP servers and programs that run models", GOOD, [Text(f"{label}: {value}") for label, value in found_pieces]))
    packages = sum(e.get("SPDXID", "").startswith("SPDXRef-Dep-") for e in bom.get("elements", []))
    unread = sum(bom.get("summary", {}).get("cveNotChecked", {}).values())
    if text("flaws", lang) in found:
        lines = [Text(f"{'Falhas' if pt else 'Flaws'}: {found[text('flaws', lang)]}")]
    elif unread and unread < packages:
        lines = [Text(f"Nenhuma falha nas {packages - unread} que deu para consultar" if pt else f"No flaw in the {packages - unread} that could be looked up")]
    else:
        lines = [] if unread else [Text("Nenhuma falha conhecida" if pt else "No known flaw")]
    if value := found.get(text("licenses", lang)):
        lines.append(Text(f"{text('licenses', lang)}: {value}", style="dim"))
    out.append((f"{'Conferi as bibliotecas' if pt else 'Checked the packages'}: {found[text('libraries', lang)]}", upgrades if lines else UNKNOWN,
                lines or [Text("Falhas não consultadas" if pt else "Flaws not looked up")]))
    personal, declared = found.get(text("personal", lang)), found.get(text("lgpd", lang))
    if personal or declared:
        out.append(("Conferi a LGPD" if pt else "Checked the LGPD", lgpd,
                    [Text(_capital(x), style=style) for x, style in ((declared, ""), (personal, "dim")) if x]))
    if missing := gaps(bom, lang):
        out.append(("Não deu para verificar" if pt else "Could not be checked", UNKNOWN, [Text(_capital(m)) for m in missing]))
    return out


def _to_do(actions: list[dict], lang: str) -> list[tuple[str, str, list[str], list[str]]]:
    """(level, title, notes, commands) of each thing to do. The upgrades that one command solves are one thing."""
    pt = lang == "pt"
    out: list = []
    together: dict[tuple, list[dict]] = {}
    for a in actions:
        command = a.get("command") or ""
        match = _INSTALL.match(command) if SAFE_COMMAND.fullmatch(command) else None
        if a["kind"] == "upgrade" and a["direct"] and a["to"] and match:
            where = a["files"][0] if a["files"] else "."
            key = (a["level"], match[1], str(PurePosixPath(where).parent) if match[1] else where)
            if key in together:
                together[key].append(a)
                continue
            together[key] = [a]
            out.append(key)
        else:
            out.append(a)
    done = []
    for item in out:
        if isinstance(item, dict):
            words = describe(item, lang)
            command = item.get("command") or ""
            # The names come from the scanned project: only a plain command is offered to be copied
            safe = bool(SAFE_COMMAND.fullmatch(command))
            how = [x for x in words.how.removeprefix(command).strip().splitlines() if x]
            why = _flaws([item], pt) if item["kind"] == "upgrade" else words.why
            # A name of a package or of a file is written as it is
            why = why if item["kind"] in ("indirect", "personal_in_git") else _capital(why)
            done.append((item["level"], words.title, [why, *map(_capital, how)], [command] if safe else []))
            continue
        group = together[item]
        names = [a["package"] for a in group]
        title = describe(group[0], lang).title if len(group) == 1 else ("Atualize " if pt else "Upgrade ") + (
            " e " if pt else " and ").join([", ".join(names[:-1]), names[-1]])
        notes = [_flaws(group, pt)]
        if big := [a["package"] for a in group if a["bigJump"]]:
            notes.append((f"Salto grande de versão em {', '.join(big)}: teste antes, o código pode precisar mudar" if pt else
                          f"A big version jump in {', '.join(big)}: test it first, the code may need changes"))
        if left := [a["package"] for a in group if a.get("left")]:
            notes.append(f"Ainda há falha grave sem correção em {', '.join(left)}" if pt else
                         f"Some serious flaws in {', '.join(left)} have no fix yet")
        if item[2] != ".":
            notes.append(f"Em {item[2]}" if pt else f"In {item[2]}")
        packages = [_INSTALL.match(a["command"])[2] for a in group]
        done.append((item[0], title, notes, [f"{item[1]} {' '.join(packages)}"] if item[1] else packages))
    return done


def _capital(line: str) -> str:
    return line[:1].upper() + line[1:]


def _flaws(group: list[dict], pt: bool) -> str:
    n, critical = sum(a["flaws"] for a in group), sum(a["critical"] for a in group)
    out = f"{n} {('falha grave' if n == 1 else 'falhas graves') if pt else ('serious flaw' if n == 1 else 'serious flaws')}"
    if critical:
        out += f", {critical} {('crítica' if critical == 1 else 'críticas') if pt else 'critical'}"
    if any(a["exploited"] for a in group):
        out += ". JÁ USADA EM ATAQUES REAIS" if pt else ". ALREADY USED IN REAL ATTACKS"
    return out
