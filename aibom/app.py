"""veribom as a program of its own: it takes the whole terminal, and everything is chosen with the arrows.

It runs the same `scan` as the command line, and keeps the results in ~/.veribom, outside the scanned project."""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
import sys
import threading
import time
import webbrowser
from collections.abc import Callable
from datetime import datetime
from pathlib import Path

from rich.console import Group
from rich.table import Table
from rich.text import Text
from textual.app import App, ComposeResult
from textual.containers import VerticalScroll
from textual.screen import Screen
from textual.widgets import Input, OptionList, Static
from textual.widgets.option_list import Option

from aibom import __version__, answers, updates
from aibom.compliance.verdict import evaluate
from aibom.panel import build, render
from aibom.report import advisory, default_language, flaws_by_package, text
from aibom.safe import plain, program, write
from aibom.terminal import (
    _READING,
    COMMAND,
    GOOD,
    LEVEL_COLOR,
    PINK,
    UNKNOWN,
    Steps,
    _checks,
    _to_do,
    krill,
)

_T = {
    "scan": ("Escanear esta pasta", "Scan this folder"), "folder": ("Escolher outra pasta", "Choose another folder"), "choose": ("Escolher a pasta do projeto", "Choose the folder of the project"),
    "open": ("Abrir {}", "Open {}"), "lang": ("English", "Português"), "quit": ("Sair", "Quit"), "back": ("Voltar", "Back"),
    "todo": ("Ver o que corrigir", "See what to fix"), "ai": ("Ver a IA do projeto", "See the AI of the project"), "page": ("Abrir o painel no navegador", "Open the dashboard in the browser"),
    "save": ("Salvar o AI-BOM na pasta do projeto", "Save the AI-BOM in the folder of the project"), "again": ("Escanear de novo", "Scan again"),
    "flaws": ("Ver as falhas ({})", "See the flaws ({})"), "flawsof": ("Falhas conhecidas", "Known flaws"), "fixed_in": ("Corrigida na versão {}", "Fixed in version {}"), "nofix": ("Sem correção conhecida", "No known fix"),
    "attacked": ("JÁ USADA EM ATAQUES REAIS", "ALREADY USED IN REAL ATTACKS"), "more": ("e mais {}", "and {} more"), "nosum": ("Sem resumo", "No summary"),
    "hintpkg": ("↑↓ escolher   Enter ver cada falha   Esc voltar   Ctrl+Q sair", "↑↓ choose   Enter see each flaw   Esc back   Ctrl+Q quit"),
    "hintcve": ("↑↓ escolher   Enter abrir o aviso no navegador   PgUp PgDn rolar   Esc voltar", "↑↓ choose   Enter open the advisory in the browser   PgUp PgDn scroll   Esc back"),
    "what": ("O que você quer fazer?", "What do you want to do?"), "fix": ("O que corrigir", "What to fix"), "inside": ("A IA do projeto", "The AI of the project"),
    "hintcopy": ("↑↓ escolher   Enter copiar o comando   Esc voltar   Ctrl+Q sair", "↑↓ choose   Enter copy the command   Esc back   Ctrl+Q quit"),
    "hintread": ("↑↓ rolar   Enter ou Esc voltar   Ctrl+Q sair", "↑↓ scroll   Enter or Esc back   Ctrl+Q quit"),
    "hintres": ("↑↓ escolher   Enter confirmar   PgUp PgDn rolar   Esc voltar   Ctrl+Q sair", "↑↓ choose   Enter confirm   PgUp PgDn scroll   Esc back   Ctrl+Q quit"),
    "hint": ("↑↓ escolher   Enter confirmar   Esc voltar   Ctrl+Q sair", "↑↓ choose   Enter confirm   Esc back   Ctrl+Q quit"),
    "trained": ("Com o que foram treinados", "What they were trained on"), "tree": ("A linha de origem de cada modelo está no painel", "The line of each model is in the dashboard"),
    "newer": ("Saiu a versão {}", "Version {} is out"), "update": ("Atualizar para a versão {}", "Update to version {}"),
    "wait": ("Ctrl+Q sair", "Ctrl+Q quit"), "kept": ("O código não sai da sua máquina", "Your code does not leave this computer"),
    "here": ("Escanear {}", "Scan {}"), "type": ("Digitar ou colar um caminho", "Type or paste a path"), "path": ("Cole aqui a pasta do projeto e aperte Enter", "Paste the folder of the project here and press Enter"),
    "nofolder": ("Não achei essa pasta", "That folder was not found"), "which": ("Qual projeto?", "Which project?"), "copy": ("Copiar o comando", "Copy the command"), "copied": ("Copiado", "Copied"),
    "ask": ("Responder sobre as chamadas de IA ({})", "Answer about the calls to AI ({})"), "asking": ("Chamada {} de {} sem modelo", "Call {} of {} with no model"), "whichmodel": ("Que modelo esta chamada recebe?", "Which model does this call receive?"),
    "comes": ("O nome pode vir de {}, fora do código", "The name may come from {}, outside the code"), "typemodel": ("Digitar o nome do modelo", "Type the name of the model"), "modelname": ("Nome do modelo, e Enter", "Name of the model, and Enter"),
    "varies": ("Muda: quem usa escolhe, ou é definido fora do código", "It changes: whoever uses it chooses, or it is set outside the code"), "notai": ("Não é uma chamada de IA", "It is not a call to an AI"), "skip": ("Pular", "Skip"),
    "says": ("O Claude sugere: {}", "Claude suggests: {}"), "accept": ("Aceitar: {}", "Accept: {}"), "kepthere": ("Respostas salvas em {}", "Answers saved in {}"), "badname": ("Isso não parece o nome de um modelo", "That does not look like the name of a model"),
    "saved": ("Salvo em {}", "Saved in {}"), "opened": ("Painel aberto no navegador", "Dashboard opened in the browser"), "failed": ("O scan parou com um erro", "The scan stopped with an error"),
    "unread": ("Não consegui abrir esse resultado", "That result could not be opened"), "nosave": ("Não consegui salvar em {}", "Could not save in {}"),
    "nothing": ("Nada a corrigir nos pontos verificados", "Nothing to fix in the points checked"), "models": ("Modelos", "Models"), "gets": ("Recebe", "Receives"),
    "unseen": ("o código não mostra", "the code does not show"), "fixed": ("só texto fixo", "only fixed text"), "noai": ("Nenhuma IA encontrada", "No AI was found"), "other": ("Modelos sem empresa identificada", "Models with no company identified"),
    "options": ("{} opções para escolher", "{} options to choose from"), "nomodel": ("o código não diz qual", "the code does not say which"),
}
_KINDS = {"typed": ("o que digitam", "what people type"), "message": ("mensagens", "messages"), "file": ("arquivos", "files"), "voice": ("voz", "voice"), "page": ("página aberta", "open page")}


def home() -> Path:
    return Path.home() / ".veribom"


class Store:
    """The language and the last results, in ~/.veribom. Without them the program still works."""

    def __init__(self) -> None:
        try:
            self.data = json.loads((home() / "app.json").read_text(encoding="utf-8"))
            assert isinstance(self.data, dict)
        except (OSError, ValueError, AssertionError):
            self.data = {}

    def save(self, **more) -> None:
        self.data |= more
        try:
            home().mkdir(parents=True, exist_ok=True)
            (home() / "app.json").write_text(json.dumps(self.data, ensure_ascii=False), encoding="utf-8")
        except OSError:
            pass

    @property
    def recent(self) -> list[dict]:
        found = self.data.get("recent")
        return [r for r in found if isinstance(r, dict) and Path(str(r.get("file"))).is_file()] if isinstance(found, list) else []


def result_file(project: Path) -> Path:
    return home() / "results" / f"{project.name or 'project'}-{hashlib.sha256(str(project).encode()).hexdigest()[:8]}.json"


def is_a_project(folder: Path) -> bool:
    """The folder where a terminal opens by itself is not one: scanning it would read everything the person has."""
    system = Path(sys.executable).anchor
    return folder != Path.home() and folder != Path(folder.anchor) and "system32" not in str(folder).lower() and str(folder) != system


def _under(line: Text, first: bool) -> Table:
    """A line below its title. If it is long, the rest of it stays under its beginning."""
    row = Table.grid(padding=(0, 1, 0, 0))
    row.add_row(Text("  └" if first else "   ", style="dim"), line)
    return row


class Menu(OptionList):
    """Options numbered as they are shown. The number chooses too."""

    def fill(self, items: list[tuple[str, str]]) -> None:
        self.clear_options()
        for i, (key, label) in enumerate(items, 1):
            self.add_option(Option(Text.assemble((f"{i}. ", "dim"), label), id=f"{i}|{key}"))
        self.highlighted = 0

    # The pages keys, and the arrows when there is nothing to choose, move what is being read
    def action_page_up(self) -> None:
        self.screen.query_one("#read").scroll_page_up()

    def action_page_down(self) -> None:
        self.screen.query_one("#read").scroll_page_down()

    def action_cursor_up(self) -> None:
        super().action_cursor_up() if self.option_count > 1 else self.screen.query_one("#read").scroll_up()

    def action_cursor_down(self) -> None:
        super().action_cursor_down() if self.option_count > 1 else self.screen.query_one("#read").scroll_down()

    def on_key(self, event) -> None:
        if event.character and event.character.isdigit() and 0 < int(event.character) <= self.option_count:
            self.highlighted = int(event.character) - 1
            self.action_select()
            event.stop()


class Page(Screen):
    """What there is to read above, what can be chosen below."""
    BINDINGS = [("escape", "back", ""), ("ctrl+q", "app.quit", "")]
    HINT = "hint"

    def compose(self) -> ComposeResult:
        with VerticalScroll(id="read", can_focus=False):
            yield Static(id="top")
            yield Static(id="body")
        yield Menu(id="menu")
        yield Static(id="hint")

    def on_mount(self) -> None:
        self.draw()
        self.query_one(Menu).focus()

    def draw(self) -> None:
        self.query_one("#top", Static).update(self.top())
        self.query_one("#body", Static).update(self.body())
        self.query_one("#hint", Static).update(Text(self.app.t(self.HINT)))
        self.query_one(Menu).fill(self.items())

    def top(self, status: Text | None = None, name: str = "", pose: str = "calm", step: int = 0) -> Group:
        from aibom.terminal import _beside
        return _beside(krill(pose, step), Text.assemble(("veribom ", "bold"), (__version__, "dim")), Text(name or str(Path.cwd())), status or Text(self.app.t("kept"), style="dim"))

    def body(self):
        return ""

    def items(self) -> list[tuple[str, str]]:
        return []

    def chosen(self, key: str) -> None:
        pass

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        key = str(event.option.id).partition("|")[2]
        if key == "back":
            self.action_back()
        else:
            self.chosen(key)

    def action_back(self) -> None:
        self.app.pop_screen() if len(self.app.screen_stack) > 2 else self.app.exit()

    def on_resize(self) -> None:
        self.set_class(self.app.size.height < 36, "low")


class Home(Page):
    def body(self):
        return Text(self.app.t("what"), style="bold")

    def items(self):
        t, here = self.app.t, Path.cwd()
        first = [("scan", t("scan")), ("folder", t("folder"))] if is_a_project(here) else [("folder", t("choose"))]
        opened = [(f"open:{i}", Text.assemble(t("open", str(r.get("name"))), (f"  {str(r.get('when'))}", "dim"))) for i, r in enumerate(self.app.store.recent[:4])]
        return [*first, *opened, ("lang", t("lang")), ("quit", t("quit")),
                *([("update", t("update", self.app.newer))] if self.app.newer else [])]      # last, so that the other numbers stay

    def top(self, **_):
        return super().top(Text(self.app.t("newer", self.app.newer), style=COMMAND) if self.app.newer else None)

    def chosen(self, key):
        if key == "scan":
            self.app.push_screen(Scanning(Path.cwd()))
        elif key == "folder":
            self.app.push_screen(Folder(Path.cwd()))
        elif key == "lang":
            self.app.lang = "en" if self.app.lang == "pt" else "pt"
            self.app.store.save(lang=self.app.lang)
            self.draw()
        elif key == "update":
            self.app.exit("update")
        elif key == "quit":
            self.app.exit()
        elif key.startswith("open:"):
            r = self.app.store.recent[int(key[5:])]
            self.app.show_result(Path(r["file"]), Path(str(r.get("path"))))

    def on_screen_resume(self) -> None:
        self.draw()


class Folder(Page):
    """Walk to the folder of the project, without typing cd."""

    def __init__(self, folder: Path) -> None:
        super().__init__()
        self.folder = folder

    def compose(self) -> ComposeResult:
        yield from super().compose()
        yield Input(id="typed")

    def on_mount(self) -> None:
        super().on_mount()
        self.query_one(Input).display = False

    def body(self):
        return Text(self.app.t("which"), style="bold")

    def top(self, **_):
        return super().top(name=str(self.folder))

    def items(self):
        t = self.app.t
        try:
            inside = sorted((p for p in self.folder.iterdir() if p.is_dir() and not p.name.startswith((".", "$"))), key=lambda p: p.name.lower())
        except OSError:
            inside = []
        return [*([("here", t("here", self.folder.name))] if is_a_project(self.folder) else []), ("type", t("type")), *([("up", "..")] if self.folder.parent != self.folder else []),
                *((f"in:{p.name}", f"{p.name}/") for p in inside)]

    def chosen(self, key):
        if key == "here":
            self.app.switch_screen(Scanning(self.folder))
        elif key == "type":
            field = self.query_one(Input)
            field.placeholder, field.display = self.app.t("path"), True
            field.focus()
        else:
            self.folder = self.folder.parent if key == "up" else self.folder / key[3:]
            self.draw()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        folder = Path(event.value.strip().strip("\"'")).expanduser()
        if event.value.strip() and folder.is_dir():
            self.app.switch_screen(Scanning(folder.resolve()))
        else:
            self.notify(self.app.t("nofolder"), severity="warning", markup=False)

    def action_back(self) -> None:
        field = self.query_one(Input)
        if field.display:
            field.display = False
            self.query_one(Menu).focus()
        else:
            super().action_back()


class Scanning(Page):
    HINT = "wait"

    def __init__(self, project: Path) -> None:
        super().__init__()
        self.project, self.steps, self.began, self.error = project, [], time.monotonic(), ""

    def on_mount(self) -> None:
        super().on_mount()
        self.query_one(Menu).display = False
        self.clock = self.set_interval(1 / 6, self.tick)
        threading.Thread(target=self.work, daemon=True).start()       # leaving the program does not wait for it

    def work(self) -> None:
        app, out = self.app, result_file(self.project)
        error = app.scan(self.project, out, lambda step: self.steps.append(step))
        try:
            app.call_from_thread(self.finished, out, error)
        except RuntimeError:
            pass                          # the program was closed meanwhile

    def tick(self) -> None:
        frame = int((time.monotonic() - self.began) * 6)
        self.query_one("#top", Static).update(super().top(Text(f"{frame // 6}s", style="dim"), str(self.project), _READING[frame % len(_READING)], frame // 2))
        *done, now = self.steps or [""]
        self.query_one("#body", Static).update(Group(*(Text.assemble(("● ", GOOD), (d, "dim")) for d in done),
                                                     Text.assemble(("● " if frame // 3 % 2 else "○ ", PINK), (now + "." * (frame // 2 % 4), "bold"))))

    def finished(self, out: Path, error: str) -> None:
        self.clock.stop()
        if not error:
            self.app.remember(self.project, out)
            self.app.show_result(out, self.project, switch=True)
            return
        self.error = error
        self.query_one("#body", Static).update(Group(Text(self.app.t("failed"), style="bold #e06c6c"), Text(error)))
        menu = self.query_one(Menu)
        menu.display = True
        menu.fill([("back", self.app.t("back"))])
        menu.focus()

    def action_back(self) -> None:
        if self.error:
            super().action_back()


class Result(Page):
    HINT = "hintres"

    def __init__(self, bom: dict, project: Path, file: Path) -> None:
        super().__init__()
        self.bom, self.project, self.file, self.asked = bom, project, file, False

    def top(self, **_):
        verdict = evaluate(self.bom).overall
        color = {"COMPLIANT": GOOD, "NOT VERIFIED": UNKNOWN, "ACTION REQUIRED": "#e06c6c"}.get(verdict, "#f0c070")
        return super().top(status=Text(text(verdict, self.app.lang), style=f"bold {color}"), name=self.project.name or str(self.project))

    def body(self):
        out = []
        for title, color, found in _checks(self.bom, self.app.lang):
            out += [Text.assemble(("● ", color), (title, "bold")), *(_under(line, i == 0) for i, line in enumerate(found)), Text()]
        return Group(*out)

    def items(self):
        t, todo = self.app.t, _to_do(self.bom.get("firstActions", []), self.app.lang)
        flaws = sum(len(found) for *_, found in flaws_by_package(self.bom))
        left = len(self.left()) if self.project.is_dir() else 0
        return [("todo", f"{t('todo')} ({len(todo)})"), *([("ask", t("ask", left))] if left else []), *([("flaws", t("flaws", flaws))] if flaws else []), ("ai", t("ai")), ("page", t("page")), ("save", t("save")), ("again", t("again")), ("back", t("back"))]

    def left(self) -> list[dict]:
        found = [e for e in self.bom.get("elements", []) if e.get("type") == "ai_model" and not e.get("isTrainingScript")]
        models = [(e["name"], str(e.get("writtenAt", "")).rpartition(":")[0]) for e in sorted(found, key=lambda e: e.get("usage") == "option")]
        return answers.questions(self.project, [c for c in self.bom.get("modelOfCalls", []) if c.get("id")], models)

    def on_screen_resume(self) -> None:
        """After the questions: show what was answered, and keep it in the result."""
        if (calls := self.bom.get("modelOfCalls")) and self.asked:
            self.asked = False
            answers.apply(self.project, calls)
            try:
                write(self.file, json.dumps(self.bom, ensure_ascii=False))
            except OSError:
                pass
            self.draw()

    def chosen(self, key):
        app = self.app
        if key == "todo":
            app.push_screen(ToDo(self.bom))
        elif key == "ask":
            self.asked = True
            app.push_screen(Ask(self.project, self.left()))
        elif key == "flaws":
            app.push_screen(Flaws(self.bom))
        elif key == "ai":
            app.push_screen(AI(self.bom))
        elif key == "again":
            app.switch_screen(Scanning(self.project))
        elif key == "page":
            page = self.file.with_suffix(".html")
            try:
                write(page, render(self.bom, app.lang, self.project if self.project.is_dir() else None))
            except OSError:
                self.notify(app.t("nosave", page), severity="error", markup=False)
                return
            webbrowser.open(page.resolve().as_uri())
            self.notify(app.t("opened"), markup=False)
        elif key == "save":
            target = self.project / f"aibom-{datetime.now():%Y%m%d-%H%M%S}.json"
            try:
                shutil.copyfile(self.file, target)
                self.notify(app.t("saved", target), markup=False)
            except OSError:
                self.notify(app.t("nosave", target), severity="error", markup=False)


class Ask(Page):
    """One call at a time: the code around it, and what it may receive."""

    def __init__(self, project: Path, left: list[dict]) -> None:
        super().__init__()
        self.project, self.left, self.at, self.saved = project, left, 0, 0

    def compose(self) -> ComposeResult:
        yield from super().compose()
        yield Input(id="typed")

    def on_mount(self) -> None:
        super().on_mount()
        self.query_one(Input).display = False

    @property
    def now(self) -> dict:
        return self.left[self.at]

    def top(self, **_):
        return Text(self.app.t("asking", self.at + 1, len(self.left)), style="bold")

    def said(self) -> str:
        """What Claude suggested for this call, in words."""
        q, t = self.now, self.app.t
        return "" if q["state"] != answers.SUGGESTED else t("notai") if q.get("suggestsNotAi") else ", ".join(q.get("models", [])) or t("varies")

    def body(self):
        q, t = self.now, self.app.t
        code = [Text.assemble((f"{row['line']:>5}  ", PINK if row["line"] == q["line"] else "dim"), (row["text"], "bold" if row["line"] == q["line"] else "dim"), no_wrap=True, overflow="ellipsis") for row in q["code"]]
        notes = [Text(t("comes", q["setting"]))] if q.get("setting") else []
        if self.said():
            notes.append(Text.assemble(t("says", self.said()), (f"  {q['why']}" if q.get("why") else "", "dim")))
        return Group(Text(f"{q['file']}:{q['line']}", style=COMMAND), Text(), *code, Text(), *notes, Text(t("whichmodel"), style="bold"))

    def items(self):
        t = self.app.t
        return [*([("accept", t("accept", self.said()))] if self.said() else []), *((f"model:{m}", m) for m in self.now["candidates"] if not self.said() or m not in self.now.get("models", [])),
                ("type", t("typemodel")), ("varies", t("varies")), ("notai", t("notai")), ("skip", t("skip")), ("back", t("back"))]

    def chosen(self, key):
        if key == "type":
            field = self.query_one(Input)
            field.placeholder, field.display, field.value = self.app.t("modelname"), True, ""
            field.focus()
        elif key == "skip":
            self.following()
        elif key == "accept":
            q = self.now
            self.keep(models=tuple(q.get("models", [])), varies=bool(q.get("varies")), not_ai=bool(q.get("suggestsNotAi")), why=q.get("why", ""))
        else:
            self.keep(models=(key[6:],) if key.startswith("model:") else (), varies=key == "varies", not_ai=key == "notai")

    def keep(self, **what) -> bool:
        try:
            answers.save(self.project, self.now, by=answers.PERSON, **what)
        except answers.BadAnswer as error:
            self.notify(self.app.t("badname") if what.get("models") and "name of a model" in str(error) else str(error), severity="warning", markup=False)
            return False
        except OSError:
            self.notify(self.app.t("nosave", self.project / answers.FILE), severity="error", markup=False)
            return False
        self.saved += 1
        self.following()
        return True

    def following(self) -> None:
        if self.at + 1 < len(self.left):
            self.at += 1
            self.draw()
            self.query_one("#read").scroll_home(animate=False)
        else:
            self.leave()

    def leave(self) -> None:
        if self.saved:
            self.app.notify(self.app.t("kepthere", self.project / answers.FILE), markup=False)
        super().action_back()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.value.strip() and self.keep(models=(event.value.strip(),)):
            self.close_field()

    def close_field(self) -> None:
        if self.is_attached:
            self.query_one(Input).display = False
            self.query_one(Menu).focus()

    def action_back(self) -> None:
        self.close_field() if self.query_one(Input).display else self.leave()


class ToDo(Page):
    HINT = "hintcopy"

    def __init__(self, bom: dict) -> None:
        super().__init__()
        self.bom = bom

    def top(self, **_):
        return Text(self.app.t("fix"), style="bold")

    def tasks(self):
        return _to_do(self.bom.get("firstActions", []), self.app.lang)

    def body(self):
        if not (tasks := self.tasks()):
            return self.app.t("nothing")
        level, title, notes, commands = tasks[min(self.query_one(Menu).highlighted or 0, len(tasks) - 1)]
        return Group(Text.assemble(("● ", LEVEL_COLOR[level]), (title, "bold"), "  ", (text(level, self.app.lang), LEVEL_COLOR[level])), Text(),
                     *(Text(n) for n in notes), Text(), *(Text(c, style=COMMAND) for c in commands))

    def items(self):
        return [*((f"task:{i}", title) for i, (_, title, *_) in enumerate(self.tasks())), ("back", self.app.t("back"))]

    def on_option_list_option_highlighted(self, event: OptionList.OptionHighlighted) -> None:
        if (event.option_index or 0) < len(self.tasks()):
            self.query_one("#body", Static).update(self.body())

    def chosen(self, key):
        commands = self.tasks()[int(key[5:])][3]
        if commands:
            self.app.copy("\n".join(commands))
            self.notify(f"{self.app.t('copied')}: {commands[0]}", markup=False)


_SEVERITY = {"CRITICAL": ("crítica", "critical", "#e06c6c"), "HIGH": ("alta", "high", "#ee7a5f"), "MODERATE": ("média", "medium", "#f0c070"), "MEDIUM": ("média", "medium", "#f0c070"),
             "LOW": ("baixa", "low", "#a5a59e")}


def _severity(flaw: dict, lang: str) -> Text:
    pt, en, color = _SEVERITY.get(str(flaw.get("severity") or "").upper(), ("sem nota", "unrated", "#a5a59e"))
    return Text(f"{pt if lang == 'pt' else en}{' ' + str(flaw['cvssScore']) if flaw.get('cvssScore') else ''}", style=color)


class Flaws(Page):
    """The packages with known flaws. The one under the cursor shows its worst."""
    HINT = "hintpkg"

    def __init__(self, bom: dict) -> None:
        super().__init__()
        self.packages = flaws_by_package(bom)

    def top(self, **_):
        return Text(self.app.t("flawsof"), style="bold")

    def body(self):
        name, version, found = self.packages[min(self.query_one(Menu).highlighted or 0, len(self.packages) - 1)]
        rows = Table.grid(padding=(0, 2, 0, 0))
        for f in found[:8]:
            rows.add_row(_severity(f, self.app.lang), Text(str(f.get("cveId") or f.get("vulnId")), no_wrap=True), Text(f.get("summary") or self.app.t("nosum"), no_wrap=True, overflow="ellipsis"))
        return Group(Text.assemble((name, "bold"), f" {version}"), Text(), rows, Text(self.app.t("more", len(found) - 8) if len(found) > 8 else "", style="dim"))

    def items(self):
        return [*((f"pkg:{i}", Text.assemble(f"{name} {version}  ", (str(len(found)), "dim"))) for i, (name, version, found) in enumerate(self.packages)), ("back", self.app.t("back"))]

    def on_option_list_option_highlighted(self, event: OptionList.OptionHighlighted) -> None:
        if (event.option_index or 0) < len(self.packages):
            self.query_one("#body", Static).update(self.body())

    def chosen(self, key):
        self.app.push_screen(PackageFlaws(*self.packages[int(key[4:])]))


class PackageFlaws(Page):
    HINT = "hintcve"

    def __init__(self, name: str, version: str, found: list[dict]) -> None:
        super().__init__()
        self.package, self.found = f"{name} {version}", found

    def top(self, **_):
        return Text(self.package, style="bold")

    def body(self):
        t, f = self.app.t, self.found[min(self.query_one(Menu).highlighted or 0, len(self.found) - 1)]
        fix = ", ".join(str(x) for x in (f.get("fixVersions") or [])[:3])
        return Group(Text.assemble((str(f.get("cveId") or f.get("vulnId")), "bold"), "  ", _severity(f, self.app.lang)), *([Text(t("attacked"), style="bold #e06c6c")] if f.get("exploited") else []),
                     Text(f.get("summary") or t("nosum")), Text(), Text(t("fixed_in", fix) if fix else t("nofix"), style=COMMAND if fix else ""), Text(advisory(f), style="dim"),
                     Text(), Text(re.sub(r"(?m)^#+\s*|\*\*|`", "", str(f.get("description") or "")[:1500]).strip(), style="dim"))

    def items(self):
        return [*((f"cve:{i}", Text.assemble(f"{f.get('cveId') or f.get('vulnId')}  ", (_severity(f, self.app.lang).plain, "dim"))) for i, f in enumerate(self.found)), ("back", self.app.t("back"))]

    def on_option_list_option_highlighted(self, event: OptionList.OptionHighlighted) -> None:
        if (event.option_index or 0) < len(self.found):
            self.query_one("#body", Static).update(self.body())
            self.query_one("#read").scroll_home(animate=False)

    def chosen(self, key):
        if page := advisory(self.found[int(key[4:])]):
            webbrowser.open(page)


class AI(Page):
    HINT = "hintread"

    def __init__(self, bom: dict) -> None:
        super().__init__()
        self.bom = bom

    def top(self, **_):
        return Text(self.app.t("inside"), style="bold")

    def body(self):
        t, en, data = self.app.t, self.app.lang == "en", build(self.bom, self.app.lang)
        out = []

        def models(found: list[dict]) -> str:
            used, options = [m["name"] for m in found if m["used"]], sum(not m["used"] for m in found)
            return ", ".join([*used, *([t("options", options)] if options else [])]) or t("nomodel")
        for i, p in enumerate(data["providers"]):
            flows, own = [f for f in data["flows"] if f["provider"] == i], [m for m in data["models"] if m["provider"] == i]
            if not flows and not own:
                continue
            gets = dict.fromkeys([*(_KINDS[k][en] for f in flows for k in f["kinds"] if k in _KINDS), *(x[2 if en else 1] for f in flows for x in f["fields"])])
            out += [Text.assemble(("● ", PINK), (p["label"][en], "bold"), "  ", (p["place"][en] if p["place"] else "", "dim")), _under(Text.assemble((f"{t('models')}: ", "dim"), models(own)), True),
                    _under(Text.assemble((f"{t('gets')}: ", "dim"), ", ".join(gets) or t("fixed" if flows and all(f["state"] == "fixed" for f in flows) else "unseen")), False), Text()]
        if rest := [m for m in data["models"] if m["provider"] is None]:
            out += [Text.assemble(("● ", UNKNOWN), (t("other"), "bold")), _under(Text(models(rest)), True)]
        if asked := [m for m in data["models"] if m["training"] and m["used"]]:
            out += [Text(), Text.assemble(("● ", PINK), (t("trained"), "bold"))]
            for i, m in enumerate(asked[:20]):
                papers = [r["summary"] for r in m["training"]["rows"][:1] if r["summary"]]
                out.append(_under(Text.assemble((m["name"], "bold"), f"\n{m['training']['text'][en]}", *((f"\n{p}", "dim") for p in papers), "\n"), not i))
            out.append(_under(Text(t("tree"), style="dim"), False))
        return Group(*out) if out else t("noai")

    def items(self):
        return [("back", self.app.t("back"))]


class Veribom(App):
    TITLE = "veribom"
    ENABLE_COMMAND_PALETTE = False
    CSS = """
    Screen { background: #111110; color: #f3f3ef; padding: 1 3 0 3; }
    #read { height: 1fr; background: #111110; scrollbar-size-vertical: 1; scrollbar-color: #43433f; scrollbar-background: #111110; }
    #top { border: round #ff8fa0; padding: 1 2; margin: 0 0 1 0; width: 100%; max-width: 100; }
    ToDo #top, Ask #top, AI #top, Flaws #top, PackageFlaws #top { border: none; padding: 0; }
    #body { width: 100%; max-width: 110; }
    Home #read, Folder #read { height: auto; }
    Home #body, Folder #body { padding: 1 2; }
    .low #top { padding: 0 2; }
    .low #body { padding-top: 0; }
    Home.low #body, Folder.low #body { padding: 0 2; }
    Menu, Menu:focus { height: auto; max-height: 50%; background: #111110; background-tint: #111110 0%; border: round #5e5e5a; padding: 0 1; max-width: 100; }
    Folder Menu, Folder Menu:focus { max-height: 1fr; }
    Menu > .option-list--option-highlighted, Menu:focus > .option-list--option-highlighted { background: #ffe14d; color: #131313; text-style: bold; }
    Menu { scrollbar-size-vertical: 1; scrollbar-color: #5e5e5a; scrollbar-color-hover: #5e5e5a; scrollbar-color-active: #5e5e5a; scrollbar-background: #111110; scrollbar-background-hover: #111110; scrollbar-background-active: #111110; }
    Menu > .option-list--option-hover { background: #292927; }
    Input { border: round #ffe14d; background: #111110; max-width: 100; }
    #hint { color: #a5a59e; height: 1; padding: 0 2; dock: bottom; }
    Toast { background: #232321; }
    """

    def __init__(self, scan: Callable[[Path, Path, str, Callable[[str], None]], str], lang: str | None = None, first: Screen | None = None) -> None:
        super().__init__()
        self.first = first
        self.store, self._scan = Store(), scan
        saved = self.store.data.get("lang")
        self.lang = lang or (saved if saved in ("pt", "en") else default_language())
        known = self.store.data.get("update")
        found = known.get("latest") if isinstance(known, dict) else None
        self.newer = str(found) if updates.allowed() and updates.is_newer(found) else ""

    def t(self, key: str, *what) -> str:
        return _T[key][self.lang == "en"].format(*what)

    def on_mount(self) -> None:
        self.push_screen(self.first or Home())
        if not self.first and updates.allowed() and updates.due(self.store.data.get("update")):
            threading.Thread(target=self.look_for_update, daemon=True).start()

    def look_for_update(self) -> None:
        found = updates.latest()
        try:
            self.call_from_thread(self.found_version, found)
        except RuntimeError:
            pass                          # the program was closed meanwhile

    def found_version(self, found: str | None) -> None:
        if not found:
            return
        self.store.save(update={"checked": int(time.time()), "latest": found})
        self.newer = found if updates.is_newer(found) else ""
        if self.newer and isinstance(self.screen, Home):
            menu = self.screen.query_one(Menu)
            chosen = menu.highlighted
            self.screen.draw()
            menu.highlighted = chosen

    def scan(self, project: Path, out: Path, step: Callable[[str], None]) -> str:
        return self._scan(project, out, self.lang, step)

    def remember(self, project: Path, file: Path) -> None:
        before = [r for r in self.store.recent if r.get("file") != str(file)]
        self.store.save(recent=[{"name": project.name, "path": str(project), "file": str(file), "when": f"{datetime.now():%d/%m %H:%M}"}, *before][:8])

    def show_result(self, file: Path, project: Path, switch: bool = False) -> None:
        try:
            page = Result(plain(json.loads(file.read_text(encoding="utf-8"))), project, file)
        except (OSError, ValueError):
            self.notify(self.t("unread"), severity="error", markup=False)
            return
        self.switch_screen(page) if switch else self.push_screen(page)

    def copy(self, what: str) -> None:
        """With the program of the system, because an old Windows terminal has no way to be asked for it."""
        name = {"win32": "clip", "darwin": "pbcopy"}.get(sys.platform)
        command = program(name) if name else None
        try:
            subprocess.run([command], input=what.encode(), check=True, timeout=5) if command else self.copy_to_clipboard(what)
        except (OSError, subprocess.SubprocessError):
            self.copy_to_clipboard(what)


def run_scan(project: Path, out: Path, lang: str, step: Callable[[str], None]) -> str:
    """The same scan as `veribom scan`. Returns what went wrong, or ""."""
    from aibom.cli import main
    Steps.listener = staticmethod(step)
    try:
        out.parent.mkdir(parents=True, exist_ok=True)
        main.main(args=["scan", str(project), "--lang", lang, "--quiet", "--no-audit", "--output", str(out)], prog_name="veribom", standalone_mode=False)
    except SystemExit as e:
        return "" if not e.code else str(e.code)
    except Exception as e:                       # whatever it is, the person sees it instead of losing the screen
        return f"{type(e).__name__}: {e}"
    finally:
        Steps.listener = None
    return ""


def start_asking(project: Path, left: list[dict], lang: str) -> None:
    Veribom(run_scan, lang, Ask(project, left)).run()


def start(lang: str | None = None) -> None:
    app = Veribom(run_scan, lang)
    if app.run() == "update":
        sys.exit(updates.update(app.lang))
