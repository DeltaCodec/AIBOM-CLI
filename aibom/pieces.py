"""In words: the MCP servers that the project offers and uses, and the programs that run models on its machines.
Only what was read. Nothing here says that a server is dangerous: the code cannot show that."""
from __future__ import annotations


def _some(names: list[str], most: int) -> str:
    return ", ".join(names[:most]) + (f" (+{len(names) - most})" if len(names) > most else "")


def _version(piece: dict, pt: bool) -> str:
    if piece.get("pinned") is None:
        return ""
    if piece["pinned"]:
        return f"versão {piece['version']}" if pt else f"version {piece['version']}"
    return "versão não fixada" if pt else "version not pinned"


def details(server: dict, lang: str) -> list[str]:
    """What is known of a server, a part each."""
    pt, kind = lang == "pt", server.get("kind", "")
    out = []
    if server["role"] == "offers":
        tools = server.get("tools", [])
        if tools:
            out.append((f"{len(tools)} ferramentas" if len(tools) > 1 else "1 ferramenta") if pt else (f"{len(tools)} tools" if len(tools) > 1 else "1 tool"))
        else:
            out.append("as ferramentas não aparecem no código" if pt else "its tools do not show in the code")
        if server.get("source"):
            out.append(server["source"])
    elif server["role"] == "uses":
        out.append(server.get("source", ""))
        said = {"address": ("endereço externo", "external address"), "local address": ("endereço local", "local address"), "program": ("programa instalado na máquina", "program installed on the machine")}.get(kind)
        out.append(said[not pt] if said else _version(server, pt))
        if keys := server.get("keys"):
            out.append(("recebe " if pt else "receives ") + _some(keys, 3))
    return [x for x in out if x]


def _brought(bom: dict) -> list[dict]:
    """The libraries that bring MCP. The ones that only speak MCP say nothing new when the code already shows its use."""
    seen = any(s.get("place") == "code" for s in bom.get("mcpServers", []))
    return [x for x in bom.get("mcpLibraries", []) if len(x["path"]) > 1 or not seen]


def _library(x: dict, lang: str) -> dict:
    pt, path = lang == "pt", x["path"]
    if path[0] == "?":
        said = "trazida por outra biblioteca" if pt else "brought by another package"
    elif len(path) == 1:
        said = "instalada, sem uso visto no código" if pt else "installed, with no use seen in the code"
    else:
        said = ("traz " if pt else "brings ") + " > ".join(path[1:])
    return {"name": x["name"], "details": [said, *([("só para desenvolver" if pt else "only to develop")] if x["dev"] else [])], "tools": [], "at": x["file"], "loose": False}


def groups(bom: dict, lang: str) -> list[dict]:
    """[{title, why, rows: [{name, details, tools, at, loose}]}], without the empty ones. *loose*: its version may change by itself."""
    pt = lang == "pt"
    servers, runners = bom.get("mcpServers", []), bom.get("modelRunners", [])

    def row(s: dict) -> dict:
        return {"name": s["name"], "details": details(s, lang), "tools": s.get("tools", []), "at": f"{s['file']}:{s['line']}", "loose": s.get("pinned") is False}
    out = [
        {"id": "offers", "title": "Servidor MCP deste projeto" if pt else "MCP server of this project",
         "why": "O que ele permite que uma IA faça" if pt else "What it lets an AI do", "rows": [row(s) for s in servers if s["role"] == "offers"]},
        {"id": "uses", "title": "Servidores MCP que ele usa" if pt else "MCP servers that it uses",
         "why": "Programas de outras pessoas que dão ferramentas à IA" if pt else "Programs of other people that give tools to the AI", "rows": [row(s) for s in servers if s["role"] == "uses"]},
        {"id": "open", "title": "Aceita outros servidores MCP" if pt else "Accepts other MCP servers",
         "why": "Quais, só se sabe na hora de usar: o código não diz" if pt else "Which ones is known only when it runs: the code does not say",
         "rows": [{"name": f"{s['file']}:{s['line']}", "details": [], "tools": [], "at": "", "loose": False} for s in servers if s["role"] == "open"]},
        {"id": "brings", "title": "MCP que vem com as bibliotecas" if pt else "MCP that comes with the packages",
         "why": "Elas sabem se conectar a servidores MCP. Não quer dizer que o projeto se conecta" if pt else "They can connect to MCP servers. It does not mean that the project does",
         "rows": [_library(x, lang) for x in _brought(bom)]},
        {"id": "runs", "title": "Roda modelos na própria máquina" if pt else "Runs models on its own machines",
         "why": "Programas que sobem junto com o projeto" if pt else "Programs that start with the project",
         "rows": [{"name": r["name"], "details": [r["image"], _version(r, pt)], "tools": [], "at": f"{r['file']}:{r['line']}", "loose": not r["pinned"]} for r in runners]},
    ]
    return [g for g in out if g["rows"]]


def lines(bom: dict, lang: str) -> list[tuple[str, str]]:
    """(label, summary) for the terminal."""
    label = {"pt": {"offers": "Oferece MCP", "uses": "Usa MCP", "open": "Aceita MCP", "brings": "MCP nas bibliotecas", "runs": "Roda modelos"},
             "en": {"offers": "Offers MCP", "uses": "Uses MCP", "open": "Accepts MCP", "brings": "MCP in the packages", "runs": "Runs models"}}[lang]
    out = []
    for g in groups(bom, lang):
        if g["id"] == "open":
            out.append((label["open"], "servidores escolhidos fora do código" if lang == "pt" else "servers chosen outside the code"))
            continue
        said = []
        for r in g["rows"][:3]:
            more = [*r["details"], *([_some(r["tools"], 3)] if r["tools"] and len(g["rows"]) == 1 else [])]
            said.append(f"{r['name']} ({', '.join(more)})" if more else r["name"])
        out.append((label[g["id"]], " · ".join(said) + (f" (+{len(g['rows']) - 3})" if len(g["rows"]) > 3 else "")))
    return out
