"""MCP servers in the languages that are read as text: by the library they use, or by the messages that they answer themselves."""
from __future__ import annotations

import re

LANGUAGES = {".go", ".rs", ".java", ".kt", ".cs", ".zig", ".rb", ".php", ".swift", ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".scala", ".lua", ".dart", ".ex"}

# A server that answers the messages of MCP itself, with no library: it says who it is...
_SAYS_WHO = re.compile(r"(?<![\w./])[\"']?serverInfo[\"']?\s*(?::|=>)(?!\s*(?:(?:this|self)\.server_?[iI]nfo|string|Implementation|any|unknown|object|null|Record\b|[A-Z]\w*\s*[;|}<\n]|\{\s*(?:name|version)\??\s*:\s*string))"
                       r"|serverInfo = new\b|WritePropertyName\(\"serverInfo\"\)|\"serverInfo\" to\b|objectField\(\"serverInfo\"\)"
                       r"|\b(?:put|set|add|insert)\w*\(\s*\"serverInfo\"\s*,|\[\"serverInfo\"\]\s*=(?!=)|\{\s*\"serverInfo\"\s*,|\\\"serverInfo\\\"\s*:", re.I)
# ...or it has a case for the question "which tools do you have?". A client sends it: {"method": "tools/list"}
_LIST = r"L?[\"']tools/list[\"']"
_ANSWERS = re.compile(rf"\b(?:case|when)\s+{_LIST}|{_LIST}\s*(?:->|=>|\.equals|===?)|equals(?:IgnoreCase)?\(\s*{_LIST}|===?\s*{_LIST}|str(?:case)?cmp\([^,()]+,\s*{_LIST}")
_STARTS = re.compile(r"initialize|protocolVersion|serverInfo")

_NOTHING = re.compile(r"(?!)")
_LIBRARIES = {
    ".go": (re.compile(r"NewMCPServer\(\s*\"([^\"]+)\"|mcp\.NewServer\(\s*(?:&mcp\.Implementation\{(?:[^}]*?Name:\s*\"([^\"]+)\")?|\w+\s*,)"), re.compile(r"mcp\.NewTool\(\s*\"([^\"]+)\"|&?mcp\.Tool\{\s*Name:\s*\"([^\"]+)\"")),
    ".rs": (re.compile(r"(#\[tool_router|#\[tool_handler|impl ServerHandler)"),
            re.compile(r"#\[tool\([\s\S]*?\)\]\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+(\w+)|name:\s*\"([a-z][\w-]+)\"\.into\(\)|\bTool::new\(\s*\"([\w.-]+)\"")),
    ".java": (re.compile(r"(McpServer\.(?:sync|async)\()"), re.compile(r"new McpSchema\.Tool\(\s*\"([^\"]+)\"|\bTool\.builder\(\s*(?:\"|\)\s*\.name\(\s*\")([\w.-]+)\"")),
    ".kt": (re.compile(r"(Server\(\s*(?:serverInfo\s*=\s*)?Implementation\()"), re.compile(r"addTool\(\s*(?:name\s*=\s*)?\"([^\"]+)\"")),
    ".cs": (re.compile(r"(AddMcpServer\()"), re.compile(r"\[McpServerTool(?:\(\s*Name\s*=\s*\"([^\"]+)\"[^)]*\)|[^\]]*)\][\s\S]{0,1500}?(?:public|internal|private)\s+(?:static\s+)?(?:async\s+)?[\w<>\[\]?., ]+?\s(\w+)\s*\(")),
    ".rb": (re.compile(r"(\bMCP::Server\.new\(|\bFastMcp::Server\b|\bFastMcp\.mount)"), re.compile(r"^\s*tool_name\s+[\"']([\w.-]+)[\"']", re.M)),
    ".php": (re.compile(r"(\bMcp::(?:web|local)\(|\bnew McpServer\(|use (?:PhpMcp|Mcp)\\Server\b|use \w+\\Mcp\\Server;)"), re.compile(r"#\[McpTool\(\s*(?:name:\s*)?[\"']([\w.-]+)[\"']")),
    ".swift": (re.compile(r"(?<!\w)Server\(\s*name:\s*(?:\"([^\"]+)\")?"), re.compile(r"\bTool\(\s*name:\s*\"([\w.-]+)\"")),
}
_NEEDS = {".swift": re.compile(r"^\s*(?:@preconcurrency\s+)?import MCP\b", re.M), ".php": re.compile(r"mcp", re.I)}
_LARAVEL_TOOL = re.compile(r"^(?:final\s+|readonly\s+)*class\s+(\w+)\s+extends\s+\w*Tool\b", re.M)
_LARAVEL_NAME = re.compile(r"(?:protected|public)\s+string\s+\$name\s*=\s*[\"']([\w.-]+)[\"']")

# @McpTool(description = "...", annotations = @X(...)) public List<Page> search(...), in Java and Kotlin
_ANNOTATION = re.compile(r"@(?:McpTool|Tool)\b(?!\.)")
_OF_MCP = re.compile(r"^import\s+[\w.]*mcp[\w.]*\.(?:McpTool|Tool|\*)\b|^import\s+[\w.]*mcpserver\b", re.M | re.I)
_METHOD = re.compile(r"\s*(?:(?:public|protected|private|internal|open|final|static|suspend|override)\s+)*(?:fun\s+(?:<[^>]*>\s*)?(\w+)|[\w.]+(?:<[^(){}]*>)?(?:\[\])?\s+(\w+))\s*\(")
_OPENS, _OTHER_ANNOTATION = re.compile(r"\s*\("), re.compile(r"\s*@[\w.]+")
_STRING = re.compile(r'"""[\s\S]*?"""|"(?:[^"\\\n]|\\.)*"')


def _after_arguments(text: str, at: int) -> int:
    """Where the (...) that starts at *at* ends, *at* when there is none, or -1 when it has no end."""
    start = _OPENS.match(text, at)
    if not start:
        return at
    i, depth = start.end(), 1
    while i < len(text):
        if text[i] == '"' and (said := _STRING.match(text, i)):
            i = said.end()
            continue
        depth += (text[i] == "(") - (text[i] == ")")
        i += 1
        if not depth:
            return i
    return -1


def _annotated(text: str) -> list[str]:
    out, done = [], 0
    of_mcp = _OF_MCP.search(text)                                    # without it, the annotation may be of a tool that only the program itself uses
    for m in _ANNOTATION.finditer(text):
        if m.start() < done:                                         # inside the arguments of another
            continue
        at = done = _after_arguments(text, m.end())
        if at < 0:                                                   # the rest of the file is not closed: each one would read it all again
            break
        if said := re.search(r"\bname\s*=\s*\"([\w.-]+)\"", text[m.end():at]):
            out.append(said[1])
            continue
        if not of_mcp and not m[0].startswith("@Mcp"):
            continue
        while other := _OTHER_ANNOTATION.match(text, at):
            at = _after_arguments(text, other.end())
            if at < 0:
                return out
        if method := _METHOD.match(text, at):
            out.append(method[1] or method[2])
        done = at
    return out


# {"name": "search", "description": ..., "inputSchema": ...}, in the way each language writes it
_Q = r"(?:\\?[\"'])"
_DESCRIBED = re.compile(rf"(?:(?<![\w$.]){_Q}name{_Q}\s*(?:\]\s*=|:|=>|,|\bto\b)|(?<![\w$.\"'])[nN]ame\s*[:=])\s*(?:\.string\(\s*)?L?{_Q}([A-Za-z][\w.-]{{2,60}}){_Q}"
                        rf"(?=(?:(?!{_Q}name{_Q})[\s\S]){{0,300}}?\b[dD]escription\b)")
_SCHEMA = re.compile(r"(?:input_?|args_?|params_?|\b)schema\b", re.I)
# tool("get_version", "Get the version", ...), new ToolDef("read_scene", "...", add({"list_symbols", "..."
_HELPER = re.compile(r"(?:\b(?:[tT]ool(?:Def|Spec|Info|Definition|Descriptor)?|add_?[tT]ool)\s*[({]|\badd(?:_?[tT]ool)?\(\s*\{)\s*\"([a-z][a-z0-9]*(?:[_-][a-z0-9]+)+)\"\s*,\s*[$@]*\"")


def answers_by_hand(text: str) -> int:
    """The line where *text* answers the messages of MCP itself, or 0."""
    found = _SAYS_WHO.search(text)
    if not found and _STARTS.search(text) and "clientInfo" not in text:
        found = _ANSWERS.search(text)
    return text.count("\n", 0, found.start()) + 1 if found else 0


def product(text: str, suffix: str) -> str:
    """*text* without the tests that Rust keeps in the same file."""
    return re.split(r"(?m)^\s*#\[cfg\(test\)\]\s*(?:#\[[^\]]*\]\s*)*(?:pub\s+)?mod\s+\w+\s*\{", text)[0] if suffix == ".rs" else text


def described(text: str) -> list[str]:
    """Names of tools written with their description and schema, for a server that builds its list of them."""
    names = [m[1] for m in _DESCRIBED.finditer(text)] if _SCHEMA.search(text) else []
    return list(dict.fromkeys(names + _HELPER.findall(text)))


def listed(data: object, depth: int = 0) -> list[str]:
    """The same, in a file of data: [{"name": ..., "description": ..., "inputSchema": ...}]."""
    if isinstance(data, dict) and depth < 4:
        return [n for v in data.values() for n in listed(v, depth + 1)]
    if not isinstance(data, list):
        return []
    return [t["name"] for t in data if isinstance(t, dict) and isinstance(t.get("name"), str) and "description" in t and ("inputSchema" in t or "input_schema" in t)]


def read_server(text: str, suffix: str) -> tuple[int, str, list[str]] | None:
    """(line, name, tools) of the server in *text*; line 0 when the file only has tools."""
    server, tool = _LIBRARIES.get(suffix, (_NOTHING, _NOTHING))
    if suffix in _NEEDS and not _NEEDS[suffix].search(text):
        server = tool = _NOTHING
    found = server.search(text)
    line = text.count("\n", 0, found.start()) + 1 if found else answers_by_hand(text)
    if suffix == ".rs" and not line:
        return None
    tools = [next(g for g in m.groups() if g) for m in tool.finditer(text) if any(m.groups())]
    if suffix in (".java", ".kt"):
        tools += _annotated(text)
    if suffix == ".php" and re.search(r"\buse\s+\w+\\Mcp\\", text) and (m := _LARAVEL_TOOL.search(text)):
        said = _LARAVEL_NAME.search(text)
        tools.append(said[1] if said else re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "-", m[1]).lower())
    if not line and not tools:
        return None
    name = next((g for g in (found.groups() if found else ()) if g and re.fullmatch(r"[\w .@/-]+", g)), "") if suffix in (".go", ".swift") else ""
    return line, name, list(dict.fromkeys(tools))
