"""
Follows what people type, say or upload to the calls of AI services in JavaScript and TypeScript.

The counterpart of llm_apis.py for Python. The code is parsed, never run.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import PurePosixPath
from typing import Iterator, Optional

import tree_sitter_typescript
from tree_sitter import Language, Node, Parser

from .llm_apis import (
    _COUNTRY,
    _ENDPOINT,
    _JS_PACKAGES,
    ABOUT_AN_EMAIL,
    LOCAL,
    UNKNOWN,
    LLMCall,
    Origin,
    SentField,
    _js_providers,
    _known_host,
    _litellm_provider,
    other_host,
    personal_name,
)
from .origins import TEST_FILE, named_origin, says_something, sets_up
from .vendor_resolver import resolve_model_id

SUFFIXES = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".svelte", ".vue")
_MAX_FILES = 500
_MAX_CHARS = 400_000
_MAX_DEPTH = 120
_ROUNDS = 5

_FUNCTIONS = {"function_declaration", "function_expression", "arrow_function", "method_definition",
              "generator_function_declaration", "generator_function", "function"}
_IMPORT = re.compile(r"""(?:\bfrom|\bimport|\brequire\(|\bimport\()\s*['"]([^'"\s]+)['"]""")
# Methods that send content, by the end of their chain
_SINKS = re.compile(
    r"(?:chat\.completions\.(?:create|parse|stream)|responses\.(?:create|parse|stream)|messages\.(?:create|stream)|"
    r"embeddings\.create|audio\.(?:transcriptions|translations)\.create|images\.(?:generate|edit)|moderations\.create|"
    r"threads\.messages\.create|createChatCompletion|createCompletion|createEmbedding|createTranscription|"
    r"generateContent(?:Stream)?|embedContent|"
    r"textGeneration(?:Stream)?|chatCompletion(?:Stream)?|featureExtraction|automaticSpeechRecognition|textToImage)$")
_AI_SDK = {"generateText", "streamText", "generateObject", "streamObject", "embed", "embedMany", "generateImage",
           "experimental_generateImage", "experimental_transcribe", "transcribe", "createAgentUIStreamResponse",
           "createAgentUIStream", "pipeAgentUIStreamToResponse"}
_BEDROCK = re.compile(r"^(?:InvokeModel(?:WithResponseStream)?|Converse(?:Stream)?)Command$")
_CHAIN = {"invoke", "stream", "call", "predict", "batch", "run", "streamEvents", "generate", "sendMessage", "send",
          "sendMessageStream", "embedQuery", "embedDocuments", "similaritySearch", "query", "chat", "prompt"}
_MODEL_LIKE = re.compile(r"(?i)(?:llm|model|chain|agent|executor|runnable|chat|assistant|embeddings?|openai|genai|gemini|"
                         r"claude|gpt|graph|workflow|conversation|replicate|ollama|vector_?store)$")
_HTTP = {"fetch", "axios", "got", "ky", "request", "$fetch", "ofetch", "superagent", "fetchWithTimeout", "fetchWithRetry"}
_COMPANY_WORDS = {"openai": "OpenAI", "anthropic": "Anthropic", "gemini": "Google", "groq": "Groq", "mistral": "Mistral AI", "deepseek": "DeepSeek",
                  "openrouter": "OpenRouter", "cohere": "Cohere", "elevenlabs": "ElevenLabs", "deepgram": "Deepgram", "perplexity": "Perplexity"}
_COMPANY_WORD = re.compile(rf"(?i)(?<![a-z])(?:{'|'.join(_COMPANY_WORDS)})(?=_?(?:api|url|base|config|endpoint|host))")
_NOT_CONTENT = {
    "model", "temperature", "max_tokens", "maxTokens", "max_completion_tokens", "maxOutputTokens", "top_p", "topP",
    "stream", "headers", "method", "signal", "tools", "tool_choice", "toolChoice", "response_format", "schema",
    "apiKey", "abortSignal", "seed", "stop", "n", "voice", "size", "quality", "generationConfig", "safetySettings",
    "providerOptions", "modelId", "contentType", "accept", "store", "reasoning_effort", "timeout", "maxRetries",
}
# ── where content comes in ────────────────────────────────────────────────────
_REQUEST = {"req", "request", "ctx", "context", "c", "event", "evt", "e"}
_REQUEST_PARTS = {"body", "json", "formData", "text", "rawBody", "parseBody", "arrayBuffer", "file", "files", "valid"}
_CHAT_EVENT = re.compile(
    r"(?i)^(?:message(?:s?\.upsert|_create|Create|s)?|text|chat(?:[-_:. ]?message)?|app_mention|interactionCreate|"
    r"new[-_:]?message|send[-_:]?message|user[-_:]?(?:message|input)|question|query|prompt|ask|audio\w*|voice|transcript\w*|"
    r"photo|document|data|speech|result)$")
_CHAT_METHODS = {"on", "once", "onText", "command", "hears", "message", "event", "addEventListener", "onMessage",
                 "onCall", "onmessage", "handle", "addHandler", "action", "listen", "app_mention"}
_CHAT_LIBRARY = re.compile(r"(?i)discord|telegr|whatsapp|baileys|slack|grammy|wechaty|@line/|botbuilder|tmi\.js|matrix-|messenger")
_CHAT_CALLS = {"simpleParser", "downloadMedia", "downloadMediaMessage", "getSelection", "getUserMedia"}
_PAGE = {"innerText", "textContent", "innerHTML", "outerHTML"}
_UPLOADS = re.compile(r"(?i)^(?:pdf-?parse|pdfParse|extractText\w*|readAs(?:Text|DataURL|ArrayBuffer)|parsePdf|getDocument)$")
_VOICE = re.compile(r"(?i)^transcribe\w*$|^(?:get|fetch|start)_?transcri(?:pt|bing)\w*$|^MediaRecorder$|^(?:webkit)?SpeechRecognition$")
_ROUTE_FILE = re.compile(r"(?:^|/)(?:app/.*/route|pages/api/.*|api/.*|server/api/.*|routes?/.*|controllers?/.*)\.\w+$")


_SERVER = re.compile(
    r"\b(?:express|fastify|hono|koa|elysia|polka|restify|NextRequest|NextApiRequest|VercelRequest|IncomingMessage|"
    r"APIGateway\w*|createServer|onRequest|onCall)\b|Deno\.serve|Bun\.serve|\breq\s*,\s*res\b|\brequest\s*,\s*(?:reply|response|env)\b|"
    r"\b(?:app|router|server|api|routes?)\.(?:post|put|use|all|patch)\(|"
    r"function\s+(?:POST|PUT|PATCH|handler|onRequestPost)\b|(?:POST|handler)\s*=|addEventListener\(['\"]fetch|@(?:Body|Post|Req)\(")


@dataclass
class _Value:
    """What an expression may contain."""
    origins: dict[str, Origin] = field(default_factory=dict)
    named: dict[str, Origin] = field(default_factory=dict)         # by the name alone
    fields: dict[str, SentField] = field(default_factory=dict)
    params: set[tuple[int, str]] = field(default_factory=set)      # (position, name) of the function's own
    undetermined: bool = False

    def add(self, other: _Value, with_params: bool = True) -> None:
        self.origins = self.origins | {k: v for k, v in other.origins.items() if k not in self.origins}
        self.fields = other.fields | self.fields
        self.named = other.named | self.named
        if with_params:
            self.params |= other.params
        self.undetermined |= other.undetermined


class _Function:
    def __init__(self, file: _File, node: Optional[Node], name: str, parent: Optional[_Function]):
        self.file, self.node, self.name, self.parent = file, node, name, parent
        self.values: dict[str, list[tuple[Node, str]]] = {}       # name → (value, key taken from it)
        self.params: dict[str, tuple[int, str]] = {}              # name → (position, key when destructured)
        self.param_kind: dict[int, str] = {}                      # position → kind, for handlers
        self.returns: list[Node] = []
        self.calls: list[Node] = []
        self.reads: list[Node] = []
        self.sent: dict[tuple[int, str], _Client] = {}            # parameters that reach an AI service
        self.server_action = False

    def lookup(self, name: str) -> Optional[_Function]:
        scope: Optional[_Function] = self
        while scope:
            if name in scope.values or name in scope.params:
                return scope
            scope = scope.parent
        return None


@dataclass
class _Client:
    provider: str
    model: Optional[str] = None
    host: str = ""


@lru_cache(maxsize=2)
def _parser(typescript: bool) -> Parser:
    # The TSX grammar also reads JavaScript and JSX; only "<T>value" casts need the other one
    return Parser(Language(tree_sitter_typescript.language_typescript() if typescript
                           else tree_sitter_typescript.language_tsx()))


def _text(node: Optional[Node]) -> str:
    return node.text.decode("utf-8", "ignore") if node is not None and node.text else ""


def _string(node: Optional[Node]) -> str:
    """The text written in a string or template, without what is computed."""
    if node is None:
        return ""
    if node.type in ("string", "template_string"):
        return "".join(_text(c) if c.type in ("string_fragment", "escape_sequence") else "\0" for c in node.named_children)
    return ""


def _chain(node: Optional[Node]) -> str:
    """"client.chat.completions.create"; what is called on the way is kept as its name."""
    parts: list[str] = []
    while node is not None:
        if node.type == "member_expression":
            parts.append(_text(node.child_by_field_name("property")))
            node = node.child_by_field_name("object")
        elif node.type in ("call_expression", "subscript_expression"):
            node = node.child_by_field_name("function") or node.child_by_field_name("object")
        elif node.type in ("await_expression", "parenthesized_expression", "non_null_expression", "as_expression",
                           "satisfies_expression"):
            node = node.named_children[0] if node.named_children else None
        elif node.type == "new_expression":
            node = node.child_by_field_name("constructor")
        else:
            parts.append(_text(node) if node.type in ("identifier", "this", "super") else "")
            break
    return ".".join(reversed(parts))


class _File:
    def __init__(self, path: str, text: str):
        self.path = path
        if path.endswith((".svelte", ".vue")):
            # Keep the line numbers: everything outside <script> becomes empty lines
            scripts = [m.span(1) for m in re.finditer(r"<script[^>]*>([\s\S]*?)</script>", text)]
            text = "".join(c if c == "\n" or any(a <= i < b for a, b in scripts) else " " for i, c in enumerate(text))
        self.text = text
        self.tree = _parser(path.endswith((".ts", ".mts", ".cts"))).parse(text.encode("utf-8"))
        self.imports: dict[str, tuple[str, str]] = {}        # local name → (module, name there)
        self.functions: list[_Function] = []
        self.providers = [u.provider for u in _js_providers(path, text)]
        self.server = bool(re.search(r"""^\s*['"]use server['"]""", text, re.M))
        self.from_github = bool(re.search(r"(?i)x-(?:github|gitlab|gitea)-(?:event|token)|probot|@actions/(?:core|github)", text))
        # request.body is what someone sent only where requests are received
        self.serves = bool(_SERVER.search(text)) or bool(_ROUTE_FILE.search(path))
        self.about_authors = bool(re.search(r"--line-porcelain|git\", \[?\"blame|author-mail|--pretty=|--format=%|git log|git config user", text))
        self.about_videos = bool(re.search(r"(?i)youtube", text))
        self.chat_library = bool(_CHAT_LIBRARY.search(" ".join(_IMPORT.findall(text))))
        self.setters: dict[str, str] = {}                    # setInput → input
        self.states: dict[str, _Function] = {}               # input → where it is declared
        self.props: list[tuple[str, str]] = []               # (name given to a component, function)
        self.default = ""                                    # export default run
        self.top = _Function(self, None, "", None)
        self._collect(self.tree.root_node, self.top)

    # ── collection ────────────────────────────────────────────────────────────

    def _collect(self, node: Node, scope: _Function) -> None:
        self.functions.append(scope)
        stack = list(reversed(node.named_children))
        while stack:
            child = stack.pop()
            kind = child.type
            if kind in _FUNCTIONS:
                self._function(child, scope)
                continue
            if kind in ("interface_declaration", "type_alias_declaration", "type_annotation", "comment"):
                continue
            if kind == "import_statement":
                self._import(child)
                continue
            if kind == "variable_declarator":
                self._declare(child, scope)
            elif kind in ("assignment_expression", "augmented_assignment_expression"):
                left, right = child.child_by_field_name("left"), child.child_by_field_name("right")
                if left is not None and right is not None:
                    self._bind(left, right, scope)
            elif kind == "for_in_statement":
                left, right = child.child_by_field_name("left"), child.child_by_field_name("right")
                if left is not None and right is not None:
                    self._bind(left, right, scope)
            elif kind == "return_statement" and child.named_children:
                scope.returns.append(child.named_children[0])
            elif kind in ("call_expression", "new_expression"):
                scope.calls.append(child)
                self._note_call(child, scope)
            elif kind == "member_expression":
                scope.reads.append(child)
            elif kind == "jsx_attribute" and len(child.named_children) == 2:          # onSend={handleSend}
                given = child.named_children[1].named_children
                if given and given[0].type == "identifier":
                    self.props.append((_text(child.named_children[0]), _text(given[0])))
            elif kind == "export_statement" and (d := child.child_by_field_name("value")) is not None and d.type == "identifier":
                self.default = _text(d)
            elif kind == "public_field_definition" and child.child_by_field_name("value") is not None:
                self.top.values.setdefault("this." + _text(child.child_by_field_name("name")), []).append(
                    (child.child_by_field_name("value"), ""))
            stack.extend(reversed(child.named_children))

    def _function(self, node: Node, scope: _Function) -> None:
        name = _text(node.child_by_field_name("name"))
        parent = node.parent
        while parent is not None and parent.type in ("parenthesized_expression", "as_expression", "satisfies_expression"):
            parent = parent.parent
        if not name and parent is not None:
            if parent.type == "variable_declarator":
                name = _text(parent.child_by_field_name("name"))
            elif parent.type == "pair":
                name = _text(parent.child_by_field_name("key"))
            elif parent.type == "assignment_expression":
                name = _chain(parent.child_by_field_name("left")).rpartition(".")[2]
            elif parent.type == "public_field_definition":
                name = _text(parent.child_by_field_name("name"))
            elif parent.type == "arguments" and parent.parent is not None and parent.parent.parent is not None:
                # const send = useCallback(async () => {...}); export const x = handler(async () => ...)
                holder = parent.parent.parent
                if holder.type == "variable_declarator":
                    name = _text(holder.child_by_field_name("name"))
        if not name and parent is not None and parent.type == "export_statement":
            name = PurePosixPath(self.path).stem
        inner = _Function(self, node, name, scope)
        inner.server_action = self.server or "use server" in _text(node.child_by_field_name("body"))[:40]
        params = node.child_by_field_name("parameters") or node.child_by_field_name("parameter")
        items = [] if params is None else [params] if params.type == "identifier" else params.named_children
        for i, p in enumerate(c for c in items if c.type != "comment"):
            target = p.child_by_field_name("pattern") or p
            if target.type == "assignment_pattern":
                target = target.child_by_field_name("left") or target
            for local, key in _names(target):
                inner.params[local] = (i, key)
            decorated = _text(p)
            if re.match(r"@(?:Body|MessageBody|UploadedFiles?)\b", decorated):
                inner.param_kind[i] = "file" if "File" in decorated[:15] else "typed"
        self._handler(inner, node, parent)
        body = node.child_by_field_name("body")
        if body is not None:
            if body.type != "statement_block":
                inner.returns.append(body)
                if body.type in ("call_expression", "new_expression"):
                    inner.calls.append(body)
                    self._note_call(body, inner)
            self._collect(body, inner)

    def _handler(self, inner: _Function, node: Node, parent: Optional[Node]) -> None:
        """Mark the parameters that a chat library or a framework fills with what someone sent."""
        if inner.name == "handler" and "exports" in _text(parent)[:20] and parent is not None \
                and parent.type == "assignment_expression":
            inner.param_kind[0] = "typed"            # AWS Lambda
        if inner.name == "handler" and parent is not None and parent.type == "pair" and "_generated/server" in self.text:
            holder = parent.parent.parent if parent.parent is not None else None       # Convex: action({ args, handler })
            called = _text(holder.parent.child_by_field_name("function")) if holder is not None and holder.parent else ""
            if called in ("action", "mutation", "query"):
                inner.param_kind[1] = "typed"
            return
        if parent is None or parent.type != "arguments" or parent.parent is None:
            return
        call = parent.parent
        chain = _chain(call.child_by_field_name("function"))
        method = chain.rpartition(".")[2]
        first = _string(parent.named_children[0]) if parent.named_children else ""
        if chain in ("ipcMain.handle", "ipcMain.on"):
            inner.param_kind[1] = "typed"            # from the window of a desktop app
        elif method in _CHAT_METHODS and "." in chain and (
                method in ("on", "once", "addEventListener", "onText", "onCall", "onMessage") or self.chat_library):
            named_event = first if parent.named_children and parent.named_children[0].type == "string" else ""
            if method in ("on", "once", "addEventListener", "event", "handle"):
                if not _CHAT_EVENT.match(named_event) or chain.startswith(("process.", "res.", "stream.", "rl.", "child")):
                    return
                if named_event in ("data", "result") and not re.search(r"(?i)ws|socket|conn|recogni", chain):
                    return
            for i in range(3):
                inner.param_kind.setdefault(i, "voice" if re.search(r"(?i)audio|voice|speech", named_event) else "message")
        elif method in ("mutation", "query", "subscription") and ".input" in f".{chain}":
            inner.param_kind[0] = "typed"            # tRPC: ({ input }) => ...
        elif chain.endswith(("onMessage.addListener", "onMessageExternal.addListener", "onConnect.addListener")):
            inner.param_kind[0] = "typed"            # from the page or popup of a browser extension
        elif method == "action" and "Client" in chain:
            inner.param_kind[0] = "typed"

    def _import(self, node: Node) -> None:
        module = _string(node.child_by_field_name("source"))
        for c in _walk(node):
            if c.type == "import_specifier":
                name = _text(c.child_by_field_name("name"))
                self.imports[_text(c.child_by_field_name("alias")) or name] = (module, name)
            elif c.type == "namespace_import":
                self.imports[_text(c.named_children[0])] = (module, "*")
            elif c.type == "import_clause" and c.named_children and c.named_children[0].type == "identifier":
                self.imports[_text(c.named_children[0])] = (module, "default")

    def _declare(self, node: Node, scope: _Function) -> None:
        target, value = node.child_by_field_name("name"), node.child_by_field_name("value")
        if target is None or value is None:
            return
        if value.type == "call_expression" and _text(value.child_by_field_name("function")) == "require":
            module = _string((value.child_by_field_name("arguments") or value).named_children[0]
                             if (value.child_by_field_name("arguments") or value).named_children else None)
            for local, key in _names(target):
                self.imports[local] = (module, key or "default")
            return
        if target.type == "array_pattern" and "useState" in _text(value)[:20] and len(target.named_children) == 2:
            state, setter = map(_text, target.named_children)
            self.setters[setter] = state
            self.states[state] = scope
        if value.type in _FUNCTIONS:
            return
        self._bind(target, value, scope)

    def _bind(self, target: Node, value: Node, scope: _Function) -> None:
        loaded = re.match(r"""\(?(?:await\s+)?(?:require|import)\(\s*['"]([^'"]+)['"]\s*\)\)?(?:\.default)?$""", _text(value)[:200])
        if loaded and target.type == "identifier":              # OpenAI = require("openai").default
            self.imports[_text(target)] = (loaded[1], "default")
            return
        if target.type == "member_expression":
            chain = _chain(target)
            if chain.startswith("this."):
                self.top.values.setdefault(chain, []).append((value, ""))
            else:
                scope.values.setdefault(chain.partition(".")[0], []).append((value, ""))
            return
        for local, key in _names(target):
            owner = scope.lookup(local) or scope
            owner.values.setdefault(local, []).append((value, key))

    def _note_call(self, call: Node, scope: _Function) -> None:
        chain = _chain(call.child_by_field_name("function") or call.child_by_field_name("constructor"))
        arguments = call.child_by_field_name("arguments")
        given = arguments.named_children if arguments is not None else []
        method = chain.rpartition(".")[2]
        # messages.push({...}), formData.append("file", audio)
        if method in ("push", "unshift", "append", "set") and given and "." in chain:
            name = chain.rpartition(".")[0]
            owner = self.top if name.startswith("this.") else scope.lookup(name.partition(".")[0]) or scope
            owner.values.setdefault(name if name.startswith("this.") else name.partition(".")[0], []).append((given[-1], ""))
        if chain in self.setters and given:
            state = self.setters[chain]
            (scope.lookup(state) or scope).values.setdefault(state, []).append((given[0], ""))


def _names(target: Node, key: str = "") -> Iterator[tuple[str, str]]:
    """(local name, key it is taken from) of a variable, or of each part of a pattern."""
    kind = target.type
    if kind in ("identifier", "shorthand_property_identifier_pattern", "shorthand_property_identifier"):
        yield _text(target), key or (_text(target) if kind.startswith("shorthand") else "")
    elif kind == "pair_pattern":
        yield from _names(target.child_by_field_name("value") or target, _text(target.child_by_field_name("key")))
    elif kind in ("object_assignment_pattern", "assignment_pattern"):
        left = target.child_by_field_name("left")
        if left is not None:
            yield from _names(left, key)
    elif kind in ("object_pattern", "array_pattern", "rest_pattern"):
        for c in target.named_children:
            yield from _names(c, key if kind == "array_pattern" else "")


def _walk(node: Node) -> Iterator[Node]:
    stack = [node]
    while stack:
        n = stack.pop()
        yield n
        stack.extend(reversed(n.named_children))


# ── the project ───────────────────────────────────────────────────────────────

class _Project:
    def __init__(self, files: dict[str, _File]):
        self.files = files
        self._depth = 0
        self._values: dict[tuple, _Value] = {}       # what was already followed
        self._running: set[tuple] = set()
        self._targets: dict[tuple[str, int], list[_Function]] = {}
        self.by_name: dict[str, list[_Function]] = {}
        for f in files.values():
            for fn in f.functions:
                if fn.name:
                    self.by_name.setdefault(fn.name, []).append(fn)
        self.props: dict[str, list[_Function]] = {}
        for f in files.values():
            for prop, given in f.props:
                known = [x for x in self.by_name.get(given, []) if x.file is f] or self.by_name.get(given, [])[:1]
                self.props.setdefault(prop, []).extend(x for x in known if x not in self.props.get(prop, []))
        # Set in one component, kept in another: setInput(e.target.value) with the state in a context
        self.set_elsewhere: dict[tuple[str, str], list[tuple[Node, _Function]]] = {}
        homes: dict[str, list[_File]] = {}
        for f in files.values():
            for setter in f.setters:
                homes.setdefault(setter, []).append(f)
        for f in files.values():
            for fn in f.functions:
                for call in fn.calls:
                    setter = _text(call.child_by_field_name("function"))
                    if setter in homes and setter not in f.setters and len(homes[setter]) == 1:
                        given = call.child_by_field_name("arguments")
                        if given is not None and given.named_children:
                            home = homes[setter][0]
                            self.set_elsewhere.setdefault((home.path, home.setters[setter]), []).append(
                                (given.named_children[0], fn))
        self.langchain = any(re.match(r"@?langchain|llamaindex|@mastra|@openai/agents", m)
                             for f in files.values() for m, _ in f.imports.values())
        self.known = {p for f in files.values() for p in f.providers} - {LOCAL, UNKNOWN}

    def module(self, file: _File, spec: str) -> Optional[_File]:
        path = resolve(file.path, spec, self.files)
        return self.files.get(path) if path else None

    def target(self, file: _File, call: Node) -> list[_Function]:
        """Functions of the project that a call runs."""
        mark = (file.path, call.id)
        if mark not in self._targets:
            self._targets[mark] = self._target(file, call)
        return self._targets[mark]

    def _target(self, file: _File, call: Node) -> list[_Function]:
        callee = call.child_by_field_name("function")
        chain = _chain(callee)
        root, _, method = chain.rpartition(".")
        if not root:
            if method in file.imports:
                module, name = file.imports[method]
                home = self.module(file, module)
                if home:
                    wanted = (home.default or PurePosixPath(home.path).stem) if name == "default" else name
                    found = [f for f in home.functions if f.name in (wanted, method)]
                    return found[:1] or [f for f in self.by_name.get(method, [])][:1]
                return []
            here = [f for f in file.functions if f.name == method][:1]
            if not here and len(method) > 6 and method not in _COMMON and not method.startswith("set"):
                elsewhere = self.by_name.get(method, [])          # <Form generateResponse={generateResponse} />
                if len(elsewhere) == 1:
                    return elsewhere
            if not here and len(self.props.get(method, [])) <= 4:
                return self.props.get(method, [])
            return here
        first = root.partition(".")[0]
        if first in file.imports and root == first:
            home = self.module(file, file.imports[first][0])
            if home is None:
                return []
            return [f for f in home.functions if f.name == method][:1]
        if method in _COMMON:
            return [f for f in file.functions if f.name == method][:1] if root == "this" else []
        defined = self.by_name.get(method, [])
        return defined if len(defined) <= 4 else []

    # ── AI calls ──────────────────────────────────────────────────────────────

    def written(self, node: Optional[Node], fn: _Function, depth: int = 0) -> str:
        """The part of a string that is in the code: `${base}/chat/completions`."""
        if node is None or depth > 5:
            return ""
        if node.type in ("string", "template_string"):
            out = _string(node)
            if node.type == "template_string":
                for c in node.named_children:
                    if c.type == "template_substitution" and c.named_children:
                        out = out.replace("\0", self.written(c.named_children[0], fn, depth + 1), 1)
            return out.replace("\0", "")
        if node.type == "identifier":
            owner = fn.lookup(_text(node))
            if owner and _text(node) in owner.values:
                return " ".join(self.written(v, owner, depth + 1) for v, _ in owner.values[_text(node)][:4])
            if _text(node) in fn.file.imports:
                home = self.module(fn.file, fn.file.imports[_text(node)][0])
                if home:
                    return " ".join(self.written(v, home.top, depth + 1) for v, _ in home.top.values.get(
                        fn.file.imports[_text(node)][1], [])[:4])
        if node.type == "member_expression" and _chain(node).startswith("this."):
            return " ".join(self.written(v, fn, depth + 1) for v, _ in fn.file.top.values.get(_chain(node), [])[:4])
        if node.type == "member_expression":                # ENDPOINTS.openai
            owner = fn.lookup(_text(node.child_by_field_name("object")))
            key, name = _text(node.child_by_field_name("property")), _text(node.child_by_field_name("object"))
            if owner is None and name in fn.file.imports and (home := self.module(fn.file, fn.file.imports[name][0])):
                owner, name = home.top, fn.file.imports[name][1]
            return " ".join(self.written(p.child_by_field_name("value"), owner, depth + 1)
                            for v, _ in (owner.values.get(name, []) if owner else [])
                            for p in v.named_children if v.type == "object" and p.type == "pair"
                            and _text(p.child_by_field_name("key")).strip("'\"") == key)
        if node.type in ("binary_expression", "ternary_expression", "parenthesized_expression", "new_expression",
                         "arguments", "object", "pair", "subscript_expression"):
            return " ".join(self.written(c, fn, depth + 1) for c in node.named_children)
        if node.type == "call_expression":
            return " ".join(self.written(v, t, depth + 1) for t in self.target(fn.file, node)[:1] for v in t.returns[:3])
        return ""

    def sink(self, call: Node, fn: _Function) -> Optional[tuple[_Client, list[Node]]]:
        """(who receives it, content) when a call sends something to an AI service."""
        callee = call.child_by_field_name("function") or call.child_by_field_name("constructor")
        arguments = call.child_by_field_name("arguments")
        if callee is None or arguments is None:
            return None
        given = [c for c in arguments.named_children if c.type != "comment"]
        chain = _chain(callee)
        root, _, method = chain.rpartition(".")
        file = fn.file
        model = self._model(given, fn)

        if call.type == "new_expression":
            return (_Client("AWS (Bedrock)", model), given) if _BEDROCK.match(chain) else None
        if method in _AI_SDK and (file.imports.get(method, ("",))[0] in ("ai", "@ai-sdk/rsc", "ai/rsc") or
                                  file.imports.get(root, ("",))[0] == "ai"):
            return _Client(self._sdk_provider(given, fn), model), given
        if method == "run" and (file.imports.get(root, ("",))[0] == "replicate" or root.lower().endswith("replicate")):
            return _Client("Replicate", model), given[1:]
        if method == "run" and re.search(r"(?i)(?:^|\.)ai$", root) and len(given) > 1:       # env.AI.run("@cf/...", {...})
            return _Client("Cloudflare (Workers AI)", model or self.written(given[0], fn) or None), given[1:]
        if method == "send" and given and given[0].type == "new_expression":
            return None                        # client.send(new ConverseCommand()): the command is the call
        if _SINKS.search(chain):
            if method == "create" and chain.endswith("messages.create") and re.search(r"(?i)twilio|sms", chain + " ".join(
                    m for m, _ in file.imports.values())) and "Anthropic" not in file.providers:
                return None
            return _Client(self._provider(chain, fn), model), given
        posts = len(given) > 1 and given[1].type == "object" and re.search(r"\bbody\b", _text(given[1]))
        if given and (method in _HTTP or root in _HTTP or root.endswith(tuple(_HTTP)) or method in ("post", "request")
                      or posts):
            url = self.written(given[0], fn) if given[0].type != "object" else ""
            if given[0].type == "object":                  # axios({ url, data })
                url = " ".join(self.written(p.child_by_field_name("value"), fn) for p in given[0].named_children
                               if p.type == "pair" and _text(p.child_by_field_name("key")) in ("url", "baseURL"))
            if "//" not in url and not url.strip().startswith("/") and (word := _COMPANY_WORD.search(_text(given[0])[:80])):
                return _Client(_COMPANY_WORDS[word[0].lower()], model), given[1:] or given        # fetch(GEMINI_CONFIG.getUrl("chat"), {...})
            provider = next((p for part in url.split() if (p := _known_host(part))), None) or (                LOCAL if re.search(r"//(?:localhost|127\.0\.0\.1|0\.0\.0\.0)", url) else None)
            if provider and not re.search(r"/models/?$|/key$|\.html|/docs", url):
                return _Client(provider, model), given if given[0].type == "object" else given[1:]
            sent = given if given[0].type == "object" else given[1:]
            hosts = [p for p in fn.file.providers if p not in (LOCAL, UNKNOWN)]
            if not url.strip() and sent and method in _HTTP and hosts and re.search(r"\bbody\b", _text(sent[0])):
                # An address chosen elsewhere, in a file that holds the addresses of AI services
                return _Client(hosts[0] if len(hosts) == 1 else UNKNOWN, model), sent
            by_key = "choices[0].message" in file.text or re.search(r"(?i)env\.\w*(OPENAI|ANTHROPIC|GROQ|GEMINI|MISTRAL|DEEPSEEK|OPENROUTER)\w*(?:KEY|TOKEN)", file.text)
            if by_key and not url.strip() and sent and method in _HTTP and re.search(r"\bbody\b", _text(sent[0])):
                return _Client(UNKNOWN, model), sent       # fetch(process.env.API_URL, ...) with the key of an AI service
            if _ENDPOINT.search(url) or not url.strip().startswith("/") and self._looks_like_chat(sent, fn):
                return _Client(UNKNOWN, model, other_host(url)), sent
        if len(given) > 1 and _ENDPOINT.search(file.text):         # providerFetch(name, `${base}/chat/completions`, {...})
            for i, a in enumerate(given[:3]):
                if a.type in ("string", "template_string") and _ENDPOINT.search(self.written(a, fn)):
                    return _Client(UNKNOWN, model), given[i + 1:]
        if method in _CHAIN and root and given:
            last = root.rpartition(".")[2]
            package = self._made_by(root, fn)
            if package:
                return _Client(package, model), given
            langchain = any("langchain" in m or m in ("ollama", "llamaindex", "@mastra/core", "ai", "@openai/agents") for m, _ in file.imports.values())
            if (langchain or file.providers or self.langchain and root.partition(".")[0] in file.imports) and _MODEL_LIKE.search(last) and method not in ("query", "send", "prompt"):
                return _Client(self._provider(chain, fn), model), given
        return None

    def _looks_like_chat(self, sent: list[Node], fn: _Function) -> bool:
        """Whether a request has the form of a chat API: { model, messages: [{ role, content }] }."""
        texts = [_text(a) for a in sent]
        for a in sent:
            for n in _walk(a):
                if n.type in ("identifier", "shorthand_property_identifier"):
                    owner = fn.lookup(_text(n))
                    if owner:
                        texts += [_text(v) for v, _ in owner.values.get(_text(n), [])[:4]]
        code = " ".join(t[:4000] for t in texts)
        return bool(re.search(r"\bmessages\b", code) and re.search(r"\bmodel\b", code) and re.search(r"\brole\b|temperature|max_tokens", code)
                    or re.search(r"\bcontents\b", code) and re.search(r"\bparts\b", code))

    def _made_by(self, name: str, fn: _Function, depth: int = 0) -> Optional[str]:
        """Provider of the client that a variable holds: const chat = model.startChat()."""
        if depth > 5:
            return None
        root = name.partition(".")[0]
        if name.startswith("this."):
            values = [(v, fn) for v, _ in fn.file.top.values.get(name, []) or fn.file.top.values.get(".".join(name.split(".")[:2]), [])]
        else:
            owner = fn.lookup(root)
            values = [(v, owner) for v, _ in owner.values.get(root, [])] if owner else []
            if not values and root in fn.file.imports:
                module, original = fn.file.imports[root]
                home = self.module(fn.file, module)
                if home:
                    values = [(v, home.top) for v, _ in home.top.values.get(original, [])]
        for value, owner in values:
            while value.type == "await_expression" and value.named_children:
                value = value.named_children[0]
            while value.type == "call_expression" and _chain(value).endswith((".catch", ".then", ".finally")):
                value = value.child_by_field_name("function").child_by_field_name("object")
            chain = _chain(value)
            if chain == "WebSocket" or chain.endswith(".WebSocket"):          # new WebSocket("wss://api.openai.com/...")
                provider = _known_host(self.written((value.child_by_field_name("arguments") or value).named_children[0], owner))
                if provider:
                    return provider
            made = chain.partition(".")[0]
            module = owner.file.imports.get(made, ("",))[0]
            provider = next((p for m, p in _JS_PACKAGES.items() if module == m or module.startswith(m + "/")), None)
            if provider:
                url = self.written(value.child_by_field_name("arguments"), owner)
                other = next((p for part in url.split() if (p := _known_host(part))), None)
                return other or (UNKNOWN if provider == "OpenAI" and re.search(r"baseU(?:RL|rl)", _text(value)) else provider)
            for a in _walk(value) if ".pipe" in f".{chain}" else ():          # prompt.pipe(model).pipe(parser)
                if a.type == "identifier" and _text(a) not in (root, made):
                    found = self._made_by(_text(a), owner, depth + 1)
                    if found:
                        return found
            if made and made != root:
                found = self._made_by(made, owner, depth + 1)
                if found:
                    return found
            if value.type == "call_expression":
                for f in self.target(owner.file, value)[:1]:
                    for r in f.returns[:3]:
                        found = self._made_by(_chain(r), f, depth + 1) if _chain(r) else None
                        if found:
                            return found
        return None

    def _provider(self, chain: str, fn: _Function) -> str:
        made = self._made_by(chain.rpartition(".")[0], fn)
        if made:
            return made
        here = [p for p in fn.file.providers if p != UNKNOWN]
        if "messages." in chain and "Anthropic" in here:
            return "Anthropic"
        if "enerateContent" in chain and (not here or "Google" in here):
            return "Google"
        outside = [p for p in here if p != LOCAL]
        if len(outside) == 1:
            return outside[0]
        if here and not outside:
            return LOCAL
        return next(iter(self.known)) if len(self.known) == 1 else UNKNOWN

    def _sdk_provider(self, given: list[Node], fn: _Function) -> str:
        """Vercel AI SDK: generateText({ model: openai("gpt-4o") })."""
        for value in (p.child_by_field_name("value") for a in given if a.type == "object" for p in a.named_children
                      if p.type == "pair" and _text(p.child_by_field_name("key")) == "model"):
            root = _chain(value).partition(".")[0]
            module = fn.file.imports.get(root, ("",))[0]
            provider = next((p for m, p in _JS_PACKAGES.items() if module == m), None) or (
                self._made_by(root, fn) if root else None)
            if provider:
                return provider
            if "/" in _string(value):
                return _litellm_provider(_string(value))
        return self._provider("", fn)

    def _model(self, given: list[Node], fn: _Function) -> Optional[str]:
        for a in given:
            for p in a.named_children if a.type == "object" else []:
                if p.type == "pair" and _text(p.child_by_field_name("key")) in ("model", "modelId"):
                    value = p.child_by_field_name("value")
                    if value is not None and value.type == "call_expression":      # openai("gpt-4o")
                        inner = value.child_by_field_name("arguments")
                        value = inner.named_children[0] if inner is not None and inner.named_children else None
                    name = self.written(value, fn).strip()
                    return name if name and " " not in name else None
        return None

    # ── what a value contains ─────────────────────────────────────────────────

    def trace(self, node: Optional[Node], fn: _Function, key: str = "") -> _Value:
        if node is None:
            return _Value()
        mark = (fn.file.path, node.id, id(fn), key)
        if mark in self._values:
            return self._values[mark]
        if mark in self._running:                    # a = f(a)
            return _Value()
        if self._depth > _MAX_DEPTH:                 # gave up: never report that as "fixed"
            return _Value(undetermined=True)
        self._depth += 1
        self._running.add(mark)
        try:
            value = self._trace(node, fn, key)
        finally:
            self._depth -= 1
            self._running.discard(mark)
        self._values[mark] = value
        return value

    def _trace(self, node: Optional[Node], fn: _Function, key: str) -> _Value:
        out = _Value()
        kind = node.type

        if kind in ("string", "number", "true", "false", "null", "undefined", "regex", "comment", "type_annotation"):
            return out
        if kind in ("identifier", "shorthand_property_identifier"):
            return self._trace_name(node, fn, key)
        if kind == "member_expression":
            return self._trace_member(node, fn, key)
        if kind in ("call_expression", "new_expression"):
            return self._trace_call(node, fn, key)
        if kind == "object":
            for p in node.named_children:
                name = _text(p.child_by_field_name("key")).strip("'\"") if p.type == "pair" else (
                    _text(p) if p.type == "shorthand_property_identifier" else "")
                if name in _NOT_CONTENT:
                    continue
                value = p.child_by_field_name("value") if p.type == "pair" else p
                if name and value is not None and value.type not in ("string", "object", "array") and self._field(
                        out, p, name, fn):
                    continue
                out.add(self.trace(value, fn))
            return out
        if kind == "ternary_expression":
            out.add(self.trace(node.child_by_field_name("consequence"), fn))
            out.add(self.trace(node.child_by_field_name("alternative"), fn))
            return out
        if kind == "binary_expression" and re.search(r"[=<>]", _text(node.child_by_field_name("operator"))):
            return out
        if kind == "subscript_expression":
            index = _string(node.child_by_field_name("index"))
            if index and self._field(out, node, index, fn):
                return out
            return self.trace(node.child_by_field_name("object"), fn, index or key)
        if kind in _FUNCTIONS:                             # a callback given to map()
            inner = next((f for f in fn.file.functions if f.node is not None and f.node.id == node.id), None)
            if inner:
                for r in inner.returns:
                    out.add(self.trace(r, inner), with_params=False)
            return out
        same = kind in ("await_expression", "parenthesized_expression", "as_expression", "non_null_expression",
                        "satisfies_expression")
        for c in node.named_children:
            out.add(self.trace(c, fn, key if same else ""))
        return out

    def _origin(self, out: _Value, node: Node, kind: str, fn: _Function, key: str = "") -> None:
        if fn.file.from_github and kind in ("typed", "file"):
            out.undetermined = True
        elif key and sets_up(key):
            out.undetermined = True               # { repoUrl } = req.body
        elif key and kind == "typed" and re.search(r"(?i)audio|voice|speech", key):
            self._origin(out, node, "voice", fn)
        elif key and kind == "typed" and re.search(r"(?i)^files?$|image|photo|document|resume|pdf", key):
            self._origin(out, node, "file", fn)
        else:
            out.origins.setdefault(kind, Origin(kind, f"{fn.file.path}:{node.start_point[0] + 1}"))

    def _field(self, out: _Value, node: Node, name: str, fn: _Function, is_key: bool = False) -> bool:
        if fn.file.about_authors and re.match(r"(?i)^(?:author|committer|user)?_?-?(?:e?mail|name)$", name):
            out.undetermined = True          # who wrote a commit, not the users of the system
            return False
        category = personal_name(name, is_key)
        if category is None or name.lower() in ("email", "e_mail", "mail") and ABOUT_AN_EMAIL.search(fn.file.text):
            return False
        out.fields.setdefault(name, SentField(name, category.id, category.label, category.sensitive, "",
                                              f"{fn.file.path}:{node.start_point[0] + 1}"))
        return True

    def _behind(self, out: _Value, node: Optional[Node], fn: _Function, key: str, with_params: bool) -> None:
        """Where a value with a telling name came from: "symptoms" is health data, and it is also what somebody typed."""
        inner = self.trace(node, fn, key)
        for kind, origin in inner.origins.items():
            out.origins.setdefault(kind, origin)
        if with_params:
            out.params |= inner.params

    def _trace_name(self, node: Node, fn: _Function, key: str) -> _Value:
        out, name = _Value(), _text(node)
        built = any(v.type in ("template_string", "string", "binary_expression") for v, _ in fn.values.get(name, []))
        if not built and named_origin(name, _text(fn.node)[:20_000]):
            out.named["typed"] = Origin("typed", f"{fn.file.path}:{node.start_point[0] + 1}", False)
        owner = fn.lookup(name)
        if self._field(out, node, name, fn):
            if owner is not None and name in owner.params:
                position, taken = owner.params[name]
                if owner.param_kind.get(position):
                    self._origin(out, node, owner.param_kind[position], owner, taken or key)
                elif owner is fn:
                    out.params.add((position, taken))
            for value, taken in (owner.values.get(name, [])[:6] if owner is not None else ()):
                self._behind(out, value, owner, taken, owner is fn)
            return out
        if owner is None:
            if name in fn.file.imports:
                module, original = fn.file.imports[name]
                home = self.module(fn.file, module)
                if home and original in home.top.values:
                    for value, k in home.top.values[original][:6]:
                        out.add(self.trace(value, home.top, k), with_params=False)
                    return out
            out.undetermined = name not in ("undefined", "JSON", "Math", "Date", "Object", "Array", "String", "console")
            return out
        if name in owner.params:
            position, taken = owner.params[name]
            kind = owner.param_kind.get(position)
            if kind:
                self._origin(out, node, kind, owner, taken or key)
            elif owner.server_action and owner.name and not sets_up(name) and not re.search(r"(?i)id$", name):
                self._origin(out, node, "typed", owner, taken)
            elif owner is fn or owner.name:
                (out.params.add((position, taken)) if owner is fn else None)
                if owner is not fn:
                    self._from_callers(out, owner, position, taken)
                else:
                    self._iterated(out, owner)
            else:
                self._iterated(out, owner)
        for value, taken in owner.values.get(name, [])[:12]:
            out.add(self.trace(value, owner, taken or key), with_params=owner is fn)
            if owner is not fn:
                inner = self.trace(value, owner, taken or key)
                for position, k in inner.params:
                    self._from_callers(out, owner, position, k)
        if fn.file.states.get(name) is owner:
            for value, setter in self.set_elsewhere.get((fn.file.path, name), [])[:6]:
                out.add(self.trace(value, setter), with_params=False)
        if re.search(r"(?i)recogni", name):
            self._origin(out, node, "voice", fn)
        return out

    def _from_callers(self, out: _Value, owner: _Function, position: int, key: str) -> None:
        """A nested function that uses a parameter of the one around it."""
        out.params.add((-1 - position, f"{id(owner)}|{key}"))
        out.undetermined = True

    def _iterated(self, out: _Value, owner: _Function) -> None:
        """messages.map(m => m.content): the parameter is each message."""
        node = owner.node
        if owner.name or node is None or node.parent is None or node.parent.type != "arguments" or not node.parent.parent:
            return
        callee = node.parent.parent.child_by_field_name("function")
        if callee is not None and callee.type == "member_expression" and owner.parent is not None:
            out.add(self.trace(callee.child_by_field_name("object"), owner.parent), with_params=False)

    def _trace_member(self, node: Node, fn: _Function, key: str) -> _Value:
        out = _Value()
        name = _text(node.child_by_field_name("property"))
        if name != "history" and named_origin(name, _text(fn.node)[:20_000]):
            out.named["typed"] = Origin("typed", f"{fn.file.path}:{node.start_point[0] + 1}", False)
        if self._field(out, node, name, fn):
            self._behind(out, node.child_by_field_name("object"), fn, name, True)
            return out
        chain = _chain(node)
        kind = received(chain, fn.file)
        if not kind and key in ("value", "files") and chain.endswith((".target", ".currentTarget")):
            kind = received(f"{chain}.{key}", fn.file)          # const { name, value } = e.target
        if kind:
            self._origin(out, node, kind, fn, key)
            return out
        if chain.startswith("process.env") or chain.startswith("import.meta"):
            out.undetermined = True
            return out
        if chain.startswith("this."):
            values = fn.file.top.values.get(".".join(chain.split(".")[:2]), [])
            for value, _ in values[:12]:
                out.add(self.trace(value, self._around(value, fn)), with_params=False)
            out.undetermined |= not values
            return out
        return self.trace(node.child_by_field_name("object"), fn, name if key == "" else key)

    def _around(self, node: Node, fn: _Function) -> _Function:
        """The function of the file in which a value is written."""
        inside = [f for f in fn.file.functions if f.node is not None
                  and f.node.start_byte <= node.start_byte and node.end_byte <= f.node.end_byte]
        return min(inside, key=lambda f: f.node.end_byte - f.node.start_byte) if inside else fn.file.top

    def _trace_call(self, node: Node, fn: _Function, key: str) -> _Value:
        out = _Value()
        callee = node.child_by_field_name("function") or node.child_by_field_name("constructor")
        arguments = node.child_by_field_name("arguments")
        given = arguments.named_children if arguments is not None else []
        chain = _chain(callee)
        method = chain.rpartition(".")[2]
        kind = received(chain, fn.file)
        if kind:
            asked = _string(given[0]) if given and method in ("get", "getAll", "getString", "header") else ""
            self._origin(out, node, kind, fn, asked or key)
            return out
        if method == "get" and given and _string(given[0]) and self._field(out, node, _string(given[0]), fn, True):
            return out
        if re.search(r"(?i)anonymi|redact|mask|scrub|sanitiz", method):
            out.undetermined = True
            return out
        if method in ("useState", "useRef", "useMemo", "useCallback"):
            for a in given[:1]:
                out.add(self.trace(a, fn))
            return out
        if method in ("useChat", "useCompletion") and fn.file.imports.get(method, ("",))[0].startswith(("ai", "@ai-sdk")):
            self._origin(out, node, "typed", fn)
            return out
        for target in self.target(fn.file, node):
            for r in target.returns[:8]:
                result = self.trace(r, target)
                out.add(result, with_params=False)
                for position, taken in result.params:
                    out.add(self.trace(_argument(given, position, taken), fn, taken))
        for a in given:
            out.add(self.trace(a, fn))
        if callee is not None and callee.type == "member_expression":
            asked = _string(given[0]) if given and method in ("get", "getAll") else ""      # form.get("file")
            out.add(self.trace(callee.child_by_field_name("object"), fn, asked))
        if method not in _PURE:
            out.undetermined = True
        return out

    # ── the whole project ─────────────────────────────────────────────────────

    def calls(self) -> list[LLMCall]:
        sinks: list[tuple[_Function, Node, _Client, _Value]] = []
        for f in self.files.values():
            for fn in f.functions:
                for call in fn.calls:
                    found = self.sink(call, fn)
                    if found:
                        value = _Value()
                        for c in found[1]:
                            value.add(self.trace(c, fn))
                        sinks.append((fn, call, found[0], value))
                        self._mark(fn, value, found[0])
        # A function that passes its parameter on to an AI service is itself a way out
        passed: list[tuple[_Function, Node, _Client, _Value]] = []
        seen_calls: set[tuple[int, int]] = set()
        for _ in range(_ROUNDS):
            before = sum(len(fn.sent) for f in self.files.values() for fn in f.functions)
            for f in self.files.values():
                for fn in f.functions:
                    for call in fn.calls:
                        for target in self.target(f, call):
                            arguments = call.child_by_field_name("arguments")
                            given = arguments.named_children if arguments is not None else []
                            for (position, key), client in list(target.sent.items()):
                                value = self.trace(_argument(given, position, key), fn, key)
                                self._mark(fn, value, client)
                                if (value.origins or value.fields) and (id(fn), call.id) not in seen_calls:
                                    seen_calls.add((id(fn), call.id))
                                    passed.append((fn, call, client, value))
            if sum(len(fn.sent) for f in self.files.values() for fn in f.functions) == before:
                break
        out = []
        for i, (fn, call, client, value) in enumerate(sinks + passed):
            resolved = resolve_model_id(client.model) if client.model else None
            fields = {k: v for k, v in value.fields.items()}
            if fields and all(v.category in ("address", "online_id") for v in fields.values()):
                fields = {}                    # on their own, an address or an id say little
            content = ("personal" if fields else "user_content" if value.origins else
                       "undetermined" if value.undetermined or value.params else "fixed")
            out.append(LLMCall(
                file=fn.file.path, line=call.start_point[0] + 1, provider=client.provider,
                country=_COUNTRY.get(client.provider), model=client.model,
                floating_alias=resolved.floating_alias if resolved and resolved.resolved else None,
                content=content, fields=list(fields.values()), origins=list(value.origins.values()), host=client.host, passes_on=i >= len(sinks)))
            if content == "undetermined":
                connected = self._connected(fn)
                if connected or value.named:
                    out[-1].content, out[-1].origins = "user_content", connected or list(value.named.values())
        return out

    def _mark(self, fn: _Function, value: _Value, client: _Client) -> None:
        for position, key in value.params:
            if position >= 0:
                fn.sent.setdefault((position, key), client)
            else:                              # of the function around it
                owner_id, _, taken = key.partition("|")
                scope = fn.parent
                while scope and str(id(scope)) != owner_id:
                    scope = scope.parent
                if scope:
                    scope.sent.setdefault((-1 - position, taken), client)

    def _connected(self, start: _Function) -> list[Origin]:
        """Origins in the functions that lead to a call that could not be followed."""
        if not hasattr(self, "_callers"):
            self._callers: dict[int, list[_Function]] = {}
            for f in self.files.values():
                if TEST_FILE.search(f.path):
                    continue
                for fn in f.functions:
                    used = {t for call in fn.calls for t in self._loosely(f, call)}
                    for target in used:
                        self._callers.setdefault(id(target), []).append(fn)
        seen, queue = {id(start)}, [start]
        while queue and len(seen) < 300:
            fn = queue.pop(0)
            found = self._inside(fn)
            if found:
                return found
            for caller in [*self._callers.get(id(fn), []), *([fn.parent] if fn.parent and fn.parent.node else [])]:
                if id(caller) not in seen:
                    seen.add(id(caller))
                    queue.append(caller)
        return []

    def _loosely(self, file: _File, call: Node) -> list[_Function]:
        exact = self.target(file, call)
        method = _chain(call.child_by_field_name("function")).rpartition(".")[2]
        named = self.by_name.get(method, []) if method not in _COMMON else []
        arguments = call.child_by_field_name("arguments")
        handed = [f for a in (arguments.named_children if arguments is not None else []) if a.type == "identifier"
                  for f in self.by_name.get(_text(a), []) if f.file is file or _text(a) in file.imports]
        # lazy(() => import("./deepseek"), "getDeepseekReply")
        handed += [f for a in (arguments.named_children if arguments is not None else []) if a.type == "string"
                   and len(_string(a)) > 6 for f in self.by_name.get(_string(a), [])[:2]]
        return exact + (named if len(named) <= 8 else []) + handed

    def _inside(self, fn: _Function) -> list[Origin]:
        if TEST_FILE.search(fn.file.path) or fn.file.from_github:
            return []
        found: dict[str, Origin] = {}
        for node in [*fn.reads, *fn.calls]:
            chain = _chain(node if node.type == "member_expression" else node.child_by_field_name("function")
                           or node.child_by_field_name("constructor"))
            kind = received(chain, fn.file)
            if kind and not self._only_settings(node, fn):
                found.setdefault(kind, Origin(kind, f"{fn.file.path}:{node.start_point[0] + 1}", False))
        for name, (position, _) in fn.params.items():
            kind = fn.param_kind.get(position) or (
                "typed" if fn.server_action and fn.name and says_something(name) else None)
            if kind:
                found.setdefault(kind, Origin(kind, f"{fn.file.path}:{fn.node.start_point[0] + 1}", False))
        return list(found.values())

    def _only_settings(self, node: Node, fn: _Function) -> bool:
        keys = [k for values in fn.values.values() for v, k in values if k and v.start_byte <= node.start_byte <= v.end_byte]
        return bool(keys) and all(sets_up(k) or re.search(r"(?i)id$", k) for k in keys)


def received(chain: str, file: _File) -> Optional[str]:
    """Kind of content that an expression receives from a person, or None."""
    parts = chain.split(".")
    root, last = parts[0], parts[-1]
    if len(parts) > 1:
        for owner, part in zip(parts, parts[1:]):
            if owner in _REQUEST and part in _REQUEST_PARTS or owner == "req" and part == "query" and says_something(last):
                if owner in ("req", "request") and not file.serves:
                    continue
                if owner in ("e", "evt", "event") and part not in ("body",):
                    continue
                if owner in ("c", "ctx", "context") and part in ("text", "json", "body", "file", "files"):
                    continue                       # c.json() answers; c.req.json() reads
                return "file" if part in ("file", "files") else "typed"
        if last == "value" and ("target" in parts or "currentTarget" in parts or "current" in parts
                                or "getElementById" in parts or "querySelector" in parts
                                or re.search(r"(?i)(?:input|textarea|textbox|editor|field)(?:El|Element|Ref)?$", parts[-2])):
            return "typed"
        if last in _PAGE and ("document" in parts or "querySelector" in parts or "body" in parts):
            return "page"
        if last == "files" and ("target" in parts or "dataTransfer" in parts):
            return "file"
        if parts[-3:] == ["users", "messages", "get"] or last == "get" and "messages" in parts and "users" in parts:
            return "message"
        if last in ("get", "getAll") and re.search(r"(?i)^formData$|^form$", parts[-2]):
            return "typed"
        if root in ("message", "msg", "ctx", "interaction") and last in ("content", "body", "text", "caption", "conversation") \
                and file.chat_library:
            return "message"
    if last == "getString" and file.chat_library:
        return "message"                           # interaction.options.getString("question")
    if last in _CHAT_CALLS:
        return "page" if last == "getSelection" else "voice" if last == "getUserMedia" else "message"
    if _UPLOADS.match(last):
        return "file"
    if _VOICE.match(last) and not file.about_videos:
        return "voice"
    return None


def _argument(given: list[Node], position: int, key: str) -> Optional[Node]:
    """The argument a parameter takes, or its part when the parameter is { key }."""
    if position < 0 or position >= len(given):
        return None
    value = given[position]
    if key and value.type == "object":
        for p in value.named_children:
            if p.type == "pair" and _text(p.child_by_field_name("key")).strip("'\"") == key:
                return p.child_by_field_name("value")
            if p.type == "shorthand_property_identifier" and _text(p) == key:
                return p
    return value


_COMMON = {
    "get", "set", "run", "call", "create", "add", "update", "delete", "send", "post", "put", "execute", "read", "write",
    "open", "close", "start", "stop", "load", "save", "invoke", "stream", "push", "map", "filter", "find", "join",
    "split", "then", "catch", "json", "text", "parse", "stringify", "log", "error", "test", "on", "emit", "query",
    "render", "init", "fetch", "next", "reply", "toString", "trim", "replace", "forEach", "reduce", "slice", "use",
    "handler", "handle", "main", "default", "GET", "POST", "exec", "apply", "bind", "resolve", "reject", "connect",
}
_PURE = {
    "map", "filter", "join", "slice", "concat", "trim", "replace", "replaceAll", "toString", "stringify", "parse",
    "toLowerCase", "toUpperCase", "split", "reverse", "flat", "flatMap", "reduce", "at", "substring", "substr",
    "String", "Array", "from", "of", "assign", "entries", "keys", "values", "sort", "find", "toISOString", "now",
    "Date", "Number", "Boolean", "HumanMessage", "SystemMessage", "AIMessage", "TextEncoder", "encode", "decode",
}


# ── entry point ───────────────────────────────────────────────────────────────

def resolve(path: str, spec: str, known) -> Optional[str]:
    """File of the project that an import names: "./llm", "@/lib/llm", "src/llm"."""
    if spec.startswith("."):
        parts = list(PurePosixPath(path).parent.parts)
        for p in spec.split("/"):
            if p == "..":
                parts = parts[:-1]
            elif p != ".":
                parts.append(p)
        bases = ["/".join(parts)]
        near = ""
    elif spec.startswith(("@/", "~/", "$lib/", "src/", "#")):
        tail = re.sub(r"^(?:@/|~/|#/?)", "", spec).replace("$lib/", "lib/")
        folders = [str(p) for p in PurePosixPath(path).parents]
        bases = [f"{f}/{sub}{tail}".removeprefix("./") for f in folders for sub in ("", "src/", "app/")]
        near = ""
    else:
        return None
    for base in bases:
        stem = re.sub(r"\.(?:js|jsx|ts|tsx|mjs|cjs)$", "", base) + near
        for end in ("", *SUFFIXES, *(f"/index{s}" for s in SUFFIXES[:6])):
            for candidate in (base + end, stem + end):
                if candidate in known:
                    return candidate
    return None


def scan_js(texts: dict[str, str], traced: set[str]) -> tuple[list[LLMCall], set[str]]:
    """Calls to AI services in *texts* ({path: code}) and the files that were followed.

    *traced* are the files that show signs of AI use: only they, and the files connected
    to them by imports, are parsed.
    """
    # A bundle of hundreds of thousands of characters was put together by a tool, not written
    texts = {p: t for p, t in texts.items() if len(t) < _MAX_CHARS}
    traced = traced & set(texts)
    if not traced:
        return [], set()
    imports = {p: {t for spec in set(_IMPORT.findall(text)) if (t := resolve(p, spec, texts))} for p, text in texts.items()}
    users: dict[str, set[str]] = {}
    for p, targets in imports.items():
        for t in targets:
            users.setdefault(t, set()).add(p)
    chosen, edge = list(traced), set(traced)
    for depth in range(5):
        near = {u for p in edge for u in users.get(p, ())} | ({t for p in edge for t in imports[p]} if depth < 4 else set())
        edge = near - set(chosen)
        chosen += sorted(edge)
        if len(chosen) > _MAX_FILES:
            break
    files = {}
    for p in chosen[:_MAX_FILES]:
        try:
            files[p] = _File(p, texts[p])
        except (RecursionError, ValueError):
            continue
    calls = _Project(files).calls()
    return calls, {c.file for c in calls}


