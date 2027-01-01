"""
Places where a program receives what people type, say or upload, in Python code.

The name of a variable does not matter here: request.json["x"] was sent by someone.
"""
from __future__ import annotations

import ast
import re
from typing import Optional

CHAT_LIBRARIES = {
    "telegram", "telebot", "aiogram", "pyrogram", "telethon", "discord", "nextcord", "disnake", "slack_bolt",
    "slack_sdk", "chainlit", "twilio", "neonize", "linebot", "botbuilder", "pywa", "lark_oapi", "itchat",
}
UI_INPUTS = {
    "chat_input", "text_input", "text_area", "file_uploader", "audio_input", "camera_input", "ChatInterface",
    "Chatbot", "Textbox", "MultimodalTextbox",
}
# Parts of a web request that the sender fills in
HTTP_PARTS = {"json", "form", "data", "body", "values", "args", "files", "POST", "GET", "FILES", "query_params", "stream"}
# Calls that receive functions to run when a person does something
GRADIO_EVENTS = {"ChatInterface", "Interface", "click", "submit"}
REGISTERS_HANDLER = {
    "MessageHandler", "CommandHandler", "add_handler",
    "add_message_handler", "register_message_handler", "register_next_step_handler", "add_url_rule", "add_api_route",
    "add_event_handler",
}
TEST_FILE = re.compile(
    r"(?:^|/)(?:tests?|__tests__|e2e|specs?|__mocks__|mocks|fixtures|evals?)/"
    r"|(?:^|/)test_[^/]*$|[._-](?:test|spec|e2e)\.\w+$|(?:^|/)(?:[\w.]*[a-z.])?Tests?/|Tests?\.(?:swift|cs|java|kt|php)$")
_CALLS = {
    "typed": {"chat_input", "text_input", "text_area", "get_json", "receive_text", "receive_json"},
    "file": {"file_uploader", "camera_input", "download_as_bytearray", "download_to_drive", "download_to_memory"},
    "voice": {"InputStream", "RawInputStream", "audio_input", "recognize_google", "recognize_whisper", "recognize_sphinx", "receive_bytes"},
    "message": {"message_from_bytes", "message_from_string", "AskUserMessage", "AskFileMessage", "wait_for_message"},
}
# What someone says, unless it is said in a video: YouTubeTranscriptApi.get_transcript()
_TRANSCRIBES = re.compile(r"(?i)^(?:get_)?(?:live_)?transcri(?:be|pt)(?:_?(?:audio|speech|voice|file|audio_file))?$")
TERMINAL = re.compile(r"(?:^input|console\.input|Prompt\.ask|(?:click|typer|session)\.prompt)$")
_VOICE_RECORDING = re.compile(r"(?:^|\.)(?:sounddevice|sd)\.rec$|(?:^|\.)(?:recognizer|\w*recogni[sz]er|r)\.listen$")
_ROUTES = {"post", "get", "put", "patch", "route", "api_route", "websocket", "api_view"}
_CHAT_EVENTS = {
    "on_message", "message", "message_handler", "event", "command", "listen", "on", "slash_command", "hybrid_command",
    "app_mention", "chat", "shortcut", "action", "view", "handler", "hears", "on_audio_chunk", "on_audio_end",
}
_CHAT_FUNCTIONS = {"on_message", "on_message_edit", "on_mention", "on_chat_message", "handle_message", "receive"}
_CHAT_PARAMS = {"message", "msg", "update", "event", "payload", "body", "interaction", "text_data"}
# Parameters that the framework fills in, not the person
_NOT_CONTENT = re.compile(
    r"^(?:db|session|response|res|background_tasks?|settings|ctx|context|bot|client|say|ack|respond|logger|"
    r"token|api_key|user|current_user|limit|offset|page|skip|model|temperature|config|state|self|cls|pk|slug|"
    r"websocket|ws|service|repo|cache|redis)$|(?:^|_)id$|_ids?$|_service$|_repo$|_client$")
_NOT_CONTENT_TYPE = re.compile(
    r"(?:Session|BackgroundTasks|Service|Client|Settings|WebSocket|Repository|Database|Engine)\b"
    r"|^(?:\w+\.)?(?:Request|HttpRequest|Response)$"
    r"|^(?:int|float|bool|UUID|datetime|date)$")


def call_origin(name: str, method: str, has_ui: bool, chain: str, arguments: str = "") -> Optional[str]:
    """Kind of content that a call receives from a person, or None."""
    for kind, methods in _CALLS.items():
        if method in methods:
            return kind
    if method == "recv" and re.search(r"(?i)(?:^|\.)w(?:eb)?s(?:ocket)?\.recv$", chain):
        return "message"
    if _TRANSCRIBES.search(method) and not re.search(r"(?i)youtube|ytt|vid(?:eo)?(?:_|s|\b)", f"{chain} {arguments}"):
        return "voice"
    if _VOICE_RECORDING.search(name):
        return "voice"
    # request.form.get("x"), await request.json()
    parts = chain.split(".")
    for owner, part in zip(parts, parts[1:]):
        if owner in {"request", "req"} and part in HTTP_PARTS:
            return "file" if "file" in part.lower() else "typed"
    return "typed" if "session_state" in parts and has_ui else None


def handler_param(function: ast.AST, param: str, chat_library: bool, registered: bool) -> Optional[str]:
    """Kind of content in a parameter that a web or chat framework fills with what a person sent."""
    if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return None
    marks = {_decorator(d) for d in function.decorator_list}
    routed, chat = marks & _ROUTES, marks & _CHAT_EVENTS
    a = function.args
    arguments = [*a.posonlyargs, *a.args, *a.kwonlyargs]
    kind = ast.unparse(next((p.annotation for p in arguments if p.arg == param and p.annotation), ast.Constant("")))
    if chat_library and param in _CHAT_PARAMS and (chat or registered or function.name in _CHAT_FUNCTIONS or re.search(
            r"Message|Update|Interaction", kind) or param in {"update", "payload"}):
        return "message"
    if function.name == "receive" and param == "text_data":
        return "message"
    if not (routed or registered or chat and chat_library):
        return None
    if param in {"request", "req"} and not kind:
        return None                  # the whole request: what matters is the part that is read
    if _NOT_CONTENT.search(param) or _NOT_CONTENT_TYPE.search(kind.strip("'\"")):
        return None
    defaults = dict(zip([p.arg for p in [*a.posonlyargs, *a.args]][::-1], a.defaults[::-1]))
    defaults |= {p.arg: d for p, d in zip(a.kwonlyargs, a.kw_defaults) if d}
    default = ast.unparse(defaults[param]) if param in defaults else ""
    if re.match(r"(?:\w+\.)?(?:Depends|Security|Header|Cookie)\(", default) or "Depends(" in kind:
        return None
    if "UploadFile" in kind or "File(" in default:
        return "file"
    simple = not kind or re.fullmatch(r"(?:Optional\[)?str\]?(?: \| None)?", kind)
    if simple and routed and (_SETS_UP.search(param) or routed == {"get"} and not says_something(param)):
        return None
    return "typed"


_SAYS = re.compile(
    r"(?i)(?:^|_)(?:message|messages|msg|text|prompt|question|query|q|content|contents|input|body|chat|conversation|"
    r"transcript|audio|voice|image|photo|file|files|document|resume|cv|answer|answers|comment|description|notes?|"
    r"symptoms?|complaint|request|instructions?|topic|story|review|feedback|search|utterance|speech|history|data)$")
_SETS_UP = re.compile(r"(?i)(?:^|_)(?:url|uri|path|dir|directory|repo|repository|branch|mode|type|format|lang|language|"
                      r"symbol|ticker|profile|status|version|date|sort|order|filter|category|key|action|code|name)$")


def sets_up(name: str) -> bool:
    """Whether a field of a request is an option of the program: target_path, repoUrl, mode."""
    return name != "name" and bool(_SETS_UP.search(re.sub(r"(?<=[a-z])(?=[A-Z])", "_", name)))


def says_something(name: str) -> bool:
    """Whether a field of a request carries content, rather than an option of the program."""
    return bool(_SAYS.search(re.sub(r"(?<=[a-z])(?=[A-Z])", "_", name)))


_NAMED = re.compile(
    r"^(?:user_?(?:input|message|msg|query|question|text|request|utterance|speech|reply|answer)|from_user|"
    r"(?:customer|client|visitor|patient|candidate|student|human)_?(?:message|msg|query|question|input|answer|text)s?|"
    r"(?:chat|conversation|message|dialog(?:ue)?)_?history|incoming_?(?:message|text|msg)|last_?user_?message|"
    r"spoken_?text|recognized_?text|voice_?(?:input|text|message))$")


_ROLE = re.compile(r"(?i)system_?(?:message|prompt|msg|text|content|instruction)")


def named_origin(name: str, around: str = "") -> bool:
    """Whether a name says that a person wrote the content: weaker than following it to where it comes in.

    *around* is the code of the function: next to "system_message", "user_message" is the
    role of a message that the developers wrote.
    """
    if re.match(r"(?i)^user_?(?:message|msg|text)$", name) and _ROLE.search(around):
        return False
    if name == "history" and re.search(r"\brole\b|(?i:messages|chat|conversation)", around) and not re.search(
            r"(?i)\bgit|commit", around):
        return True
    return bool(_NAMED.search(re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name).lower().lstrip("_")))


def _decorator(node: ast.AST) -> str:
    node = node.func if isinstance(node, ast.Call) else node
    return node.attr if isinstance(node, ast.Attribute) else getattr(node, "id", "")


# Signs that a project holds a conversation with people. Measured on projects never used to
# write the rules, they are rare in tools that send only code or articles to a model.
_CONVERSATION = {
    "message": re.compile(
        r"@\w+\.message_handler|\bMessageHandler\(|['\"]messages?\.upsert['\"]|['\"]messageCreate['\"]|\bdef on_message\(|"
        r"\b(?:bot|app)\.(?:on|message|hears)\(\s*['\"](?:message|text)|"
        r"\bapp\.(?:event|message)\(\s*(?:['\"](?:message|app_mention)|async\b)|"
        r"(?m:^\s*(?:from|import)\s+(?:aiogram|telebot|telegram\.ext|discord\.ext|linebot|botbuilder)\b)|"
        r"['\"](?:whatsapp-web\.js|@whiskeysockets/baileys|telegraf|grammy|@line/bot-sdk|botbuilder)['\"]"),
    "voice": re.compile(r"\bsr\.Microphone|\blivekit\.agents|\bMediaRecorder\(|\b(?:webkit)?SpeechRecognition\b"),
    "typed": re.compile(
        r"\bchat_input\(|\btext_(?:input|area)\(\s*f?['\"][^'\"\n]*(?i:question|pergunta|\bask\b|message|mensagem)|\bclass (?:Chat|Question|Query|Message|Ask|Prompt)\w*Request\b|"
        r"\bset(?:User)?(?:Message|Prompt|Question)\(\s*\w+\.target\.value|"
        r"\b(?:req|request|ctx\.req|event)\.(?:body|json\(\)|get_json\(\)|form|args|query)[^\n]{0,20}"
        r"\b(?:messages?|prompt|question|userInput|user_input|user_message|chat)\b|"
        r"\bbody\.messages\b|\{[^{}\n]{0,60}\b(?:messages?|prompt|question|query|userInput)\b[^{}\n]{0,60}\}\s*=\s*"
        r"(?:await\s+)?\(?(?:await\s+)?(?:req|request|c\.req)\.(?:body|json)|"
        r"\binput\(\s*f?['\"][^'\"\n]*(?:You:|User:|question|Ask )"),
}
_CODE_HOST = re.compile(r"(?i)x[-_](?:github|gitlab|gitea)[-_](?:event|token)")


def conversations(texts: dict[str, str]) -> dict[str, str]:
    """{kind: "file:line"} of the signs of a conversation with people in the code."""
    found: dict[str, str] = {}
    for path in sorted(texts):
        text = texts[path]
        if TEST_FILE.search(path) or len(text) > 400_000 or _CODE_HOST.search(text):
            continue
        for kind, sign in _CONVERSATION.items():
            if kind not in found and (m := sign.search(text)):
                found[kind] = f"{path}:{text.count(chr(10), 0, m.start()) + 1}"
    return found
