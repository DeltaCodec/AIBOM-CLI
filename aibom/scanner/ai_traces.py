"""Signs that a file uses AI, found in its text. They say where to look, not what is sent."""
from __future__ import annotations

import os
import re
from pathlib import Path

from .llm_apis import _JS_PACKAGES, LOCAL, UNKNOWN, SdkUse, _known_host, _provider_of_url
from .origins import TEST_FILE
from .personal_data import _SKIP_DIRS
from .textfile import read_text

CODE = {".py", ".ipynb", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".svelte", ".vue", ".go",
        ".java", ".kt", ".rb", ".php", ".cs", ".swift", ".rs", ".dart", ".scala", ".ex"}
_CONFIG = {".json", ".yaml", ".yml", ".toml"}
_NOT_CONFIG = re.compile(r"(?:lock|package|tsconfig|composer)[^/]*\.(?:json|ya?ml|toml)$|locales?/|i18n/")
_MAX_BYTES = 2 * 1024 * 1024
# Libraries that run the model in the project's own process
_IN_PROCESS = re.compile(r"\b(?:CTransformers|LlamaCpp|GPT4All|HuggingFacePipeline|llama_cpp|gpt4all|ChatOllama|OllamaLLM)\b")
_SETTING = re.compile(r"""(?m)^\s*(?:export\s+|-\s+)?([A-Z_]\w{3,})\s*[=:]\s*['"]?(https?://[^\s'"#]+)""")
_URL = re.compile(r"https?://[^\s'\"`<>)\\]+")
_COMMENT = re.compile(r"^\s*(?://|#|\*|/\*|<!--).*$", re.M)
_PYTHON = (r"openai|anthropic|google\.generativeai|google\.genai|vertexai|mistralai|cohere|groq|together|"
           r"litellm|ollama|maritalk|replicate|langchain\w*|langgraph|llama_index|crewai|smolagents|autogen\w*|"
           r"dspy|haystack|pydantic_ai|instructor|semantic_kernel|agno|dashscope|zhipuai|voyageai|deepgram|elevenlabs|assemblyai|fireworks|agents|claude_agent_sdk|claude_code_sdk")
_SIGNS = re.compile(
    rf"(?m)^\s*(?:from|import)\s+(?:{_PYTHON})\b|^\s*from\s+google\s+import\s+genai"
    r"|/chat/completions\b|/v1/messages\b|:(?:stream)?[gG]enerateContent\b|/api/(?:generate|chat)\b.{0,80}11434"
    r"|\.(?:AI|ai)\.run\(|['\"]@cf/|\.create(?:Transcription|ChatCompletion|Completion|Embedding)\("
    r"|\bchat\.completions\.|\bmessages\.(?:create|stream)\(\s*\{?\s*model|\.generateContent(?:Stream)?\("
    r"|\b(?:generateText|streamText|generateObject|streamObject)\(|\bnew\s+(?:Replicate|OpenAI|Anthropic|Groq)\("
    r"|\benv\.\w*(?:OPENAI|ANTHROPIC|GROQ|GEMINI|MISTRAL|DEEPSEEK|OPENROUTER)\w*(?:KEY|TOKEN)\b"
    r"|\bchoices\[0\]\??\.(?:message|delta)\b|wss://api\.openai\.com"
    r"|(?:localhost|127\.0\.0\.1):11434\b|bedrock-runtime|\bInvokeModel(?:WithResponseStream)?Command\b|\bConverse(?:Stream)?Command\b")
# A model name alone can be a menu of options: it counts only if there is nothing better
_MODEL_NAME = re.compile(
    r"['\"](?:gpt-\d|claude-|gemini-\d|deepseek-|mistral-(?:large|small|medium)|llama-?\d|command-r)[\w.:-]*['\"]")
_JS_AI = re.compile(
    r"""(?:\bfrom|\bimport|\brequire\(|\bimport\()\s*['"](?:%s|ai|replicate|langchain|ai/react|@ai-sdk|@langchain|llamaindex|"""
    r"""@openai|@mastra|@anthropic-ai)(?:/[^'"]*)?['"]""" % "|".join(map(re.escape, _JS_PACKAGES)))


def find_ai_traces(project_path: str) -> tuple[dict[str, str], list[SdkUse]]:
    """Return {code file: text} for the files that show signs of AI use, tests aside, and
    the providers whose address is written in the code or its configuration."""
    root = Path(project_path).resolve()
    files: dict[str, str] = {}
    only_names: dict[str, str] = {}
    uses: list[SdkUse] = []
    for path, rel in project_files(root, CODE | _CONFIG):
        config = path.suffix in _CONFIG
        if TEST_FILE.search(rel) or config and _NOT_CONFIG.search(rel):
            continue
        text = read(path)
        code = text if config else _COMMENT.sub("", text)
        hosts = {p: u for u in _URL.findall(code) if (p := _known_host(u)) and _is_api(u)}
        if hosts and not config or _SIGNS.search(code) and not config or not config and _JS_AI.search(code):
            files[rel] = text
        elif not config and _MODEL_NAME.search(code):
            only_names[rel] = text
        uses += [SdkUse(rel, provider, url.split("?")[0][:80]) for provider, url in hosts.items()]
        if not config and re.search(r"\bnew\s+Replicate\(|^\s*import\s+replicate\b", code, re.M):
            uses.append(SdkUse(rel, "Replicate", "replicate"))
        if not config and rel in files and _IN_PROCESS.search(code):
            uses.append(SdkUse(rel, LOCAL, "model in the same machine"))
    files = files or only_names
    # An address kept in a setting: baseURL: process.env.LLM_URL
    settings = _settings(root)
    for rel, text in files.items():
        for name, provider in settings.items():
            if re.search(rf"\b{name}\b", text):
                uses.append(SdkUse(rel, provider, name))
    # A configuration file on its own is not use: a list of prices names many companies
    return files, [u for u in uses if files or u.provider == LOCAL]


def shows_ai(text: str) -> bool:
    """Whether a JavaScript or TypeScript file calls an AI service, by its text."""
    code = _COMMENT.sub("", text)
    return bool(_SIGNS.search(code) or _JS_AI.search(code) or any(
        _known_host(u) and _is_api(u) for u in _URL.findall(code)))


def _settings(root: Path) -> dict[str, str]:
    """{setting: provider} from the addresses in .env.example, compose and similar files."""
    found: dict[str, str] = {}
    for folder, dirs, names in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
        for name in sorted(names):
            if name.startswith((".env", "env.", "docker-compose", "compose.")) and not (Path(folder) / name).is_symlink():
                for setting, url in _SETTING.findall(read(Path(folder) / name)):
                    provider = _provider_of_url(url)
                    if provider != UNKNOWN and (provider != LOCAL or re.search("(?i)llm|ollama|model|ai_", setting)):
                        found.setdefault(setting, provider)
    return found


def _is_api(url: str) -> bool:
    """Whether an address of a provider is its API and not a page, as openrouter.ai/docs."""
    host = re.sub(r"^https?://", "", url).split("/")[0].lower()
    return host != "openrouter.ai" or "/api" in url


def project_files(root: Path, suffixes: set[str], *names_too: re.Pattern):
    """The files with one of the *suffixes*, or whose path matches one of *names_too*."""
    for folder, dirs, names in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS and (d not in {"dist", "build", ".next", "vendor"} or d == "build" and (Path(folder) / d / "__init__.py").is_file()))
        for name in sorted(names):
            path = Path(folder) / name
            wanted = path.suffix.lower() in suffixes or any(p.search(name) for p in names_too)
            if wanted and not name.endswith((".min.js", ".d.ts")) and not path.is_symlink():
                try:
                    if path.stat().st_size <= _MAX_BYTES:
                        yield path, path.relative_to(root).as_posix()
                except OSError:
                    continue


def read(path: Path) -> str:
    try:
        return read_text(path)
    except OSError:
        return ""
