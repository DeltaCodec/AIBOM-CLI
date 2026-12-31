"""
Finds calls to LLM APIs in Python code, and what the code puts in them.

Static analysis only: nothing is imported or run. Every finding points to a file and
line. When the content of a call cannot be followed, it is reported as undetermined.
See docs/lgpd-design.md (TRA-1, DIR-7).
"""
from __future__ import annotations

import ast
import json
import os
import re
import warnings
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path, PurePosixPath
from typing import Iterable, Iterator, Optional
from urllib.parse import urlparse

from .files_sent import reached_by_files, read_by_an_own_model
from .n8n import scan_n8n
from .origins import (
    CHAT_LIBRARIES,
    GRADIO_EVENTS,
    HTTP_PARTS,
    REGISTERS_HANDLER,
    TERMINAL,
    TEST_FILE,
    UI_INPUTS,
    call_origin,
    conversations,
    handler_param,
    named_origin,
    says_something,
    sets_up,
)
from .personal_data import _SKIP_DIRS, Category, DataFileReport, classify_column
from .regions import may_use_project_region, place_of, project_region, written_region
from .textfile import read_text
from .vendor_resolver import resolve_model_id
from .walk import walk

_MAX_FILE_BYTES = 50 * 1024 * 1024     # notebooks with embedded images get large
_MAX_ROUNDS = 6      # how many wrapper functions deep a prompt is followed


# ── providers ─────────────────────────────────────────────────────────────────

# Country where the company is based. It says who receives the data, not where the
# servers are: that depends on the contract.
_COUNTRY = {
    "OpenAI": "US", "Anthropic": "US", "Google": "US", "AWS (Bedrock)": "US",
    "Microsoft (Azure OpenAI)": "US", "Groq": "US", "Together AI": "US", "DeepInfra": "US",
    "OpenRouter": "US", "Fireworks AI": "US", "xAI": "US", "Perplexity": "US",
    "Hugging Face": "US", "Cohere": "CA", "Mistral AI": "FR", "DeepSeek": "CN",
    "Alibaba (Qwen)": "CN", "Moonshot AI": "CN", "Maritaca AI": "BR", "Replicate": "US",
    "Zhipu AI": "CN", "SiliconFlow": "CN", "ByteDance (Doubao)": "CN", "ElevenLabs": "US",
    "Deepgram": "US", "AssemblyAI": "US", "Cerebras": "US", "NVIDIA": "US",
    "iFlytek (Spark)": "CN", "MiniMax": "CN", "Baidu (Qianfan)": "CN", "Tencent (Hunyuan)": "CN",
    "Dify": "US", "Cloudflare (Workers AI)": "US", "Stability AI": "GB", "Voyage AI": "US", "fal": "US",
}
LOCAL = "local model"
UNKNOWN = "unknown provider"

_HOSTS = {
    "api.openai.com": "OpenAI", "api.anthropic.com": "Anthropic",
    "generativelanguage.googleapis.com": "Google", "aiplatform.googleapis.com": "Google",
    "api.groq.com": "Groq", "api.together.xyz": "Together AI", "api.together.ai": "Together AI",
    "api.deepinfra.com": "DeepInfra", "openrouter.ai": "OpenRouter",
    "api.fireworks.ai": "Fireworks AI", "api.x.ai": "xAI", "api.perplexity.ai": "Perplexity",
    "api-inference.huggingface.co": "Hugging Face", "router.huggingface.co": "Hugging Face",
    "api.cohere.ai": "Cohere", "api.cohere.com": "Cohere", "api.mistral.ai": "Mistral AI",
    "api.deepseek.com": "DeepSeek", "dashscope.aliyuncs.com": "Alibaba (Qwen)",
    "dashscope-intl.aliyuncs.com": "Alibaba (Qwen)", "api.moonshot.ai": "Moonshot AI",
    "api.moonshot.cn": "Moonshot AI", "chat.maritaca.ai": "Maritaca AI",
    "api.replicate.com": "Replicate", "open.bigmodel.cn": "Zhipu AI", "api.siliconflow.cn": "SiliconFlow",
    "volces.com": "ByteDance (Doubao)", "api.elevenlabs.io": "ElevenLabs", "api.deepgram.com": "Deepgram",
    "api.assemblyai.com": "AssemblyAI", "api.cerebras.ai": "Cerebras", "integrate.api.nvidia.com": "NVIDIA",
    "xf-yun.com": "iFlytek (Spark)", "api.minimax.chat": "MiniMax", "api.minimaxi.com": "MiniMax",
    "api.minimax.io": "MiniMax", "aip.baidubce.com": "Baidu (Qianfan)", "qianfan.baidubce.com": "Baidu (Qianfan)",
    "hunyuan.tencentcloudapi.com": "Tencent (Hunyuan)", "api.hunyuan.cloud.tencent.com": "Tencent (Hunyuan)",
    "api.dify.ai": "Dify", "api.302.ai": "302.AI", "api.stability.ai": "Stability AI",
    "eu.openrouter.ai": "OpenRouter", "us.openrouter.ai": "OpenRouter", "us-api.together.ai": "Together AI", "api.grok.com": "xAI",
    "api.z.ai": "Zhipu AI", "dashscope-us.aliyuncs.com": "Alibaba (Qwen)", "api.eu.mistral.ai": "Mistral AI", "api.us.mistral.ai": "Mistral AI",
    "api.eu.deepgram.com": "Deepgram", "api.us.deepgram.com": "Deepgram", "api.eu.assemblyai.com": "AssemblyAI",
    "api.eu.residency.elevenlabs.io": "ElevenLabs",
    "api.voyageai.com": "Voyage AI", "fal.run": "fal",
    "openai.azure.com": "Microsoft (Azure OpenAI)",
    "services.ai.azure.com": "Microsoft (Azure OpenAI)",
    "cognitiveservices.azure.com": "Microsoft (Azure OpenAI)",
}

# Constructors, by class name, with the packages they may come from
_CLIENTS: dict[str, tuple[str, tuple[str, ...]]] = {
    "OpenAI": ("OpenAI", ("openai", "langfuse", "agents")),
    "AsyncOpenAI": ("OpenAI", ("openai", "langfuse", "agents")),
    "AzureOpenAI": ("Microsoft (Azure OpenAI)", ("openai", "langchain_openai", "langfuse")),
    "AsyncAzureOpenAI": ("Microsoft (Azure OpenAI)", ("openai", "langfuse")),
    "Anthropic": ("Anthropic", ("anthropic",)),
    "AsyncAnthropic": ("Anthropic", ("anthropic",)),
    "AnthropicBedrock": ("AWS (Bedrock)", ("anthropic",)),
    "AnthropicVertex": ("Google", ("anthropic",)),
    "GenerativeModel": ("Google", ("google", "vertexai")),
    "Client": ("", ("google", "cohere", "ollama", "genai")),
    "ClientV2": ("Cohere", ("cohere",)),
    "AsyncClient": ("", ("cohere", "ollama")),
    "Mistral": ("Mistral AI", ("mistralai",)),
    "MistralClient": ("Mistral AI", ("mistralai",)),
    "Groq": ("Groq", ("groq",)),
    "AsyncGroq": ("Groq", ("groq",)),
    "Together": ("Together AI", ("together",)),
    "InferenceClient": ("Hugging Face", ("huggingface_hub",)),
    "AsyncInferenceClient": ("Hugging Face", ("huggingface_hub",)),
    "Router": (UNKNOWN, ("litellm",)),
    "MariTalk": ("Maritaca AI", ("maritalk",)),
    "ClaudeSDKClient": ("Anthropic", ("claude_agent_sdk", "claude_code_sdk")),
}
_CLIENT_BY_PACKAGE = {"google": "Google", "genai": "Google", "cohere": "Cohere", "ollama": LOCAL}
_LANGCHAIN = {
    "ChatOpenAI": "OpenAI", "OpenAI": "OpenAI", "OpenAIEmbeddings": "OpenAI",
    "AzureChatOpenAI": "Microsoft (Azure OpenAI)", "AzureOpenAIEmbeddings": "Microsoft (Azure OpenAI)",
    "ChatAnthropic": "Anthropic", "ChatGoogleGenerativeAI": "Google", "ChatVertexAI": "Google",
    "GoogleGenerativeAIEmbeddings": "Google", "ChatBedrock": "AWS (Bedrock)",
    "ChatBedrockConverse": "AWS (Bedrock)", "ChatMistralAI": "Mistral AI", "ChatGroq": "Groq",
    "ChatCohere": "Cohere", "ChatDeepSeek": "DeepSeek", "ChatMaritalk": "Maritaca AI",
    "ChatTogether": "Together AI", "ChatOllama": LOCAL, "OllamaEmbeddings": LOCAL,
    "Bedrock": "AWS (Bedrock)", "BedrockLLM": "AWS (Bedrock)", "BedrockChat": "AWS (Bedrock)",
    "BedrockEmbeddings": "AWS (Bedrock)", "Anthropic": "Anthropic", "Cohere": "Cohere", "GooglePalm": "Google",
    "GoogleGenerativeAI": "Google", "VertexAI": "Google", "HuggingFaceHub": "Hugging Face",
    "HuggingFaceEndpoint": "Hugging Face",
    "Ollama": LOCAL, "OllamaLLM": LOCAL, "init_chat_model": UNKNOWN,
}

# "create" also makes agents, vector stores or API keys; only these carry a prompt
_CREATE_PARENTS = {
    "messages", "completions", "responses", "embeddings", "transcriptions", "translations",
    "moderations", "threads", "runs", "Completion", "ChatCompletion", "Embedding",
}
# In code, unlike in a table header, these usually mean something else: a loop's "cid",
# a RACE condition, a zip file, an HTTP address, a mobile layout
_AMBIGUOUS_IN_CODE = {
    "cid", "rg", "race", "fingerprint", "zip", "ip", "address", "lat", "lon", "lng", "gen", "cel", "tel", "mail",
    "mobile", "signature", "assinatura", "iris", "cns", "imc", "spc", "nis", "nit", "pix",
    "contato", "inscricao", "matricula", "documento", "documentos", "digital", "facial", "cookie",
    "occupation", "retina", "title", "disease", "diseases", "doenca", "doencas", "igreja", "partido", "instagram", "linkedin", "telegram", "whatsapp", "exame", "laudo",
}

_SEND_METHODS = {
    "completion", "acompletion", "aresponses", "embedding", "aembedding",
    "create", "create_with_completion", "create_partial", "create_iterable", "acreate", "stream", "parse", "generate_content", "generate_content_async",
    "generate_content_stream", "embed_content", "send_message", "send_message_async",
    "complete", "complete_async", "chat", "chat_stream", "embed", "generate", "agenerate",
    "converse", "converse_stream", "invoke_model", "invoke_model_with_response_stream",
    "invoke", "ainvoke", "astream", "batch", "abatch", "predict", "apredict", "run",
    "embed_query", "embed_documents", "aembed_query", "aembed_documents", "chat_completion",
    "text_generation", "feature_extraction",
}
# Recognisable even when the client comes from somewhere we cannot follow
_OPENAI_CLIENTS = {"OpenAI", "AsyncOpenAI", "AzureOpenAI", "AsyncAzureOpenAI"}
_KNOWN_CHAINS = {
    "messages.create": "Anthropic", "messages.stream": "Anthropic", "messages.parse": "Anthropic",
    "chat.completions.create": "OpenAI", "chat.completions.parse": "OpenAI",
    "chat.completions.stream": "OpenAI", "responses.create": "OpenAI", "responses.parse": "OpenAI",
    "responses.stream": "OpenAI", "embeddings.create": "OpenAI", "completions.create": "OpenAI",
}
# Method names that only one vendor's SDK uses, with the package that confirms it
_VENDOR_METHODS = {
    **dict.fromkeys(("converse", "converse_stream", "invoke_model",
                     "invoke_model_with_response_stream"), ("AWS (Bedrock)", {"boto3", "botocore"})),
    **dict.fromkeys(("generate_content", "generate_content_async", "generate_content_stream"),
                    ("Google", {"google", "vertexai"})),
}
_CHAIN_PACKAGE = {"Anthropic": "anthropic", "OpenAI": "openai"}
# Functions called on the module itself
_MODULE_CALLS = {
    "openai.ChatCompletion.create": "OpenAI", "openai.ChatCompletion.acreate": "OpenAI",
    "openai.Completion.create": "OpenAI", "openai.Embedding.create": "OpenAI",
    "openai.chat.completions.create": "OpenAI", "openai.responses.create": "OpenAI",
    "openai.embeddings.create": "OpenAI", "ollama.chat": LOCAL, "ollama.generate": LOCAL,
    "claude_agent_sdk.query": "Anthropic", "claude_code_sdk.query": "Anthropic", "ollama.embeddings": LOCAL, "ollama.embed": LOCAL,
    "litellm.completion": "", "litellm.acompletion": "", "litellm.embedding": "",
    "litellm.aembedding": "", "litellm.responses": "",
}
_MODULE_CALL_ENDS = {full.rpartition(".")[2] for full in _MODULE_CALLS}
_LITELLM_PREFIXES = {
    "openai": "OpenAI", "anthropic": "Anthropic", "gemini": "Google", "vertex_ai": "Google",
    "bedrock": "AWS (Bedrock)", "azure": "Microsoft (Azure OpenAI)", "groq": "Groq",
    "together_ai": "Together AI", "deepinfra": "DeepInfra", "openrouter": "OpenRouter",
    "mistral": "Mistral AI", "cohere": "Cohere", "deepseek": "DeepSeek", "xai": "xAI",
    "perplexity": "Perplexity", "huggingface": "Hugging Face", "ollama": LOCAL,
    "ollama_chat": LOCAL, "hosted_vllm": LOCAL,
}
# Model classes of agent frameworks
_AGENT_MODELS = {
    "OpenAIChat": "OpenAI", "OpenAIModel": "OpenAI", "OpenAIChatModel": "OpenAI", "OpenAIResponses": "OpenAI",
    "OpenAIServerModel": UNKNOWN, "Claude": "Anthropic", "AnthropicModel": "Anthropic", "Gemini": "Google",
    "GeminiModel": "Google", "GoogleModel": "Google", "Groq": "Groq", "GroqModel": "Groq", "Ollama": LOCAL,
    "MistralChat": "Mistral AI", "DeepSeek": "DeepSeek", "Cohere": "Cohere", "AwsBedrock": "AWS (Bedrock)",
    "LiteLLMModel": UNKNOWN, "LiteLLM": UNKNOWN, "HfApiModel": "Hugging Face", "InferenceClientModel": "Hugging Face",
    "TransformersModel": LOCAL, "OpenAI": "OpenAI", "Anthropic": "Anthropic", "LLM": UNKNOWN,
}
_ENDPOINT = re.compile(r"/chat/completions|/v1/messages|/v1/completions|/v1/embeddings|:(?:stream)?[gG]enerateContent|"
                       r"/audio/transcriptions|/api/generate$|/v1/responses")
_BY_NAME = ""        # a model known only by the name of its variable
_FRAMEWORKS = {"langchain", "langchain_core", "langchain_community", "langgraph", "llama_index", "agno", "crewai",
               "smolagents", "pydantic_ai", "langchain_openai", "langchain_groq", "langchain_google_genai"}
_MODEL_LIKE = re.compile(r"(?i)(?:llm|chat_?model|chain|agent|agent_?executor|runnable|assistant|conversation|query_engine|chat_engine)$")
_STATE_KEYS = {"messages", "question", "query", "user_input", "input", "chat_history", "conversation", "user_query",
               "user_message"}
# Too common for their name to say whose method it is
_COMMON_METHODS = {
    "get", "set", "run", "call", "create", "add", "update", "delete", "send", "post", "put", "execute", "read",
    "write", "open", "close", "start", "stop", "load", "save", "process", "handle", "invoke", "ainvoke", "stream",
    "append", "extend", "format", "join", "split", "query", "search", "find", "filter", "list", "items", "keys",
    "values", "build", "parse", "init", "setup", "reset", "main", "connect", "commit", "fetch", "render", "reply",
}
_RUNS = {"process", "run", "execute", "start", "send", "handle"}      # telling when the project defines it once or twice
_NOT_TELLING = {
    "get", "set", "run", "add", "create", "update", "delete", "send", "execute", "read", "write", "open", "close",
    "start", "stop", "save", "load", "main", "process", "data", "name", "text", "model", "config", "client", "id",
}
_HTTP_METHODS = {"post", "request", "stream", "urlopen", "Request"}
_PACKAGES = re.compile(
    r"\b(openai|anthropic|google\.generativeai|google\.genai|google import genai|vertexai|"
    r"mistralai|cohere|groq|together|litellm|ollama|maritalk|langchain\w*|bedrock-runtime|claude_agent_sdk|claude_code_sdk|"
    r"InferenceClient)\b|" + "|".join(re.escape(h) for h in _HOSTS)
)
_JS_SDK = re.compile(
    r"""(?:from|require\()\s*['"](openai(?:-edge)?|@anthropic-ai/[\w-]+|@google/gen[\w-]*|@ai-sdk/[\w-]+|"""
    r"""ai|@langchain/[\w-]+|groq-sdk|cohere-ai|@mistralai/[\w-]+|@aws-sdk/client-bedrock-runtime)['"]"""
)
_PYTHON_SDK = {
    "openai": "OpenAI", "anthropic": "Anthropic", "mistralai": "Mistral AI", "cohere": "Cohere",
    "groq": "Groq", "claude_agent_sdk": "Anthropic", "claude_code_sdk": "Anthropic", "maritalk": "Maritaca AI", "replicate": "Replicate", "voyageai": "Voyage AI", "deepgram": "Deepgram",
    "elevenlabs": "ElevenLabs", "assemblyai": "AssemblyAI", "ollama": LOCAL, "vertexai": "Google",
}
_JS_PACKAGES = {
    "openai": "OpenAI", "openai-edge": "OpenAI", "langchain/llms/openai": "OpenAI", "langchain/chat_models/openai": "OpenAI",
    "langchain/embeddings/openai": "OpenAI", "langchain/chat_models/anthropic": "Anthropic", "langchain/chat_models/googlevertexai": "Google", "@ai-sdk/openai": "OpenAI", "@langchain/openai": "OpenAI",
    "@ai-sdk/azure": "Microsoft (Azure OpenAI)", "@azure/openai": "Microsoft (Azure OpenAI)",
    "chatgpt": "OpenAI", "@anthropic-ai/sdk": "Anthropic", "@anthropic-ai/claude-agent-sdk": "Anthropic", "@ai-sdk/anthropic": "Anthropic",
    "@langchain/anthropic": "Anthropic", "@anthropic-ai/bedrock-sdk": "AWS (Bedrock)",
    "@anthropic-ai/vertex-sdk": "Google", "@google/genai": "Google",
    "@google/generative-ai": "Google", "@google-cloud/vertexai": "Google",
    "@ai-sdk/google": "Google", "@ai-sdk/google-vertex": "Google",
    "@langchain/google-genai": "Google", "@langchain/google-vertexai": "Google",
    "@aws-sdk/client-bedrock-runtime": "AWS (Bedrock)", "@ai-sdk/amazon-bedrock": "AWS (Bedrock)",
    "@langchain/aws": "AWS (Bedrock)", "groq-sdk": "Groq", "@ai-sdk/groq": "Groq",
    "@langchain/groq": "Groq", "cohere-ai": "Cohere", "@ai-sdk/cohere": "Cohere",
    "@langchain/cohere": "Cohere", "@mistralai/mistralai": "Mistral AI",
    "@ai-sdk/mistral": "Mistral AI", "@langchain/mistralai": "Mistral AI",
    "@ai-sdk/xai": "xAI", "@ai-sdk/deepseek": "DeepSeek", "@ai-sdk/perplexity": "Perplexity",
    "@ai-sdk/fireworks": "Fireworks AI", "@ai-sdk/togetherai": "Together AI",
    "@openrouter/ai-sdk-provider": "OpenRouter", "together-ai": "Together AI",
    "@deepgram/sdk": "Deepgram", "elevenlabs": "ElevenLabs", "@elevenlabs/elevenlabs-js": "ElevenLabs",
    "assemblyai": "AssemblyAI", "voyageai": "Voyage AI", "@fal-ai/client": "fal",
    "replicate": "Replicate", "@huggingface/inference": "Hugging Face", "ollama": LOCAL, "@langchain/ollama": LOCAL, "@mlc-ai/web-llm": LOCAL,
    "@huggingface/transformers": LOCAL, "@xenova/transformers": LOCAL, "node-llama-cpp": LOCAL, "ollama-ai-provider": LOCAL,
}
_JS_IMPORT = re.compile(r"""(?:\bfrom|\bimport|\brequire\(|\bimport\()\s*['"]([^'"\s]+)['"]""")
_JS_URL = re.compile(r"""['"`]https?://([^/'"`\s:$]+)""")
_JS_BASE_URL = re.compile(r"\bbaseU(?:RL|rl)\b\s*:")
_JS_COMMENT = re.compile(r"^\s*(?://|\*|/\*).*$", re.M)
_JS_SUFFIXES = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".svelte", ".vue"}

# Arguments that configure the call instead of carrying data
_NOT_CONTENT = {
    "model", "modelId", "model_id", "model_name", "tools", "tool_choice", "functions",
    "function_call", "temperature", "top_p", "top_k", "max_tokens", "max_completion_tokens",
    "max_output_tokens", "stream", "timeout", "stop", "stop_sequences", "n", "seed", "headers",
    "extra_headers", "response_format", "text_format", "output_format", "api_key", "api_base",
    "base_url", "generation_config", "safety_settings", "inferenceConfig", "contentType",
    "accept", "url", "method", "verify", "auth", "callbacks", "thinking", "reasoning",
    "reasoning_effort", "betas", "logprobs", "num_retries", "encoding_format", "dimensions",
}
_MASKING = re.compile(r"(?i)anonimi|anonymi|pseudon|mask|mascar|redact|scrub|ofusc|obfusc|sanitiz")
# Methods whose result holds nothing beyond the object and the arguments. The result of any
# other call is unknown: it may come from a database, a search or the user.
_PURE_METHODS = {
    "format", "join", "strip", "lstrip", "rstrip", "lower", "upper", "title", "replace", "split",
    "splitlines", "encode", "decode", "dedent", "dumps", "copy", "deepcopy", "append", "items",
    "values", "keys", "get", "to_string", "to_json", "to_csv", "to_dict", "to_markdown", "head",
    "tail", "sample", "iterrows", "itertuples", "from_template", "from_messages",
}
_PURE_FUNCTIONS = {
    "str", "list", "dict", "tuple", "set", "repr", "sorted", "reversed", "enumerate", "zip",
    "len", "int", "float", "bool", "range", "min", "max", "sum", "HumanMessage", "SystemMessage",
    "AIMessage", "PromptTemplate", "ChatPromptTemplate", "StrOutputParser", "JsonOutputParser",
}
_CHAIN_METHODS = {"invoke", "ainvoke", "stream", "astream", "batch", "abatch", "run", "predict",
                  "apredict"}
_SQL_COLUMNS = re.compile(r"(?is)\bselect\s+(.*?)\s+from\b")
_SQL_METHODS = {"execute", "executemany", "read_sql", "read_sql_query", "query", "sql", "fetch",
                "fetch_all", "fetch_one", "fetchrow", "run_query", "execute_query", "text"}
# Keys of a JSON schema: what they hold describes fields, not anyone's data
_SCHEMA_KEYS = {"properties", "input_schema", "inputSchema", "json_schema", "parameters",
                "$defs", "definitions"}
# "normalize_phone" and "send_email" are actions, not data
_VERBS = {
    "send", "get", "set", "normalize", "validate", "parse", "extract", "check", "create", "update",
    "delete", "fetch", "format", "find", "search", "lookup", "generate", "classify", "handle",
    "process", "build", "make", "load", "save", "convert", "enviar", "validar", "buscar",
    "obter", "extrair", "formatar", "gerar", "criar", "salvar",
}
_WHOLE_NAMES = {"username", "fullname", "firstname", "lastname", "surname", "sobrenome", "apelido"}
_NOT_DATA_ENDINGS = {
    "controller", "service", "module", "provider", "router", "middleware", "repository", "endpoint", "check", "checks","bot", "prompt", "prompts", "template", "templates", "schema", "instructions", "tool",
                     "tools", "agent", "parser", "model", "config", "url", "path", "file", "type",
                     "pct", "percent", "rate", "base", "limit", "count", "total", "qtd",
                     # groups and statistics, not one person
                     "bucket", "tier", "bin", "ratio", "mean", "avg", "average", "distribution",
                     "theme", "themes", "synonyms", "category", "categories",
                     # credentials and flags about a channel
                     "token", "password", "secret", "enc", "key", "found", "enabled", "sent"}
_CONTACT_DETAILS = {"time", "date", "status", "id", "subject"}     # "whatsapp_time"
_READERS = {
    "read_csv", "read_json", "read_parquet", "read_table", "read_excel", "open", "load_dataset",
    "read_text", "Path", "scan_csv", "read_ndjson",
}


@dataclass(frozen=True)
class SentField:
    name: str
    category: str
    label: str
    sensitive: bool
    source: str = ""       # data file it comes from, when known
    seen_at: str = ""      # file:line where the name appears


@dataclass(frozen=True)
class Origin:
    """A place where content comes from people, whatever its variable is called."""
    kind: str              # "typed" | "message" | "file" | "voice"
    where: str             # file:line
    proven: bool = True    # followed step by step, or only connected to the call
    linked: bool = True    # False: both are in the project, and the path between them was not seen


@dataclass
class LLMCall:
    file: str
    line: int
    provider: str
    country: Optional[str] = None
    region: Optional[str] = None           # cloud region written in the code
    model: Optional[str] = None
    floating_alias: Optional[bool] = None
    content: str = "undetermined"          # "personal" | "user_content" | "undetermined" | "fixed"
    fields: list[SentField] = field(default_factory=list)
    origins: list[Origin] = field(default_factory=list)
    masked: bool = False                   # goes through a function that says it masks data
    named: list[Origin] = field(default_factory=list, repr=False)
    host: str = ""                         # an address written in the code that is of no known company
    passes_on: bool = False                # not a call to an AI, but to a function of the project that leads to one
    likely: Optional[str] = None           # the only company of the project, when the call does not say which it is

    def to_dict(self) -> dict:
        return {
            "file": self.file, "line": self.line, "provider": self.provider,
            "providerCountry": self.country, "region": self.region, "regionCountry": place_of(self.region), "model": self.model,
            "floatingAlias": self.floating_alias, "content": self.content,
            "personalFields": [
                {"field": f.name, "category": f.category, "label": f.label,
                 "sensitive": f.sensitive, "source": f.source, "seenAt": f.seen_at}
                for f in self.fields
            ],
            "userContent": [{"kind": o.kind, "where": o.where, "proven": o.proven, "linked": o.linked} for o in self.origins],
            "maskingFunction": self.masked, "likelyProvider": self.likely,
        }


@dataclass(frozen=True)
class SdkUse:
    """A file that uses a provider's library or address, seen without following its calls."""
    file: str
    provider: str
    evidence: str      # package or address found


# ── project scan ──────────────────────────────────────────────────────────────

def scan_llm_apis(
    project_path: str, data_files: list[DataFileReport] | None = None,
    issues: list[str] | None = None, sdk_uses: list[SdkUse] | None = None,
    analyzed: set[str] | None = None,
) -> list[LLMCall]:
    """Return the LLM API calls in a project. *data_files* links calls to files whose
    columns are already known; files that could not be analyzed go to *issues*, and
    providers seen in files without a recognised call go to *sdk_uses*. *analyzed* receives
    the files whose calls were followed."""
    sdk_uses = sdk_uses if sdk_uses is not None else []
    root = Path(project_path).resolve()
    issues = issues if issues is not None else []
    modules: list[_Module] = []
    js_files: list[str] = []
    js_texts: dict[str, str] = {}
    py_texts: dict[str, str] = {}
    from .ai_traces import shows_ai  # they use the tables of this module
    from .js_flow import scan_js
    for path in _source_files(root):
        rel = path.relative_to(root).as_posix()
        try:
            if path.stat().st_size > _MAX_FILE_BYTES:
                issues.append(f"{rel}: too large to look for LLM API calls")
                continue
            text = read_text(path)
        except OSError as exc:
            issues.append(f"{rel}: could not be read ({type(exc).__name__})")
            continue
        if path.suffix in _JS_SUFFIXES:
            uses = _js_providers(rel, text)
            sdk_uses += uses
            if not path.name.endswith((".min.js", ".d.ts")) and len(text) < 2_000_000:
                js_texts[rel] = text
            if (uses or _JS_SDK.search(text) or shows_ai(text)) and not TEST_FILE.search(rel):
                js_files.append(rel)
            continue
        try:
            module = _Module(rel, _parse(text, path.suffix), data_files or [])
            modules.append(module)
            py_texts[rel] = text
        except (SyntaxError, ValueError, RecursionError):
            if _PACKAGES.search(text):
                issues.append(f"{rel}: uses an LLM API but could not be parsed")
    js_calls, followed = scan_js(js_texts, set(js_files))
    if analyzed is not None:
        analyzed |= followed
    js_files = [f for f in js_files if f not in followed]
    if js_files:
        shown = ", ".join(js_files[:3]) + (", ..." if len(js_files) > 3 else "")
        issues.append(
            f"{len(js_files)} JavaScript/TypeScript file(s) use an LLM API, but no call "
            f"to it was recognised ({shown})")

    # A function that forwards its argument to an LLM is itself a place where data leaves.
    # Repeat until no new wrapper is found: ask() → send() → client.messages.create()
    functions = {k: v for m in modules for k, v in m.functions.items()}
    methods: dict[str, list[tuple[str, str]]] = {}
    for key in functions:
        if "." in key[1]:
            methods.setdefault(key[1].rpartition(".")[2], []).append(key)
    by_path = {m.path: m for m in modules}
    defined_in: dict[str, list[str]] = {}
    for path, key in functions:
        defined_in.setdefault(key, []).append(path)
    by_name: dict[str, list[tuple[str, _Module]]] = {}
    for path, m in by_path.items():
        at = PurePosixPath(path)
        by_name.setdefault(at.parent.name if at.name == "__init__.py" else at.stem, []).append((path, m))
    for module in modules:
        module.by_name = by_name
        module.functions, module.methods, module.modules = functions, methods, by_path
        module.defined_in = defined_in
    uses_framework = any(v.split(".")[0] in _FRAMEWORKS for m in modules for v in m.imports.values())
    about_videos = any(m.about_videos for m in modules)
    state: dict[str, Origin] = {}
    for module in modules:
        state = module.find_state_origins() | state
    for module in modules:
        module.state_origins = state
        module.frameworks = uses_framework
        module.about_videos = about_videos

    wrappers: dict[tuple[str, str], _Wrapper] = {}
    todo = modules
    for _ in range(_MAX_ROUNDS):
        before = set(wrappers)
        for module in todo:
            wrappers.update(module.find_wrappers(wrappers))
        if len(wrappers) == len(before):
            break
        # Only a file that writes the name of a new one can call it
        names = {part for _, key in wrappers.keys() - before for part in key.split(".")}
        called = re.compile("|".join(map(re.escape, sorted(names))))
        todo = [m for m in modules if called.search(py_texts[m.path])]

    calls = js_calls + [
        LLMCall(file, line, provider, _COUNTRY.get(provider), content="user_content" if kind else "undetermined",
                origins=[Origin(kind, where, False)] if kind else [])
        for file, line, provider, kind, where in scan_n8n(root, _SKIP_DIRS)]
    unseen = []
    for module in modules:
        found = module.find_calls(wrappers)
        calls += found
        if any(c.provider in (UNKNOWN, _BY_NAME) for c in found) or len(module.sdk_providers()) > 1:
            # Several models to choose from: the calls name one, the imports name all.
            # The OpenAI library is left out, since it is also the client of other companies
            sdk_uses += [u for u in module.sdk_providers() if u.evidence != "openai"]
        if analyzed is not None and (found or any(path == module.path for path, _ in wrappers)):
            analyzed.add(module.path)
        if not found and module.sdk() and not any(path == module.path for path, _ in wrappers):
            unseen.append(module.path)
            sdk_uses += module.sdk_providers()
    if any(c.provider == UNKNOWN for c in calls):
        for module in modules:
            built = {c.provider for scope, made in module.scopes for call in made if (c := module._constructor(call, scope))} - {LOCAL, UNKNOWN, _BY_NAME}
            if len(built) > 1 and not TEST_FILE.search(module.path):
                sdk_uses += [SdkUse(module.path, p, "client") for p in sorted(built)]
    if unseen:
        shown = ", ".join(unseen[:3]) + (", ..." if len(unseen) > 3 else "")
        issues.append(f"{len(unseen)} Python file(s) import an LLM client, but no call to it was "
                      f"recognised ({shown})")
    _connect(calls, modules)
    _name_unknown_providers(calls, modules)
    _same_project(calls, py_texts | js_texts)
    texts = {f: t for f, t in (py_texts | js_texts).items() if not TEST_FILE.search(f)}
    for c in calls:                        # a file given to be transcribed is somebody's voice
        lines = texts.get(c.file, "").splitlines()[max(0, c.line - 1):c.line + 2]
        if any(o.kind == "file" for o in c.origins) and re.search(r"audio\.transcri|audio\.translations|whisper|\btranscribe\(", "\n".join(lines)):
            c.origins = [Origin("voice", o.where, o.proven, o.linked) if o.kind == "file" else o for o in c.origins]
    _files(calls, texts)
    everywhere = {p: project_region(p, texts) for p in {c.provider for c in calls}}
    for c in calls:
        text = texts.get(c.file, "")
        c.region = c.region or written_region(c.provider, c.model, text) or (
            everywhere[c.provider] if may_use_project_region(c.provider, text) else None)
    return sorted(calls, key=lambda c: (c.file, c.line))


def _files(calls: list[LLMCall], texts: dict[str, str]) -> None:
    """Add the files that reach an AI by a search index or inside a picture, and drop those that a local model reads."""
    for c in calls:
        local = [o for o in c.origins if o.kind == "file" and read_by_an_own_model(texts, o.where)]
        if local:
            c.origins = [o for o in c.origins if o not in local]
            if not c.origins and c.content == "user_content":
                c.content = "undetermined"
    outside = [c for c in calls if c.provider != LOCAL and not TEST_FILE.search(c.file)]
    for c, where in reached_by_files(texts, outside):
        # A record of its own: the call may be certain about the text, and this is only likely
        calls.append(LLMCall(c.file, c.line, c.provider, c.country, model=c.model, floating_alias=c.floating_alias, content="user_content",
                             origins=[Origin("file", where, proven=False)], host=c.host, likely=c.likely, passes_on=c.passes_on))


def _same_project(calls: list[LLMCall], texts: dict[str, str]) -> None:
    """When nothing sent was recognised, look for a conversation with people in the project.

    A chat with people next to an AI call whose content is unknown is worth saying, and it is
    said as what it is: the path between the two was not seen.
    """
    out = [c for c in calls if c.provider != LOCAL and not TEST_FILE.search(c.file)]
    if any(c.content in ("personal", "user_content") for c in out):
        return
    unknown = [c for c in out if c.content == "undetermined"]
    # A project that talks to people and whose calls hold only fixed text most likely has a call that was missed
    unknown = unknown or [c for c in out if c.content == "fixed"]
    found = conversations(texts) if unknown else {}
    for c in unknown if found else ():
        c.content = "user_content"
        c.origins = [Origin(kind, where, proven=False, linked=False) for kind, where in found.items()]


def _connect(calls: list[LLMCall], modules: list[_Module]) -> None:
    """Give calls that could not be followed the origins found in the functions that lead to them.

    It shows that the two are connected, not that the content is sent: hence proven=False.
    """
    # Function names defined once or twice in the project are enough to say who calls whom
    owners: dict[str, list[tuple[str, str]]] = {}
    for m in modules:
        for scope, _ in m.scopes:
            if scope.key:
                owners.setdefault(scope.key.rpartition(".")[2], []).append((m.path, scope.key))
    callers: dict[tuple[str, str], set[tuple[str, str]]] = {}
    origins: dict[tuple[str, str], dict[str, Origin]] = {}
    lines: dict[str, list[tuple[int, int, tuple[str, str]]]] = {}
    for m in modules:
        if TEST_FILE.search(m.path):
            continue
        for scope, found in m.scopes:
            here = (m.path, scope.key)
            if scope.key:
                lines.setdefault(m.path, []).append((scope.node.lineno, scope.node.end_lineno or 0, here))
            for call in found:
                used = [_last_name(call.func)]
                if used[0] in {"delay", "apply_async", "remote"} and isinstance(call.func, ast.Attribute):
                    used = [_last_name(call.func.value)]
                for name in used:
                    targets = owners.get(name, [])
                    own = isinstance(call.func, ast.Attribute) and len(targets) <= 2 and name in _RUNS and not (
                        isinstance(call.func.value, ast.Name) and call.func.value.id in m.imports
                        and not m._imported(call.func.value.id))
                    if len(targets) <= 12 and (own or name not in _NOT_TELLING):
                        for target in targets:
                            callers.setdefault(target, set()).add(here)
            # Thread(target=answer), {"name": self.ask_name}: functions handed over to be run later
            if scope.key:
                for n in walk(scope.node):
                    # getattr(self, f"handle_{state}")
                    if isinstance(n, ast.Call) and getattr(n.func, "id", "") == "getattr" and len(n.args) > 1 and isinstance(
                            n.args[1], ast.JoinedStr) and isinstance(n.args[1].values[0], ast.Constant):
                        for name, defined in owners.items():
                            if name.startswith(str(n.args[1].values[0].value)):
                                for target in defined:
                                    if target[0] == m.path:
                                        callers.setdefault(target, set()).add(here)
                    name = n.attr if isinstance(n, ast.Attribute) else n.id if isinstance(n, ast.Name) else ""
                    if name in owners and name not in _NOT_TELLING and len(owners[name]) <= 4:
                        for target in owners[name]:
                            if target != here:
                                callers.setdefault(target, set()).add(here)
            flow = _Flow()
            for n in walk(scope.node) if scope.key else ():
                chain = _full_chain(n).split(".") if isinstance(n, ast.Attribute) else []
                if chain and chain[-1] in HTTP_PARTS and chain[-2] in {"request", "req"}:
                    m._origin(flow, n, "file" if "file" in chain[-1].lower() else "typed", proven=False)
            for param in scope.params:
                kind = m._handler_kind(scope, param)
                if kind:
                    m._origin(flow, scope.node, kind, proven=False)
            for call in found:
                kind = m._received(call)
                if kind and not (kind == "voice" and m.about_videos):
                    m._origin(flow, call, kind, proven=False)
            if scope.key and _reads_only_settings(scope.node):
                flow.origins.pop("typed", None)
            if flow.origins:
                origins[here] = flow.origins
    for c in calls:
        if c.content != "undetermined":
            continue
        inside = [(end - start, key) for start, end, key in lines.get(c.file, []) if start <= c.line <= end]
        start = min(inside)[1] if inside else (c.file, "")
        seen, queue = {start}, [start]
        while queue and len(seen) < 400:
            key = queue.pop(0)
            if key in origins:
                c.origins, c.content = list(origins[key].values()), "user_content"
                break
            for caller in sorted(callers.get(key, ())):
                if caller not in seen:
                    seen.add(caller)
                    queue.append(caller)
        if c.content == "undetermined" and c.named:
            c.origins, c.content = c.named, "user_content"


def _reads_only_settings(function: ast.AST) -> bool:
    """Whether every key a function reads is an option of the program: data["target_path"]."""
    keys = {n.slice.value for n in walk(function) if isinstance(n, ast.Subscript) and isinstance(n.ctx, ast.Load)
            and isinstance(n.slice, ast.Constant) and isinstance(n.slice.value, str)}
    keys |= {n.args[0].value for n in walk(function) if isinstance(n, ast.Call) and _last_name(n.func) == "get"
             and n.args and isinstance(n.args[0], ast.Constant) and isinstance(n.args[0].value, str)}
    return bool(keys) and all(sets_up(k) for k in keys)


def _name_unknown_providers(calls: list[LLMCall], modules: list[_Module]) -> None:
    """A model received as an argument is from the only provider of the project, when there is one."""
    known = {c.provider for c in calls} | {u.provider for m in modules for u in m.sdk_providers()}
    known -= {UNKNOWN, _BY_NAME}
    if not known and any(re.search(r"\.(?:CTransformers|LlamaCpp|GPT4All|HuggingFacePipeline)$|^llama_cpp", v)
                         for m in modules for v in m.imports.values()):
        known = {LOCAL}
    provider = known.pop() if len(known) == 1 else UNKNOWN
    for c in calls:
        if c.provider == _BY_NAME:
            c.provider, c.country = provider, _COUNTRY.get(provider)


def _source_files(root: Path) -> Iterator[Path]:
    for folder, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS and d not in {"dist", "build"})
        for name in sorted(files):
            path = Path(folder) / name
            if path.suffix in {".py", ".ipynb"} | _JS_SUFFIXES and not path.is_symlink():
                yield path


def _parse(text: str, suffix: str) -> ast.Module:
    if suffix == ".ipynb":
        cells = json.loads(text).get("cells", [])
        lines = []
        for cell in cells:
            if cell.get("cell_type") == "code":
                source = cell.get("source", [])
                source = source if isinstance(source, str) else "".join(source)
                magic = re.match(r"\s*%%(\w+)", source)
                if magic and magic.group(1) not in {"time", "timeit", "capture"}:
                    continue      # a %%bash, %%html or %%writefile cell
                # "%pip install" and "!ls" are not Python
                lines += [re.sub(r"^(\s*)[%!].*", r"\1pass", ln) for ln in source.splitlines()]
        text = "\n".join(lines)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")      # the scanned code's own SyntaxWarnings
        return ast.parse(text)


# ── one module ────────────────────────────────────────────────────────────────

@dataclass
class _Client:
    provider: str
    region: Optional[str] = None
    model: Optional[str] = None
    host: str = ""


@dataclass
class _Wrapper:
    client: _Client
    params: tuple[str, ...]       # every parameter, in order
    sent: frozenset[str]          # those whose value reaches the LLM


@dataclass
class _Flow:
    """What a value may contain."""
    fields: dict[tuple[str, str], SentField] = field(default_factory=dict)
    origins: dict[str, Origin] = field(default_factory=dict)      # by kind, the first one found
    named: dict[str, Origin] = field(default_factory=dict)        # by the name alone
    state: bool = False           # what a LangGraph graph was given
    params: set[str] = field(default_factory=set)
    undetermined: bool = False
    masked: bool = False


class _Scope:
    """Names assigned in a function (or at module level), whatever the order."""

    def __init__(self, node: ast.AST, parent: Optional[_Scope], class_name: str = ""):
        self.node, self.parent, self.class_name = node, parent, class_name
        self._code: Optional[str] = None
        self.returns: list[ast.AST] = []
        self.values: dict[str, list[ast.AST]] = {}
        self.params: tuple[str, ...] = ()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            a = node.args
            self.params = tuple(p.arg for p in (*a.posonlyargs, *a.args, *a.kwonlyargs))

    @property
    def code(self) -> str:
        """The names in the function, for what they say about each other."""
        if self._code is None:
            self._code = " ".join({n.id if isinstance(n, ast.Name) else n.arg for n in walk(self.node)
                                   if isinstance(n, (ast.Name, ast.arg))})
        return self._code

    @property
    def key(self) -> str:
        """"ask" for a function, "Bot.ask" for a method."""
        name = getattr(self.node, "name", "")
        return f"{self.class_name}.{name}" if self.class_name else name

    @property
    def call_params(self) -> tuple[str, ...]:
        """Parameters as the caller fills them, without "self"."""
        return self.params[1:] if self.params[:1] in {("self",), ("cls",)} else self.params

    def lookup(self, name: str) -> tuple[list[ast.AST], Optional[_Scope]]:
        scope: Optional[_Scope] = self
        while scope:
            if name in scope.values or name in scope.params:
                return scope.values.get(name, []), scope
            scope = scope.parent
        return [], None


class _Module:
    def __init__(self, path: str, tree: ast.Module, data_files: list[DataFileReport]):
        self.path, self.tree = path, tree
        self.text = "\n".join(n.value for n in walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str))   # what is written in it
        self.openai_address: Optional[str] = None
        self.data_files = data_files
        self.imports: dict[str, str] = {}
        self.classes: set[str] = set()
        self.class_attrs: dict[str, list[tuple[ast.AST, _Scope]]] = {}
        self.scopes: list[tuple[_Scope, list[ast.Call]]] = []
        # Every function in the project, by (file, name); shared by scan_llm_apis()
        self.functions: dict[tuple[str, str], tuple[_Module, _Scope]] = {}
        self.modules: dict[str, _Module] = {path: self}
        self.by_name: dict[str, list[tuple[str, _Module]]] = {}   # "client" → client.py and client/__init__.py
        self.methods: dict[str, list[tuple[str, str]]] = {}       # method name → its definitions
        self.defined_in: dict[str, list[str]] = {}                # function → files that define it
        self.state_origins: dict[str, Origin] = {}
        self.top: Optional[_Scope] = None
        self.added: list[tuple[str, ast.AST, _Scope]] = []        # history.append(x) inside a function
        self._homes: dict[str, Optional[tuple[_Module, str]]] = {}
        self._clients: dict[tuple[int, int], Optional[_Client]] = {}
        self.registered: list[tuple[str, str]] = []       # (what receives it, function)
        self.looped: set[int] = set()         # calls inside "while": a conversation in the terminal
        texts = [n.value if isinstance(n, ast.Constant) else n.arg for n in walk(tree)
                 if isinstance(n, ast.arg) or isinstance(n, ast.Constant) and isinstance(n.value, str)]
        self.from_github = any(re.match(r"(?i)x[-_](?:github|gitlab|gitea)[-_](?:event|token)$", t) for t in texts)
        self.realtime = any(t.startswith("wss://") for t in texts)
        self.frameworks = False               # whether the project uses an agent framework
        self.top = _Scope(tree, None)
        self._collect(tree, self.top)
        self.about_videos = any(re.search("youtube|yt_dlp|pytube|moviepy|bilibili|feedparser", v) for v in self.imports.values()) or bool(
            re.search(r"(?i)video|youtube|podcast|subtitle", path))
        for name, value, scope in self.added:
            if name in self.top.values and name not in scope.params and all(
                    any(v is value for _, value, _ in self.added) for v in scope.values.get(name, [])):
                self.top.values[name].append(value)
        roots = {v.lstrip(".").split(".")[0] for v in self.imports.values()}
        self.chat_library = bool(roots & CHAT_LIBRARIES)
        # Functions given to a chat or web framework. "submit" is also how threads are started
        self.handlers = {function for by, function in self.registered if (
            "gradio" in roots if by in GRADIO_EVENTS else by in REGISTERS_HANDLER or self.chat_library)}
        for loop in (n for n in walk(tree) if isinstance(n, ast.While)):
            inside = list(walk(loop))
            if any(isinstance(n, ast.Return) and n.value for n in inside):
                continue              # asks again until the answer is valid: a date, a name of file
            numbers = {id(c) for n in inside if isinstance(n, ast.Call) and getattr(n.func, "id", "") in {"int", "float"}
                       for c in walk(n) if c is not n}
            self.looped |= {id(n) for n in inside if isinstance(n, ast.Call)} - numbers
        self.has_window = any(v.split(".")[0] in {"tkinter", "customtkinter", "PyQt5", "PyQt6", "PySide2", "PySide6"} for v in self.imports.values())
        self.has_ui = any(isinstance(c.func, ast.Attribute) and c.func.attr in UI_INPUTS
                          for _, calls in self.scopes for c in calls)

    # ── collection ────────────────────────────────────────────────────────────

    def _collect(self, node: ast.AST, scope: _Scope) -> None:
        calls: list[ast.Call] = []
        self.scopes.append((scope, calls))
        if scope.params or isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            self.functions[(self.path, scope.key)] = (self, scope)
        stack = [(c, "") for c in ast.iter_child_nodes(node)]
        while stack:
            child, cls = stack.pop()
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self._collect(child, _Scope(child, scope, cls))
                continue
            if isinstance(child, (ast.Return, ast.Yield)) and child.value:
                scope.returns.append(child.value)
            if isinstance(child, ast.Import):
                for a in child.names:
                    self.imports[a.asname or a.name.split(".")[0]] = (
                        a.name if a.asname else a.name.split(".")[0])
            elif isinstance(child, ast.ImportFrom):
                for a in child.names:
                    self.imports[a.asname or a.name] = f"{child.module or ''}.{a.name}"
            elif isinstance(child, ast.Assign):
                for target in child.targets:
                    self._bind(target, child.value, scope)
            elif isinstance(child, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)) and child.value:
                self._bind(child.target, child.value, scope)
            elif isinstance(child, (ast.For, ast.AsyncFor, ast.comprehension)):
                self._bind(child.target, child.iter, scope)
            elif isinstance(child, (ast.With, ast.AsyncWith)):
                for item in child.items:
                    if item.optional_vars:
                        self._bind(item.optional_vars, item.context_expr, scope)
            elif isinstance(child, ast.Call):
                calls.append(child)
                f = child.func
                registered = f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", "")
                if registered in REGISTERS_HANDLER | GRADIO_EVENTS or isinstance(f, ast.Call):
                    for value in (*child.args, *(k.value for k in child.keywords)):
                        for item in value.elts if isinstance(value, ast.List) else [value]:
                            if isinstance(item, ast.Name):
                                self.registered.append((registered, item.id))
                            elif isinstance(item, ast.Attribute) and _is_self(item):
                                self.registered.append((registered, item.attr))
                # messages.append({...}) adds to what "messages" holds
                if (isinstance(f, ast.Attribute) and f.attr in {"append", "extend", "insert"}
                        and child.args):
                    self._bind(f.value, child.args[-1], scope)
                    if isinstance(f.value, ast.Name) and scope is not self.top:
                        self.added.append((f.value.id, child.args[-1], scope))
            if isinstance(child, ast.ClassDef):
                cls = child.name
                self.classes.add(cls)
            stack.extend((c, cls) for c in ast.iter_child_nodes(child))

    def _bind(self, target: ast.AST, value: ast.AST, scope: _Scope) -> None:
        if isinstance(target, ast.Name):
            scope.values.setdefault(target.id, []).append(value)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for i, item in enumerate(target.elts):
                pair = isinstance(value, (ast.Tuple, ast.List)) and len(value.elts) == len(target.elts)
                self._bind(item, value.elts[i] if pair else value, scope)
        elif _session_key(target):
            self.class_attrs.setdefault(_session_key(target), []).append((value, scope))
        elif isinstance(target, ast.Subscript):
            self._bind(target.value, value, scope)
        elif isinstance(target, ast.Attribute) and _is_self(target):
            self.class_attrs.setdefault(target.attr, []).append((value, scope))

    # ── names ─────────────────────────────────────────────────────────────────

    def sdk(self) -> bool:
        """Whether the module imports something that can call an LLM."""
        for full in self.imports.values():
            root, _, name = full.partition(".")
            cls = name.rpartition(".")[2]
            if root in {"openai", "anthropic", "litellm", "ollama", "mistralai", "cohere", "groq",
                        "maritalk", "vertexai"} and (not name or cls in _CLIENTS):
                return True
            if root.startswith("langchain") and cls in _LANGCHAIN or full == "google.genai":
                return True
        return False

    def sdk_providers(self) -> list[SdkUse]:
        """Providers whose own library this module imports."""
        found = {}
        for full in self.imports.values():
            root, _, name = full.partition(".")
            cls = name.rpartition(".")[2]
            provider = (_LANGCHAIN.get(cls) if root.startswith("langchain")
                        else "Google" if full.startswith(("google.genai", "google.generativeai"))
                        else "Microsoft (Azure OpenAI)" if "AzureOpenAI" in cls
                        else _PYTHON_SDK.get(root))
            if provider:
                found[provider] = SdkUse(self.path, provider, root if root != "google" else full)
        return list(found.values())

    def _dotted(self, node: ast.AST) -> str:
        """"client.messages.create" with import aliases expanded, or "" if not a plain chain."""
        parts: list[str] = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if not isinstance(node, ast.Name):
            return ""
        parts.append(self.imports.get(node.id, node.id))
        return ".".join(reversed(parts))

    def _text(self, node: Optional[ast.AST], scope: _Scope, depth: int = 0) -> Optional[str]:
        """The literal string a node stands for, when there is a single one."""
        if isinstance(node, ast.Constant):
            return node.value if isinstance(node.value, str) else None
        if isinstance(node, ast.FormattedValue):
            return self._text(node.value, scope, depth + 1)
        if isinstance(node, ast.JoinedStr):
            head = node.values[0] if node.values else None
            return self._text(head, scope, depth + 1)
        if depth < 5 and isinstance(node, ast.Name):
            values, owner = scope.lookup(node.id)
            if owner and len(values) == 1:
                return self._text(values[0], owner, depth + 1)
            if owner is None and (other := self._imported(node.id)):       # from settings import BASE_URL
                there = other[0].top.values.get(other[1], [])
                return other[0]._text(there[0], other[0].top, depth + 1) if len(there) == 1 else None
        if depth < 5 and isinstance(node, ast.Attribute) and _is_self(node):
            values = self.class_attrs.get(node.attr, [])
            if len(values) == 1:
                return self._text(values[0][0], values[0][1], depth + 1)
        if isinstance(node, ast.Call) and node.args:
            # os.getenv("MODEL", "gpt-4o"): the default is what the code says
            if self._dotted(node.func) in {"os.getenv", "os.environ.get"} and len(node.args) > 1:
                return self._text(node.args[1], scope, depth + 1)
        if isinstance(node, ast.Call) and depth < 5:
            # get_base_url(), and settings.url.rstrip("/")
            if isinstance(node.func, ast.Attribute) and node.func.attr in {"rstrip", "strip", "lstrip"}:
                return self._text(node.func.value, scope, depth + 1)
            function = self._resolve(node, scope, self.functions)
            if function and len(function[1].returns) == 1:
                return function[0]._text(function[1].returns[0], function[1], depth + 1)
        return None

    def _possible_texts(self, node: ast.AST, scope: _Scope) -> list[str]:
        """The literal strings a node may stand for: a name can be given a value in several places."""
        texts = [self._text(node, scope)]
        if texts[0] is None and isinstance(node, ast.Name):
            values, owner = scope.lookup(node.id)
            texts = [self._text(v, owner, 1) for v in values[:10]] if owner else []
        return [t for t in texts if t]

    def _written(self, node: ast.AST, scope: _Scope, depth: int = 0) -> str:
        """The parts of a string that are written in the code: f"{base}/chat/completions"."""
        if isinstance(node, ast.Constant):
            return node.value if isinstance(node.value, str) else ""
        if isinstance(node, (ast.JoinedStr, ast.BinOp, ast.FormattedValue)) and depth < 6:
            return "".join(self._written(c, scope, depth + 1) for c in ast.iter_child_nodes(node))
        if isinstance(node, ast.Name) and depth < 6:
            values, owner = scope.lookup(node.id)
            if owner and len(values) == 1:
                return self._written(values[0], owner, depth + 1)
        if isinstance(node, ast.Call) and depth < 6:
            function = self._resolve(node, scope, self.functions)
            if function:
                module, inner = function
                return " ".join(module._written(v, inner, depth + 1) for v in inner.returns)
        return self._text(node, scope) or ""

    def _argument(self, call: ast.Call, names: set[str], scope: _Scope) -> Optional[str]:
        for kw in call.keywords:
            if kw.arg in names:
                return self._text(kw.value, scope)
        return None

    # ── clients ───────────────────────────────────────────────────────────────

    def _constructor(self, call: ast.Call, scope: _Scope) -> Optional[_Client]:
        name = self._dotted(call.func)
        package, _, cls = name.rpartition(".")
        root = package.split(".")[0]
        model = self._argument(call, {"model", "model_name", "model_id"}, scope)

        if cls in {"connect", "create_connection", "WebSocketApp"} and call.args:       # wss://api.openai.com/v1/realtime
            provider = _known_host(self._written(call.args[0], scope))
            return _Client(provider) if provider else None
        if cls in {"client", "resource"}:      # boto3.client("bedrock-runtime", region_name=...)
            service = self._text(call.args[0], scope) if call.args else (
                self._argument(call, {"service_name"}, scope))
            if service == "bedrock-runtime":
                return _Client("AWS (Bedrock)", self._argument(call, {"region_name"}, scope))
            return None
        if root.startswith("langchain") and cls in _LANGCHAIN:
            client = _Client(_LANGCHAIN[cls], self._argument(call, {"region_name"}, scope), model)
        elif cls in _CLIENTS and root in _CLIENTS[cls][1]:
            provider = _CLIENTS[cls][0] or _CLIENT_BY_PACKAGE.get(root, UNKNOWN)
            if cls == "GenerativeModel" and call.args:
                model = self._text(call.args[0], scope)
            client = _Client(provider, self._argument(call, {"aws_region", "region"}, scope), model)
        elif cls in _AGENT_MODELS and root in {"agno", "phi", "pydantic_ai", "smolagents", "llama_index", "crewai"}:
            client = _Client(_AGENT_MODELS[cls], None, model or (self._text(call.args[0], scope) if call.args else None))
            if client.provider == UNKNOWN:
                client.provider = _litellm_provider(client.model)
        elif re.match(r"[A-Z]|from_|create_|initialize_|load_\w*chain", cls or name):
            given = [k.value for k in call.keywords if k.arg in {
                "llm", "model", "chat_model", "agent", "agents", "llm_chain", "combine_docs_chain", "question_generator"}]
            if cls.startswith(("from_", "create_", "initialize_", "load_")):
                given += call.args[:2]
            return next((c for v in given if not isinstance(v, ast.Constant) and (c := self._client(v, scope))), None)
        else:
            return None

        if cls in {"OpenAI", "AsyncOpenAI"} and any(kw.arg is None for kw in call.keywords):
            client.provider = UNKNOWN              # OpenAI(**options): the address may be among them
        for kw in call.keywords:
            if kw.arg in {"base_url", "openai_api_base", "api_base", "host", "endpoint_url"}:
                address = self._text(kw.value, scope)
                client.provider, client.host = _provider_of_url(address), other_host(address)
        return client

    def _imported(self, name: str) -> Optional[tuple[_Module, str]]:
        """(module, name) of something imported from another file of the project."""
        if name not in self.imports:
            return None
        if name not in self._homes:
            self._homes[name] = self._find_import(name)
        return self._homes[name]

    def _find_import(self, name: str) -> Optional[tuple[_Module, str]]:
        package, _, original = self.imports.get(name, "").rpartition(".")
        tail = package.lstrip(".").replace(".", "/")
        if not tail:
            return None
        found = [m for path, m in self.by_name.get(tail.rpartition("/")[2], ()) if m is not self and (
            path in (f"{tail}.py", f"{tail}/__init__.py") or path.endswith((f"/{tail}.py", f"/{tail}/__init__.py")))]
        return (found[0], original) if len(found) == 1 else None

    def _client(self, node: ast.AST, scope: _Scope, seen: frozenset = frozenset()) -> Optional[_Client]:
        """The LLM client an expression refers to, following assignments and "a | b" chains."""
        mark = (id(node), id(scope))
        if mark in self._clients:
            return self._clients[mark]
        if len(seen) > 60:
            return None
        self._clients[mark] = None          # while it is being looked for: a = a.with_options()
        self._clients[mark] = found = self._find_client(node, scope, seen | {id(node)})
        return found

    def _find_client(self, node: ast.AST, scope: _Scope, seen: frozenset) -> Optional[_Client]:
        if isinstance(node, ast.Call):
            built = self._constructor(node, scope)
            if built:
                return built
            function = self._resolve(node, scope, self.functions)      # get_llm()
            if function:
                module, inner = function
                found = (module._client(v, inner, seen) for v in inner.returns)
                return _outside(found)
            return self._client(node.func, scope, seen)
        if _session_key(node):
            return _outside(self._client(v, s, seen) for v, s in self.class_attrs.get(_session_key(node), []))
        if isinstance(node, ast.Attribute):
            if _is_self(node):
                found = (self._client(v, s, seen) for v, s in self.class_attrs.get(node.attr, []))
                return _outside(found)
            owner = self._instance_of(node.value, scope)
            home = self._imported(owner[1]) if owner else None
            module = home[0] if home else self if owner and owner[1] in self.classes else None
            if module and node.attr in module.class_attrs:
                return _outside(module._client(v, s, seen) for v, s in module.class_attrs[node.attr])
            return self._client(node.value, scope, seen)
        if isinstance(node, ast.Name):
            values, owner = scope.lookup(node.id)
            if owner is None and (other := self._imported(node.id)):
                module, name = other
                found = (module._client(v, module.top, seen) for v in module.top.values.get(name, []))
                return _outside(found)
            found = (self._client(v, owner, seen) for v in values)
            return _outside(found)
        if isinstance(node, ast.Subscript):              # models["gpt-4"]()
            return self._client(node.value, scope, seen)
        if isinstance(node, ast.Lambda):
            return self._client(node.body, scope, seen)
        if isinstance(node, ast.Dict):
            found = (self._client(v, scope, seen) for v in node.values)
            return _outside(found)
        if isinstance(node, (ast.List, ast.Tuple)):       # Crew(agents=[reader, writer])
            return _outside(self._client(v, scope, seen) for v in node.elts)
        if isinstance(node, ast.BinOp):
            return self._client(node.right, scope, seen) or self._client(node.left, scope, seen)
        if isinstance(node, (ast.Await, ast.IfExp, ast.BoolOp)):
            found = (self._client(c, scope, seen) for c in ast.iter_child_nodes(node))
            return _outside(found)
        return None

    # ── places where data leaves ──────────────────────────────────────────────

    def _sink(
        self, call: ast.Call, scope: _Scope, wrappers: dict
    ) -> Optional[tuple[_Client, list[ast.AST]]]:
        """(client, content expressions) when *call* sends something to an LLM."""
        name = self._dotted(call.func)
        content = [a for a in call.args] + [
            kw.value for kw in call.keywords if kw.arg not in _NOT_CONTENT]
        model = self._argument(call, {"model", "modelId", "model_id"}, scope)

        for full, provider in _MODULE_CALLS.items() if name.rpartition(".")[2] in _MODULE_CALL_ENDS else ():
            if name == full or name.endswith("." + full):
                if full.startswith("litellm."):
                    if not model and call.args:
                        model, content = self._text(call.args[0], scope), content[1:]
                    provider = _litellm_provider(model)
                return _Client(provider, None, model), content

        if isinstance(call.func, ast.Attribute) and call.func.attr in {"run", "run_sync", "run_streamed"} and (
                self.imports.get(_last_name(call.func.value), "") == "agents.Runner"):        # the agents of OpenAI
            given = call.args[1:] + [kw.value for kw in call.keywords if kw.arg == "input"]
            return (_Client(self._agents_address()), given) if given else None

        wrapper = self._resolve(call, scope, wrappers)
        if wrapper:
            bound = dict(zip(wrapper.params, call.args))
            bound.update({kw.arg: kw.value for kw in call.keywords if kw.arg})
            return wrapper.client, [v for p, v in bound.items() if p in wrapper.sent]

        # asyncio.to_thread(client.models.generate_content, model=..., contents=...)
        for i, given in enumerate(call.args[:3]):
            if isinstance(given, ast.Attribute) and given.attr in _SEND_METHODS and (client := self._client(given.value, scope)):
                rest = [a for a in call.args[i + 1:]] + [kw.value for kw in call.keywords if kw.arg not in _NOT_CONTENT]
                return _Client(client.provider, client.region, model or client.model, client.host), rest or [given]

        kept = _session_key(call.func)
        if isinstance(call.func, ast.Name) or kept in self.class_attrs:       # qa({"question": q})
            values, owner = scope.lookup(call.func.id) if not kept else (self.class_attrs[kept], scope)
            known = owner and values or isinstance(call.func, ast.Name) and self._imported(call.func.id)
            client = self._client(call.func, scope) if known else None
            return (client, content) if client else None
        if not isinstance(call.func, ast.Attribute):
            return None
        method = call.func.attr
        if method in {"send", "send_json", "send_str"} and self.realtime:
            client = self._client(call.func.value, scope)
            return (client, content) if client else None
        if method in _HTTP_METHODS:
            addresses = [*call.args[:2], *(k.value for k in call.keywords if k.arg == "url")]
            urls = [u for a in addresses for u in self._possible_texts(a, scope)]
            provider = next((p for u in urls if u and (p := _known_host(u))), None)
            if not provider:
                if any(_ENDPOINT.search(self._written(a, scope)) for a in addresses):
                    provider = LOCAL if any(_provider_of_url(u) == LOCAL for u in urls) else UNKNOWN
            if provider:
                body = [a for a in call.args if not self._text(a, scope)]
                body += [kw.value for kw in call.keywords if kw.arg not in _NOT_CONTENT]
                return (_Client(provider, host=next((h for u in urls if (h := other_host(u))), "") if provider == UNKNOWN else ""), body) if body else None      # asks for the list of models: nothing is sent
        if method == "prompt" and any(v.split(".")[0] == "llm" for v in self.imports.values()):
            return _Client(UNKNOWN), content          # the "llm" package: conversation.prompt(text)
        if method in {"query", "kickoff", "kickoff_async"} and (client := self._client(call.func.value, scope)):
            return client, content or [call.func.value]      # Crew(tasks=[...]).kickoff(): the tasks hold what is sent
        by_name = self.frameworks and method in _CHAIN_METHODS | {"acall", "arun", "kickoff", "query", "aquery", "chat", "achat",
                                                                 "stream_chat", "astream_chat"} and (_MODEL_LIKE.search(
            _last_name(call.func.value)) or _last_name(call.func.value) == "provider" and bool(call.args) and re.search(
            r"(?i)prompt|messages", _last_name(call.args[0])) is not None)
        if method not in _SEND_METHODS and not by_name:
            return None
        parent = call.func.value.attr if isinstance(call.func.value, ast.Attribute) else ""
        if method == "create" and parent not in _CREATE_PARENTS:
            return None
        client = self._client(call.func.value, scope)
        if client:
            if method in _CHAIN_METHODS:
                # {"context": retriever} | prompt | llm: the chain adds content of its own
                content = content + self._chain_content(call.func.value, scope)
            return _Client(client.provider, client.region, model or client.model, client.host), content
        roots = {v.split(".")[0] for v in self.imports.values()}
        if method in _VENDOR_METHODS:
            provider, packages = _VENDOR_METHODS[method]
            return _Client(provider if roots & packages else UNKNOWN, None, model), content
        for chain, provider in _KNOWN_CHAINS.items():
            if name.endswith("." + chain) or _attribute_chain(call.func).endswith("." + chain):
                imported = _CHAIN_PACKAGE[provider] in roots
                arguments = {kw.arg for kw in call.keywords}
                if not (arguments & {"model", "max_tokens"} or None in arguments and (
                        imported or "twilio" not in roots)):
                    return None      # Twilio also sends SMS with client.messages.create()
                if imported and provider == "OpenAI":
                    provider = self._openai_address()
                return _Client(provider if imported else UNKNOWN, None, model), content
        if method in {"send_message", "send_message_async", "send_message_stream"} and re.search(r"(?i)chat|convo|session", _last_name(
                call.func.value)) and any(v.startswith(("google.genai", "google.generativeai")) for v in self.imports.values()):
            return _Client("Google", None, model), content      # the chat came as an argument
        if by_name:
            return _Client(_BY_NAME, None, model), content + self._chain_content(call.func.value, scope)
        return None

    def _openai_address(self) -> str:
        """Who answers the OpenAI library in this file: its address can be of another company, or come from a setting."""
        if self.openai_address is None:
            built = {c.provider for scope, calls in self.scopes for call in calls
                     if _last_name(call.func) in _OPENAI_CLIENTS and (c := self._constructor(call, scope))}
            if not built:                      # the client was made in another file, and came as an argument
                built = {c.provider for m in self.modules.values() if not TEST_FILE.search(m.path) for scope, calls in m.scopes for call in calls
                         if _last_name(call.func) in _OPENAI_CLIENTS and (c := m._constructor(call, scope))}
            self.openai_address = built.pop() if len(built) == 1 else UNKNOWN if built else "OpenAI"
        return self.openai_address

    def _agents_address(self) -> str:
        """Who answers the agents of the OpenAI library: a client of another company may be set in another file."""
        if any("LitellmModel" in v or "litellm" in v for m in self.modules.values() for v in m.imports.values()) or any(
                _last_name(c.func) in {"Agent", "RunConfig"} and "/" in (self._text(k.value, scope) or "") for scope, calls in self.scopes
                for c in calls for k in c.keywords if k.arg == "model"):
            return UNKNOWN                     # Agent(model="litellm/anthropic/claude"): any company
        own = self._openai_address()
        if own != "OpenAI" or any(_last_name(c.func) in {"OpenAI", "AsyncOpenAI"} for _, calls in self.scopes for c in calls):
            return own
        others = {m._openai_address() for m in self.modules.values() if m is not self and any(
            v.startswith("agents") for v in m.imports.values()) and not TEST_FILE.search(m.path)}
        return others.pop() if len(others) == 1 else UNKNOWN if len(others - {"OpenAI"}) else "OpenAI"

    def _resolve(self, call: ast.Call, scope: _Scope, table: dict):
        """Entry of *table* for the project function or method that *call* runs, if known.

        *table* is keyed by (file, "function" or "Class.method").
        """
        func = call.func
        if isinstance(func, ast.Name):
            return self._entry(self.imports.get(func.id, ""), func.id, "", table)
        if not isinstance(func, ast.Attribute):
            return None
        if func.attr in {"delay", "apply_async", "remote", "send_task"}:      # run by a worker
            func = func.value
            if isinstance(func, ast.Name):
                return self._entry(self.imports.get(func.id, ""), func.id, "", table)
            if not isinstance(func, ast.Attribute):
                return None
        if _is_self(func):
            return table.get((self.path, f"{scope.class_name}.{func.attr}"))
        if isinstance(func.value, ast.Name) and func.value.id in self.imports:
            found = self._entry(f"{self.imports[func.value.id]}.{func.attr}", func.attr, "", table)
            if found:
                return found
        owner = self._instance_of(func.value, scope)
        found = self._entry(*owner, "." + func.attr, table) if owner else None
        if found or owner and owner[1] in self.classes or func.attr in _COMMON_METHODS or func.attr.startswith("__"):
            return found
        # self.llm.chat_json(): whatever gave the object, few classes have such a method
        if isinstance(func.value, ast.Name) and func.value.id in self.imports and not self._imported(func.value.id):
            return None
        defined = self.methods.get(func.attr, [])
        known = [table[k] for k in defined if k in table]
        return known[0] if known and len(defined) <= (4 if table is not self.functions else 1) else None

    def _entry(self, imported: str, local: str, suffix: str, table: dict):
        """Look up a local name, or an imported one: "app.llm.ask" → app/llm.py, "ask"."""
        if not imported:
            return table.get((self.path, local + suffix))
        module, _, name = imported.rpartition(".")
        tail = module.lstrip(".").replace(".", "/")
        if not tail:
            return None
        found = [table[(path, name + suffix)] for path in self.defined_in.get(name + suffix, ())
                 if (path, name + suffix) in table and (path == f"{tail}.py" or path.endswith(f"/{tail}.py"))]
        return found[0] if len(found) == 1 else None

    def _instance_of(self, node: ast.AST, scope: _Scope, depth: int = 0) -> Optional[tuple[str, str]]:
        """(imported name, local name) of the class an expression is an instance of."""
        if depth > 5:
            return None
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            return self.imports.get(node.func.id, ""), node.func.id
        values: list[tuple[ast.AST, _Scope]] = []
        if isinstance(node, ast.Name):
            found, owner = scope.lookup(node.id)
            values = [(v, owner) for v in found]
        elif isinstance(node, ast.Attribute) and _is_self(node):
            values = self.class_attrs.get(node.attr, [])
        if len(values) == 1:
            return self._instance_of(*values[0], depth + 1)
        return None

    def _received(self, call: ast.Call) -> Optional[str]:
        """Kind of content that a call receives from a person."""
        if self.from_github:
            return None
        name = self._dotted(call.func) or _full_chain(call.func)
        if TERMINAL.search(name):
            # Once, it is an option of the program; again and again, a conversation
            return "typed" if id(call) in self.looped else None
        if isinstance(call.func, ast.Attribute) and call.func.attr == "get" and isinstance(call.func.value, ast.Call) and (
                _last_name(call.func.value) in {"messages", "threads"}):
            return "message"             # service.users().messages().get(): Gmail
        if self.has_window and isinstance(call.func, ast.Attribute) and (
                call.func.attr == "toPlainText" or call.func.attr == "get" and _BOX.search(_last_name(call.func.value))):
            return "typed"                 # entry.get() of tkinter
        return call_origin(name, _last_name(call.func), self.has_ui, _full_chain(call.func),
                           " ".join(ast.unparse(a) for a in call.args[:2]) if _last_name(call.func).startswith((
                               "transcri", "get_transcri")) else "")

    def _handler_kind(self, scope: _Scope, param: str) -> Optional[str]:
        kind = handler_param(scope.node, param, self.chat_library, self._handles_people(scope))
        if kind != "typed":
            return kind
        a = scope.node.args
        annotation = next((p.annotation for p in (*a.posonlyargs, *a.args, *a.kwonlyargs) if p.arg == param), None)
        fields = self._fields_of(_last_name(annotation)) if annotation is not None else None
        # {"project_dir": ..., "profile": ...} sets up the program; it is not what someone has to say
        return kind if fields is None or any(says_something(f) or classify_column(f) for f in fields) else None

    def _fields_of(self, class_name: str) -> Optional[list[str]]:
        """Fields of a class of the project, such as the body of a request, or None if unknown."""
        home = self._imported(class_name)
        module = home[0] if home else self
        return module.class_fields.get(home[1] if home else class_name) or None

    @cached_property
    def class_fields(self) -> dict[str, list[str]]:
        found: dict[str, list[str]] = {}
        for node in walk(self.tree):
            if isinstance(node, ast.ClassDef):
                found.setdefault(node.name, [n.target.id for n in node.body if isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name)])
        return found

    def _handles_people(self, scope: _Scope) -> bool:
        """Whether a function is run by a web or chat framework with what a person sent."""
        return getattr(scope.node, "name", "") in self.handlers

    def _chain_content(self, node: ast.AST, scope: _Scope, depth: int = 0) -> list[ast.AST]:
        """Parts of a LangChain "a | b | llm" chain other than the model itself."""
        if isinstance(node, ast.BinOp):
            return (self._chain_content(node.left, scope, depth)
                    + self._chain_content(node.right, scope, depth))
        if isinstance(node, ast.Name) and depth < 5:
            values, owner = scope.lookup(node.id)
            if owner is scope and len(values) == 1 and isinstance(values[0], (ast.BinOp, ast.Name)):
                return self._chain_content(values[0], scope, depth + 1)
        return [] if self._client(node, scope) else [node]

    def find_wrappers(self, wrappers: dict) -> dict:
        found = {}
        for scope, calls in self.scopes:
            if not scope.params:
                continue
            for call in calls:
                sink = self._sink(call, scope, wrappers)
                if not sink:
                    continue
                flow = self._flow(sink[1], scope)
                sent = flow.params - {"self", "cls"}
                if sent:
                    key = (self.path, scope.key)
                    previous = found.get(key) or wrappers.get(key)
                    if previous:
                        sent |= previous.sent
                    found[key] = _Wrapper(sink[0], scope.call_params, frozenset(sent))
        return found

    def find_calls(self, wrappers: dict) -> list[LLMCall]:
        out = []
        for scope, calls in self.scopes:
            for call in calls:
                sink = self._sink(call, scope, wrappers)
                if not sink:
                    continue
                client, content = sink
                flow = self._flow(content, scope)
                if all(f.category == "address" for f in flow.fields.values()) and flow.fields:
                    # On its own, an address may well be a shop's or a hotel's
                    flow.fields.clear()
                    flow.undetermined = True
                if flow.state and self.state_origins:
                    flow.origins = self.state_origins | flow.origins
                is_wrapper_call = self._resolve(call, scope, wrappers) is not None
                if is_wrapper_call and not flow.fields and not flow.origins:
                    continue     # the call inside the wrapper is already listed
                result = LLMCall(
                    file=self.path, line=call.lineno, provider=client.provider,
                    country=_COUNTRY.get(client.provider), region=client.region,
                    model=client.model, fields=list(flow.fields.values()), masked=flow.masked,
                    origins=list(flow.origins.values()), host=client.host, passes_on=is_wrapper_call,
                )
                if client.model:
                    resolved = resolve_model_id(client.model)
                    result.floating_alias = resolved.floating_alias if resolved.resolved else None
                result.named = list(flow.named.values())
                if flow.fields and any(f.category not in ("online_id", "address") for f in flow.fields.values()):
                    result.content = "personal"
                elif flow.origins:
                    result.content = "user_content"
                elif not (flow.fields or flow.undetermined or flow.params or flow.state):
                    result.content = "fixed"
                out.append(result)
        return out

    # ── what a value contains ─────────────────────────────────────────────────

    def _flow(self, nodes: list[ast.AST], scope: _Scope, seen: set[int] | None = None) -> _Flow:
        flow = _Flow()
        seen = set() if seen is None else seen
        for node in nodes:
            self._trace(node, scope, flow, seen)
        return flow

    def _add(self, flow: _Flow, node: ast.AST, name: str, source: str = "",
             is_key: bool = False) -> bool:
        """Record *name* if it names personal data. is_key: a string key, as in row["cpf"],
        which is read like a column; variable and attribute names need more care."""
        category = personal_name(name, is_key)
        if category is None or name.lower() in {"email", "e_mail", "mail"} and ABOUT_AN_EMAIL.search(self.text):
            return False
        key = (name, source)
        flow.fields.setdefault(key, SentField(
            name, category.id, category.label, category.sensitive, source,
            f"{self.path}:{node.lineno}"))
        return True

    def _behind(self, nodes: Iterable[ast.AST], scope: _Scope, flow: _Flow, seen: set[int]) -> None:
        """Where a value with a telling name came from: "symptoms" is health data, and it is also what somebody typed."""
        inner = _Flow()
        for node in nodes:
            self._trace(node, scope, inner, seen)
        for kind, origin in inner.origins.items():
            flow.origins.setdefault(kind, origin)
        flow.params |= inner.params

    def _trace(self, node: ast.AST, scope: _Scope, flow: _Flow, seen: set[int]) -> None:
        if id(node) in seen:
            return
        if len(seen) > 5000:
            flow.undetermined = True      # gave up: never report that as "fixed"
            return
        seen.add(id(node))

        if isinstance(node, (ast.Constant, ast.Compare)):
            return                    # "idade >= 18" yields True or False, not the age
        if isinstance(node, ast.IfExp):
            self._trace(node.body, scope, flow, seen)
            self._trace(node.orelse, scope, flow, seen)
            return
        name = node.id if isinstance(node, ast.Name) else node.attr if isinstance(node, ast.Attribute) else ""
        built = isinstance(node, ast.Name) and any(isinstance(v, (ast.JoinedStr, ast.Constant, ast.BinOp))
                                                   for v in scope.values.get(node.id, []))
        if name and not built and named_origin(name, scope.code):      # built here: user_message = f"Review {diff}"
            flow.named.setdefault("typed", Origin("typed", f"{self.path}:{node.lineno}", False))
        if isinstance(node, ast.Name):
            if self._names_code(node.id, scope):
                return
            if self._add(flow, node, node.id):
                values, owner = scope.lookup(node.id)
                if owner is not None and node.id in owner.params:
                    kind = self._handler_kind(owner, node.id)
                    if kind:
                        self._origin(flow, node, kind)
                    elif owner is scope:
                        flow.params.add(node.id)
                self._behind(values if owner else (), owner or scope, flow, seen)
                return
            if node.id in {"websocket", "ws"}:           # async for message in websocket
                self._origin(flow, node, "message")
                return
            values, owner = scope.lookup(node.id)
            if owner is None:
                if re.fullmatch(r"(?:flask|quart|bottle)\.request", self.imports.get(node.id, "")):
                    self._origin(flow, node, "typed")
                    return
                flow.undetermined = True          # imported, built-in or defined elsewhere
                return
            if node.id in owner.params:
                kind = self._handler_kind(owner, node.id)
                if kind:
                    self._origin(flow, node, kind)
                    return
                if owner is scope:
                    flow.params.add(node.id)
                else:
                    flow.undetermined = True
            for value in values:
                self._trace(value, owner, flow, seen)
            return
        if isinstance(node, ast.Attribute):
            if node.attr == "full_name" and "repo" in _full_chain(node.value).lower():
                flow.undetermined = True
                return
            if self._add(flow, node, node.attr):
                self._behind([node.value], scope, flow, seen)
                return
            chain = _full_chain(node).split(".")
            if node.attr in HTTP_PARTS and chain[-2:-1] and chain[-2] in {"request", "req"}:
                self._origin(flow, node, "file" if "file" in node.attr.lower() else "typed")
                return
            if "session_state" in chain and self.has_ui:
                self._origin(flow, node, "typed")
                return
            if node.attr == "messages" and chain[0] == "state":
                flow.state = True
                return
            if _is_self(node):
                values = self.class_attrs.get(node.attr, [])
                if not values:
                    flow.undetermined = True
                for value, owner in values:
                    self._trace(value, owner, flow, seen)
                return
            self._trace(node.value, scope, flow, seen)
            return
        if isinstance(node, ast.Subscript):
            if self._dotted(node.value) == "os.environ":
                flow.undetermined = True
                return
            # row["cpf"] and df[["nome", "cpf"]], but not the filter in df[df["idade"] > 30]
            index = node.slice
            keys = [k.value for k in (index.elts if isinstance(index, (ast.List, ast.Tuple))
                                      else [index])
                    if isinstance(k, ast.Constant) and isinstance(k.value, str)]
            if keys == ["full_name"] and "repo" in _full_chain(node.value) + str(ast.dump(node.value)).lower():
                flow.undetermined = True      # payload["repository"]["full_name"]
                return
            if keys and named_origin(keys[0], scope.code):
                flow.named.setdefault("typed", Origin("typed", f"{self.path}:{node.lineno}", False))
            if keys and _last_name(node.value) == "state":
                flow.state = True
                if keys[0] in _STATE_KEYS:
                    return
            if keys:
                if not any([self._add(flow, node, k, is_key=True) for k in keys]):
                    # state["raw_resumes"][-1]["content"]: the outer keys may still tell
                    flow.undetermined = True
                    self._trace(node.value, scope, flow, seen)
                else:
                    self._behind([node.value], scope, flow, seen)
                return
            self._trace(node.value, scope, flow, seen)
            return
        if isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values):
                if isinstance(key, ast.Constant) and key.value in _SCHEMA_KEYS:
                    continue
                if _is_literal(value):
                    continue          # {"ssn": ["social security"]} is a table of field names
                if isinstance(key, ast.Constant) and isinstance(key.value, str) and self._add(flow, node, key.value, is_key=True):
                    continue
                self._trace(value, scope, flow, seen)
            return
        if isinstance(node, ast.Call):
            self._trace_call(node, scope, flow, seen)
            return
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            self._trace(node.elt, scope, flow, seen)   # loop variables are bound to their source
            return
        if isinstance(node, ast.Lambda):
            flow.undetermined = True
            return
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                self._trace(child, scope, flow, seen)

    def _trace_call(self, node: ast.Call, scope: _Scope, flow: _Flow, seen: set[int]) -> None:
        name = self._dotted(node.func) or getattr(node.func, "attr", "")
        method = name.rpartition(".")[2]
        if name in {"int", "float", "bool"} and node.args and isinstance(node.args[0], ast.Call) and TERMINAL.search(
                self._dotted(node.args[0].func)):
            return                             # int(input("how many? "))
        kind = self._received(node)
        if kind == "voice" and self.about_videos:
            kind = None
        if not kind and TERMINAL.search(name) and not self.from_github and node.args and not _OPTION.search(self._written(node.args[0], scope)):
            kind = "typed"                     # asked once, and it does go to the AI
        if kind:
            self._origin(flow, node, kind)
            return
        if name in {"os.getenv", "os.environ.get"}:
            flow.undetermined = True       # a setting such as CLIENT_ID, not a person's data
            return
        if _MASKING.search(method):
            flow.masked = flow.undetermined = True
            return
        if method == "get" and node.args and isinstance(node.args[0], ast.Constant) and node.args[0].value == "full_name" and "repo" in _full_chain(
                node.func).lower():
            flow.undetermined = True           # the name of a repository
            return
        if method in {"get", "getattr", "pop"} and node.args:
            key = next((a.value for a in node.args
                        if isinstance(a, ast.Constant) and isinstance(a.value, str)), None)
            if key and self._add(flow, node, key, is_key=True):
                if isinstance(node.func, ast.Attribute):
                    self._behind([node.func.value], scope, flow, seen)
                return
        if method in _READERS:
            path = self._text(node.args[0], scope) if node.args else None
            report = self._data_file(path)
            if report and report.columns:
                for c in report.columns:
                    flow.fields.setdefault((c.column, report.path), SentField(
                        c.column, c.category, c.label, c.sensitive, report.path,
                        f"{self.path}:{node.lineno}"))
            elif not (path and self._add(flow, node, PurePosixPath(path.replace("\\", "/")).stem, path)):
                flow.undetermined = True
            return
        parts = [*node.args, *(k.value for k in node.keywords)]
        for text in (self._text(p, scope) for p in parts if method in _SQL_METHODS):
            for columns in _SQL_COLUMNS.findall(text or ""):
                for column in re.split(r"[,\s]+", columns):
                    self._add(flow, node, column.rpartition(".")[2], is_key=True)

        target = self._resolve(node, scope, self.functions)
        if target:
            # A function of this project: look at what it returns
            module, inner = target
            if inner.returns and id(inner) not in seen:
                seen.add(id(inner))
                result = module._flow(inner.returns, inner, seen)
                flow.fields.update(result.fields)
                flow.origins = result.origins | flow.origins
                flow.named = result.named | flow.named
                flow.state |= result.state
                flow.undetermined |= result.undetermined
                flow.masked |= result.masked
                bound = dict(zip(inner.call_params, node.args))
                bound.update({k.arg: k.value for k in node.keywords if k.arg})
                for param in sorted(result.params):
                    if param in bound:
                        self._trace(bound[param], scope, flow, seen)
                    else:
                        flow.undetermined = True
                return
            flow.undetermined = True
        if isinstance(node.func, ast.Attribute):
            parts.append(node.func.value)             # df.to_string(), "...".format(x)
        if method not in (_PURE_METHODS if "." in name or isinstance(node.func, ast.Attribute)
                          else _PURE_FUNCTIONS) and method not in _PURE_FUNCTIONS:
            flow.undetermined = True                  # what the call returns is unknown
            known = set(flow.fields)
        else:
            known = None
        for part in parts:
            if isinstance(part, ast.Name) and part.id in self.imports:
                continue                              # json.dumps(x): "json" is not data
            self._trace(part, scope, flow, seen)
        if known is not None:
            # db.get_user(user_id) uses the id to look something up; it does not return it
            for key in [f for f in flow.fields if f not in known]:
                if flow.fields[key].category == "online_id":
                    del flow.fields[key]

    def _origin(self, flow: _Flow, node: ast.AST, kind: str, proven: bool = True) -> None:
        if self.from_github and kind == "typed":
            flow.undetermined = True           # a webhook about code
            return
        flow.origins.setdefault(kind, Origin(kind, f"{self.path}:{node.lineno}", proven))

    def find_state_origins(self) -> dict[str, Origin]:
        """What people sent that is given to a LangGraph graph, whose nodes read it as state."""
        found: dict[str, Origin] = {}
        if not any(v.startswith("langgraph") or self._imported(k) for k, v in self.imports.items()):
            return found
        for scope, calls in self.scopes:
            for call in calls:
                if isinstance(call.func, ast.Attribute) and call.func.attr in _CHAIN_METHODS and call.args:
                    flow = self._flow(call.args[:1], scope)
                    found = flow.origins | found
                    for position, param in enumerate(scope.call_params if flow.params else ()):
                        for other, others in self.scopes if param in flow.params else ():
                            for c in others:
                                if _last_name(c.func) == getattr(scope.node, "name", None) and len(c.args) > position:
                                    found = self._flow([c.args[position]], other).origins | found
            if "state" in scope.params:          # a node: what it returns is read by the others
                for kind, o in self._flow(scope.returns, scope).origins.items():
                    found.setdefault(kind, Origin(kind, o.where, False))
        return found

    def _names_code(self, name: str, scope: _Scope) -> bool:
        """Whether a name is a class or function rather than a value."""
        if scope.lookup(name)[1] is not None:
            return False
        return name in self.classes or (self.path, name) in self.functions or bool(
            name in self.imports and re.match(r"[A-Z][a-z]", name))

    def _data_file(self, path: Optional[str]) -> Optional[DataFileReport]:
        if not path:
            return None
        wanted = PurePosixPath(path.replace("\\", "/"))
        same_name = [r for r in self.data_files if PurePosixPath(r.path).name == wanted.name]
        exact = [r for r in same_name if str(wanted).lstrip("./").endswith(r.path)
                 or r.path.endswith(str(wanted).lstrip("./"))]
        return exact[0] if len(exact) == 1 else None


# ── helpers ───────────────────────────────────────────────────────────────────

_CODE_THINGS = {"func", "function", "fn", "method", "class", "module", "package", "component", "var", "variable", "field",
                "table", "column", "product", "brand", "event", "tag", "test", "symbol", "param", "tool"}


_MESSAGE_PARTS = {"text", "body", "content", "contents", "thread", "message", "draft", "reply", "subject", "html", "texto", "corpo", "conteudo",
                  "assunto", "response", "context", "history", "chain"}
# "Write a reply to the following email": the variable holds the message
ABOUT_AN_EMAIL = re.compile(r"(?i)\b(?:repl(?:y|ies)|respon\w+|summar\w+|rewrit\w+|classif\w+|analy[sz]\w+|resum\w+|triage)\b[^\n]{0,60}\b(?:following |this |the |este |o )?e-?mails?\b"
                            r"|\b(?:following|incoming|received|original) e-?mail\b")


def personal_name(name: str, is_key: bool = False) -> Optional[Category]:
    """Category of the personal data that a name in code stands for, or None."""
    words = [w.lower() for w in re.split(r"[_\-\s.]+|(?<=[a-z])(?=[A-Z])", name) if w]
    if not words or words[-1] in _NOT_DATA_ENDINGS or words[0] in _VERBS:
        return None
    if not is_key and (name.isupper() or set(words) & _AMBIGUOUS_IN_CODE):
        return None
    if re.search(r"^[A-Z]+_(?:[A-Z]+_)?(?:USERNAME|USER|LOGIN|ACCOUNT)$", name):
        return None              # JIRA_USERNAME is a setting
    if not is_key and (words in (["health"], ["username"]) or set(words) & {"repo", "repository", "branch", "commit"}
                       or "dna" in words and len(words) > 1 and not set(words) & {"sample", "patient", "person", "user", "human"}):
        return None              # the health of a server, the full name of a repository
    if set(words) & {"email", "mail"} and set(words) & _MESSAGE_PARTS:
        return None              # email_text: what the message says, not where it goes
    if words in (["display", "name"], ["agent", "name"]):
        return None              # in a sheet they name a person; in code, a label and an AI agent
    if words[-1] == "name" and set(words) & _CODE_THINGS:
        return None              # func_name
    if words[0] in {"max", "min", "num", "total", "count"}:
        return None              # max_emails: how many to read
    if "age" in words and set(words) & {"max", "min", "ms", "days", "hours", "seconds", "minutes", "cache", "message"}:
        return None              # maxAgeMs: how old a file is
    category = classify_column(name)
    if category is None and words[-1] in {"info", "details"} and len(words) > 1:
        category = classify_column("_".join([*words[:-1], "data"]))      # resumeInfo
    if category is None:
        return None
    # "_client" is usually a connection and "User" a chat role: one word that names
    # a kind of person says nothing about the data
    if category.id == "name" and len(words) == 1 and words[0] not in _WHOLE_NAMES:
        return None
    if category.id == "contact" and words[-1] in _CONTACT_DETAILS:
        return None
    return category


def _session_key(node: ast.AST) -> str:
    """"session_state.chat" for st.session_state.chat and st.session_state["chat"], or ""."""
    if isinstance(node, ast.Attribute) and _last_name(node.value) == "session_state":
        return f"session_state.{node.attr}"
    if isinstance(node, ast.Subscript) and _last_name(node.value) == "session_state" and isinstance(
            node.slice, ast.Constant):
        return f"session_state.{node.slice.value}"
    return ""


def _last_name(node: ast.AST) -> str:
    """"llm" of self.llm, "chain" of chain."""
    while isinstance(node, (ast.Call, ast.Subscript, ast.Await)):
        if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant) and isinstance(
                node.slice.value, str) and _MODEL_LIKE.search(node.slice.value):
            return node.slice.value          # session["chain"]
        node = node.func if isinstance(node, ast.Call) else node.value
    return node.attr if isinstance(node, ast.Attribute) else getattr(node, "id", "")


def _is_self(node: ast.Attribute) -> bool:
    return isinstance(node.value, ast.Name) and node.value.id in {"self", "cls"}


def _is_literal(node: ast.AST) -> bool:
    """Whether a value is written out in the code, with nothing computed."""
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return all(_is_literal(e) for e in node.elts)
    if isinstance(node, ast.Dict):
        return all(_is_literal(v) for v in node.values)
    return isinstance(node, ast.Constant)


def _attribute_chain(node: ast.AST) -> str:
    """Attribute names only: get_client().messages.create → ".messages.create"."""
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    return "." + ".".join(reversed(parts))


# input("Path of the video: "): an option of the program
_OPTION = re.compile(r"(?i)\bpath\b|\bfile\w*|folder|director|\burl\b|\blink\b|api.?key|password|token|\by/n\b|\(y|yes/no|press |choice|choose|select|option|model|number|\bport\b|"
                     r"arquivo|pasta|escolha|op[cç][aã]o|s/n|\bdate\b|\bdata\b|\byear\b|\bhow many\b|quant[oa]s")
_BOX = re.compile(r"(?i)(?:entry|text|text_?box|text_?area|input|box|field|prompt|message)\d?$")


def _outside(clients: Iterator[Optional[_Client]]) -> Optional[_Client]:
    """Of the clients a value may be, one that sends data out, if any: a local model must not hide it."""
    known = [c for c in clients if c]
    named = {c.provider for c in known} - {LOCAL, UNKNOWN, _BY_NAME}
    if len(named) > 1:                 # chosen by a setting: naming the first one would be a guess
        return _Client(UNKNOWN, None, None)
    return next((c for c in known if c.provider != LOCAL), known[0] if known else None)


def _full_chain(node: ast.AST) -> str:
    """The same with the first name: "request.form.get"."""
    root = node
    while isinstance(root, ast.Attribute):
        root = root.value
    return getattr(root, "id", "") + _attribute_chain(node) if isinstance(node, ast.Attribute) else getattr(node, "id", "")


def country_of(provider: str) -> Optional[str]:
    return _COUNTRY.get(provider)


def _js_providers(path: str, text: str) -> list[SdkUse]:
    text = _JS_COMMENT.sub("", text)
    found: dict[str, SdkUse] = {}
    for package in _JS_IMPORT.findall(text):
        provider = next((p for name, p in _JS_PACKAGES.items()
                         if package == name or package.startswith(name + "/")), None)
        if provider:
            found.setdefault(provider, SdkUse(path, provider, package))
    hosts = {p: h for h in _JS_URL.findall(text) if (p := _known_host(h))}
    if found or re.search(r"\bfetch\(|\baxios\b|\bgot\b|\.post\(", text):
        for provider, host in hosts.items():
            found.setdefault(provider, SdkUse(path, provider, host))
    # The OpenAI library is also the usual client for other companies' APIs
    openai = found.get("OpenAI")
    if openai and openai.evidence == "openai" and _JS_BASE_URL.search(text):
        if "OpenAI" not in hosts:
            del found["OpenAI"]
            if not found:
                found[UNKNOWN] = SdkUse(path, UNKNOWN, "openai library with another address")
    return list(found.values())


def other_host(url: Optional[str]) -> str:
    """The host of an address that is written in the code and is of no known company."""
    found = re.search(r"https?://([\w.-]+)", url or "")
    return found[1] if found and _provider_of_url(url) == UNKNOWN else ""


def name_likely_providers(calls: list[LLMCall], sdk_uses: list[SdkUse]) -> None:
    """When a project shows a single AI company, a call that does not say its company is likely to go to it."""
    known = {c.provider for c in calls if not TEST_FILE.search(c.file)}
    known |= {u.provider for u in sdk_uses if u.evidence != "openai" and not TEST_FILE.search(u.file)}
    known -= {UNKNOWN, _BY_NAME}
    if len(known) == 1:
        likely = known.pop()
        for c in calls:
            # A file called llamaCppService talks to a model on the machine, not to the company
            if c.provider == UNKNOWN and not c.host and not re.search(r"(?i)llama[._-]?cpp|ollama|lm[._-]?studio|vllm|local", c.file):
                c.likely = likely


def _known_host(url: str) -> Optional[str]:
    try:
        host = (urlparse(url if "//" in url else f"//{url}").hostname or "").lower()
    except ValueError:
        return None
    if not host:
        return None
    if host.startswith("bedrock-runtime.") and host.endswith(".amazonaws.com"):
        return "AWS (Bedrock)"
    for known, provider in _HOSTS.items():
        if host == known or host.endswith(("." + known, "-" + known)):
            return provider
    return None


def _provider_of_url(url: Optional[str]) -> str:
    if not url:
        return UNKNOWN
    known = _known_host(url)
    if known:
        return known
    try:
        host = (urlparse(url if "//" in url else f"//{url}").hostname or "").lower()
    except ValueError:
        return UNKNOWN
    if host in {"localhost", "0.0.0.0", "::1", "host.docker.internal", "ollama", "vllm"} or (
            re.match(r"(127|10)\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.", host)):
        return LOCAL
    return UNKNOWN


def _litellm_provider(model: Optional[str]) -> str:
    if not model:
        return UNKNOWN
    prefix, slash, _ = model.partition("/")
    if slash:
        return _LITELLM_PREFIXES.get(prefix, UNKNOWN)
    resolved = resolve_model_id(model)
    return resolved.hosting_provider or UNKNOWN if resolved.resolved else UNKNOWN
