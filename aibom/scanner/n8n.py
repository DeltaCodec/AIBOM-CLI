"""AI calls of n8n workflows: programs drawn as boxes, saved as JSON files."""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

from .origins import TEST_FILE

_MODELS = {
    "openai": "OpenAI", "anthropic": "Anthropic", "googlegemini": "Google", "googlevertex": "Google", "groq": "Groq", "mistral": "Mistral AI",
    "azureopenai": "Microsoft (Azure OpenAI)", "awsbedrock": "AWS (Bedrock)", "deepseek": "DeepSeek", "openrouter": "OpenRouter",
    "cohere": "Cohere", "xai": "xAI", "xaigrok": "xAI", "huggingface": "Hugging Face", "huggingfaceinference": "Hugging Face", "ollama": "local model",
}
_NODE = re.compile(r"^@?[\w-]*/?n8n-nodes-langchain\.(?:lmChat|lmOpen|lm|embeddings)?(\w+)$")
# What starts the workflow with something of a person. A plain webhook may be another system: it is not here
_TRIGGERS = {"chattrigger": "typed", "formtrigger": "typed", "telegramtrigger": "message", "whatsapptrigger": "message", "slacktrigger": "message",
             "gmailtrigger": "message", "emailreadimap": "message", "microsoftoutlooktrigger": "message", "facebooktrigger": "message"}
_MAX_BYTES = 5_000_000


def scan_n8n(root: Path, skip: set[str]) -> list[tuple[str, int, str, str, str]]:
    """(file, line, company, kind of what a person sends or "", where it comes in) of each model of each workflow."""
    found = []
    for folder, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in skip)
        for name in sorted(files):
            path = Path(folder) / name
            rel = path.relative_to(root).as_posix()
            if not name.endswith(".json") or path.is_symlink() or TEST_FILE.search(rel) or path.stat().st_size > _MAX_BYTES:
                continue
            try:
                text = path.read_text(encoding="utf-8")
                nodes = json.loads(text).get("nodes") if "n8n-nodes-langchain" in text else None
            except (OSError, ValueError, AttributeError, RecursionError):
                continue
            nodes = [n for n in nodes if isinstance(n, dict) and isinstance(n.get("type"), str) and not n.get("disabled")] if isinstance(nodes, list) else []

            def at(node: dict) -> int:
                return text.count("\n", 0, max(0, text.find(json.dumps(node["type"])))) + 1
            start = next(((kind, f"{rel}:{at(n)}") for n in nodes if (kind := _TRIGGERS.get(n["type"].rpartition(".")[2].lower()))), ("", ""))
            seen = set()
            for node in nodes:
                match = _NODE.match(node["type"])
                company = _MODELS.get(match[1].lower()) if match else None
                if company and company not in seen:
                    seen.add(company)
                    found.append((rel, at(node), company, *start))
    return found
