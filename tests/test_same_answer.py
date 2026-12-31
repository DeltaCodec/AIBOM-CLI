"""The same project gives the same answer every time: what depends on the order of a set changes from one run to the next."""
import os
import subprocess
import sys

PROJECT = {
    "main.py": "import openai, guard, chime\nc = openai.OpenAI()\n\n\ndef ask(name, guard_text, chime_text, model=None):\n"
               "    return c.chat.completions.create(model=model or MODEL, messages=[{'role': 'user', 'content': f'{name} {guard_text} {chime_text}'}])\n\n\n"
               "def run(message):\n    ask(input('name'), guard.read(message), chime.read(message))\n",
    "guard.py": "def read(message):\n    return open('a.txt').read() + input('guard')\n",
    "chime.py": "def read(message):\n    return open('b.txt').read() + input('chime')\n",
    "settings.py": "MODEL = LARGE = 'gpt-4.1'\nmodel = 'gpt-4.1'\n",
    ".env.example": "MODEL=gpt-4.1\nFALLBACK_MODEL=gpt-4.1\n",
}
CODE = """import sys
from aibom.scanner.llm_apis import scan_llm_apis
from aibom.scanner.model_search import search
print(scan_llm_apis(sys.argv[1]), search(sys.argv[1]).models)"""


def test_the_order_of_a_set_changes_nothing(tmp_path):
    for name, text in PROJECT.items():
        (tmp_path / name).write_text(text)
    runs = {subprocess.run([sys.executable, "-c", CODE, str(tmp_path)], env={**os.environ, "PYTHONHASHSEED": str(seed)},
                           capture_output=True, text=True, check=True).stdout for seed in range(6)}
    assert len(runs) == 1 and "gpt-4.1" in runs.pop()
