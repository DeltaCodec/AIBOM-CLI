"""What people send, followed to the AI call in JavaScript and TypeScript."""
import pytest

from aibom.scanner.llm_apis import scan_llm_apis

AI = """import OpenAI from "openai";
const client = new OpenAI();
export async function ask(x) {
  return client.chat.completions.create({ model: "gpt-4o", messages: [{ role: "user", content: x }] });
}
"""


def scan(tmp_path, files):
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    return scan_llm_apis(str(tmp_path))


def origins(calls):
    return {(o.kind, o.where, o.proven) for c in calls if c.content == "user_content" for o in c.origins}


@pytest.mark.parametrize("name,code,kind,line", [
    ("app/api/chat/route.ts", "export async function POST(req: Request) {\n  const { z } = await req.json();\n  await ask(z);\n}\n", "typed", 3),
    ("server.js", "app.post('/x', async (req, res) => {\n  const z = `Q: ${req.body.z}`;\n  res.json(await ask(z));\n});\n", "typed", 3),
    ("bot.js", "import { Client } from 'whatsapp-web.js';\nclient.on('message', async (m) => {\n  ask(m.body);\n});\n", "message", 4),
    ("bg.js", "chrome.runtime.onMessage.addListener((r) => {\n  ask(r.z);\n});\n", "typed", 3),
    ("ui.tsx", "export function C() {\n  const [z, setZ] = useState('');\n  const go = () => ask(z);\n"
               "  return <input onChange={(e) => setZ(e.target.value)} />;\n}\n", "typed", 5),
    ("act.ts", "'use server'\nexport async function run(text: string) {\n  return ask(text);\n}\n", "typed", None),
    ("App.vue", "<template><p/></template>\n<script>\nfunction go() { ask(document.getElementById('q').value) }\n</script>\n", "typed", None),
    ("up.ts", "export async function POST(req) {\n  const f = await req.formData();\n  ask(f.get('file'));\n}\n", "file", None),
])
def test_origin_is_followed_to_the_call(tmp_path, name, code, kind, line):
    code = code if name.endswith(".vue") or code.startswith("'use") else "import { ask } from '@/ai';\n" + code
    if name == "act.ts":
        code = "'use server'\nimport { ask } from './ai';\n" + code.partition("\n")[2]
    if name.endswith(".vue"):
        code = code.replace("<script>\n", "<script>\nimport { ask } from './ai';\n")
    found = origins(scan(tmp_path, {"src/ai.ts": AI, f"src/{name}": code}))
    assert any(k == kind and w.startswith(f"src/{name}") and (line is None or w.endswith(f":{line}")) and proven
               for k, w, proven in found), found


@pytest.mark.parametrize("code", [
    "app.post('/scan', async (req, res) => { const { repoUrl, mode } = req.body; ask(clone(repoUrl, mode)); });\n",
    "import { getInput } from '@actions/core';\nconst req = event(); ask(req.body);\n",
    "import { program } from 'commander';\nprogram.command('x').action((file) => ask(read(file)));\n",
    "ask('Write a poem about the sea');\n",
])
def test_what_does_not_come_from_people(tmp_path, code):
    assert origins(scan(tmp_path, {"src/ai.ts": AI, "src/a.ts": "import { ask } from './ai';\n" + code})) == set()


@pytest.mark.parametrize("code,provider", [
    ("import { generateText } from 'ai';\nimport { groq } from '@ai-sdk/groq';\ngenerateText({ model: groq('x'), prompt: z });", "Groq"),
    ("import { GoogleGenAI } from '@google/genai';\nconst chat = new GoogleGenAI({}).chats.create({});\nchat.sendMessage({ message: z });", "Google"),
    ("const U = { a: 'https://api.anthropic.com/v1/messages' };\nfetch(U.a, { method: 'POST', body: JSON.stringify({ z }) });", "Anthropic"),
    ("fetch(url, { body: JSON.stringify({ model, messages: [{ role: 'user', content: z }] }) });\nnew OpenAI();", "unknown provider"),
    ("import { BedrockRuntimeClient, ConverseCommand } from '@aws-sdk/client-bedrock-runtime';\nc.send(new ConverseCommand({ messages: z }));", "AWS (Bedrock)"),
    ("export default { fetch: (r, env) => env.AI.run('@cf/meta/llama', { prompt: z }) };", "Cloudflare (Workers AI)"),
])
def test_calls_without_a_wrapper(tmp_path, code, provider):
    assert provider in {c.provider for c in scan(tmp_path, {"a.ts": code})}


def test_code_that_never_ends_or_is_broken(tmp_path):
    chain = "".join(f"function f{i}(x) {{ return f{i + 1}(x) + f{i + 2}(x); }}\n" for i in range(400))
    calls = scan(tmp_path, {"src/ai.ts": AI, "src/a.js": "import { ask } from './ai';\n" + chain + "ask(f0(z));\nconst = ;\n",
                            "src/bundle.js": "import OpenAI from 'openai';" + "x" * 500_000})
    assert {c.content for c in calls} == {"undetermined"}
