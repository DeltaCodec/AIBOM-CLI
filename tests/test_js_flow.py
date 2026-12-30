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
    ("form.jsx", "export function C() {\n  const [v, setV] = useState({});\n  const change = (e) => {\n"
                 "    const { name, value } = e.target;\n    setV((old) => ({ ...old, [name]: value }));\n  };\n"
                 "  const go = () => ask(`Trip to ${v.z}`);\n  return <input name='z' onChange={change} />;\n}\n", "typed", None),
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


@pytest.mark.parametrize("files", [
    # a function handed to a component under another name
    {"src/Chat.jsx": "import { ask } from './ai';\nimport { Box } from './Box';\nexport function Chat() { const go = async (c) => { await ask(c) };\n"
                     "  return <Box onSend={go} />; }\n",
     "src/Box.jsx": "export function Box({ onSend }) { const [z, setZ] = useState('');\n"
                    "  return <form onSubmit={() => onSend(z)}><input onChange={(e) => setZ(e.target.value)} /></form>; }\n"},
    # a default export imported under another name, and state kept in a context
    {"src/run.js": "import { ask } from './ai';\nasync function run(x) { return ask(x); }\nexport default run;\n",
     "src/Ctx.jsx": "import runChat from './run';\nexport const Ctx = () => { const [words, setWords] = useState('');\n"
                    "  const go = () => runChat(words); return <C.Provider value={{ setWords, go }} />; }\n",
     "src/App.jsx": "import { Ctx } from './Ctx';\nimport { Main } from './Main';\n",
     "src/Main.jsx": "export const Main = () => { const { setWords } = useContext(C);\n"
                     "  return <input onChange={(e) => setWords(e.target.value)} />; }\n"},
])
def test_content_is_followed_across_components(tmp_path, files):
    assert "typed" in {k for k, _, _ in origins(scan(tmp_path, {"src/ai.ts": AI, **files}))}


def test_address_in_a_setting_with_the_key_of_an_ai_service(tmp_path):
    calls = scan(tmp_path, {"a.js": "const url = process.env.API_URL;\nexport const go = (p) => fetch(url, { method: 'POST',\n"
                                    "  headers: { Authorization: `Bearer ${process.env.OPENAI_KEY}` }, body: JSON.stringify(p) });\n"})
    assert [c.provider for c in calls] == ["unknown provider"]


@pytest.mark.parametrize("code", ["git(['blame', '--line-porcelain']);\nconst email = blame();\nask(email);\n",
                                  "const maxAgeMs = 5;\nask(`Files older than ${maxAgeMs}`);\n"])
def test_names_that_are_not_about_users(tmp_path, code):
    calls = scan(tmp_path, {"src/ai.ts": AI, "src/a.ts": "import { ask } from './ai';\n" + code})
    assert not [f for c in calls for f in c.fields]


@pytest.mark.parametrize("code,provider,kind", [
    ("const ai = new WebSocket('wss://api.openai.com/v1/realtime');\nclient.on('message', (m) => ai.send(m));\n", "OpenAI", "message"),
    ("import { ChatGPTAPI } from 'chatgpt';\nasync function start() { const api = new ChatGPTAPI({}); return api; }\n"
     "const api = await start().catch(fail);\napp.post('/x', (req, res) => api.sendMessage(req.body.z));\n", "OpenAI", "typed"),
    ("import OpenAI from 'openai';\nconst c = new OpenAI();\nipcMain.handle('ask', (event, z) => "
     "c.chat.completions.create({ model: 'm', messages: [{ role: 'user', content: z }] }));\n", "OpenAI", "typed"),
])
def test_other_ways_in_and_out(tmp_path, code, provider, kind):
    calls = scan(tmp_path, {"a.js": code})
    assert (provider, kind) in {(c.provider, o.kind) for c in calls for o in c.origins}
