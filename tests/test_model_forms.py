"""The documented ways of naming a model: each one must be found, and what only looks like one must not."""
import pytest

from aibom.scanner.model_search import search


def names(tmp_path, file, text):
    path = tmp_path / file
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return [m.name for m in search(str(tmp_path)).models]


FOUND = [
    ('a.py', 'import requests\nr=requests.post(f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent?key={K}",json=b)', 'gemini-2.0-flash'),
    ('a.js', 'const r=await fetch(`https://generativelanguage.googleapis.com/v1beta/models/gemini-1.5-pro:generateContent?key=${K}`,{method:"POST"})', 'gemini-1.5-pro'),
    ('a.py', 'API_URL="https://api-inference.huggingface.co/models/facebook/bart-large-cnn"\nr=requests.post(API_URL)', 'facebook/bart-large-cnn'),
    ('a.js', 'const u="https://router.huggingface.co/hf-inference/models/black-forest-labs/FLUX.1-schnell"; fetch(u)', 'black-forest-labs/FLUX.1-schnell'),
    ('a.js', 'const ws=new WebSocket("wss://api.deepgram.com/v1/listen?model=nova-3&language=pt")', 'nova-3'),
    ('a.js', 'const ws=new WebSocket("wss://api.openai.com/v1/realtime?model=gpt-realtime")', 'gpt-realtime'),
    ('a.py', 'import replicate\nout=replicate.run("black-forest-labs/flux-schnell",input={"prompt":p})', 'black-forest-labs/flux-schnell'),
    ('a.py', 'import replicate\nout=replicate.run("stability-ai/sdxl:39ed52f2a78e934b3ba6e2a89f5b1c712de7dfea535525255b1aa35c5565e08b",input={})', 'stability-ai/sdxl'),
    ('a.ts', 'const o=await replicate.run("meta/musicgen",{input:{prompt}})', 'meta/musicgen'),
    ('a.ts', 'const r=await fal.subscribe("fal-ai/flux/dev",{input:{prompt}})', 'fal-ai/flux/dev'),
    ('a.py', 'import fal_client\nr=fal_client.subscribe("fal-ai/kling-video/v2/master/text-to-video",arguments={})', 'fal-ai/kling-video/v2/master/text-to-video'),
    ('a.py', 'import requests\nrequests.post(U,json={"model":"kling-4.0-flash","image_url":u,"duration":5})', 'kling-4.0-flash'),
    ('a.js', 'await fetch(U,{method:"POST",body:JSON.stringify({model:"seedance-2.0-fast",prompt:p})})', 'seedance-2.0-fast'),
    ('a.js', 'await fetch(U,{method:"POST",body:JSON.stringify({model:"gpt-4o-mini",messages})})', 'gpt-4o-mini'),
    ('a.js', 'const body={model:"nano-banana-3",prompt}; await axios.post(U,body)', 'nano-banana-3'),
    ('a.py', 'import boto3\nbedrock.invoke_model(modelId="anthropic.claude-3-haiku-20240307-v1:0",body=b)', 'anthropic.claude-3-haiku-20240307-v1:0'),
    ('a.js', 'new InvokeModelCommand({modelId:"amazon.titan-embed-text-v2:0",body})', 'amazon.titan-embed-text-v2:0'),
    ('w.json', '{\n"connections":{},"nodes":[{\n"parameters":{\n"name":"model",\n"value":"claude-3-5-sonnet-20240620"\n}}]}', 'claude-3-5-sonnet-20240620'),
    ('w.json', '{\n"parameters":{\n"model":{\n"__rl":true,\n"value":"gpt-4o-mini",\n"mode":"list"\n}}}', 'gpt-4o-mini'),
    ('w.json', '{\n"parameters": {"modelId": {"__rl": true, "value": "gpt-4.1-mini", "mode": "list"}}}', 'gpt-4.1-mini'),
    ('config.json', '{\n "model_path": "models/phi-4.i1-Q6_K.gguf"\n}', 'phi-4.i1-Q6_K.gguf'),
    ('a.py', 'from llama_cpp import Llama\nllm=Llama(model_path="./models/mistral-7b-instruct-v0.2.Q4_K_M.gguf")', 'mistral-7b-instruct-v0.2.Q4_K_M.gguf'),
    ('a.py', 'from llama_cpp import Llama\nllm=Llama.from_pretrained(repo_id="Qwen/Qwen2-0.5B-Instruct-GGUF",filename="*q8_0.gguf")', 'Qwen/Qwen2-0.5B-Instruct-GGUF'),
    ('a.py', 'from transformers import pipeline\nc=pipeline("sentiment-analysis",model="distilbert-base-uncased-finetuned-sst-2-english")', 'distilbert-base-uncased-finetuned-sst-2-english'),
    ('a.py', 'from transformers import pipeline\nc=pipeline("ner",model="dslim/bert-base-NER")', 'dslim/bert-base-NER'),
    ('a.py', 'from ultralytics import YOLO\nm=YOLO("yolov8n.pt")', 'yolov8n.pt'),
    ('a.py', 'import torch\nm=torch.hub.load("ultralytics/yolov5","yolov5s")', 'yolov5s'),
    ('a.py', 'from torchvision import models\nm=models.resnet50(pretrained=True)', 'resnet50'),
    ('a.py', 'import timm\nm=timm.create_model("efficientnet_b0",pretrained=True)', 'efficientnet_b0'),
    ('a.py', 'from tensorflow.keras.applications import MobileNetV2\nb=MobileNetV2(weights="imagenet",include_top=False)', 'MobileNetV2'),
    ('a.py', 'import spacy\nn=spacy.load("en_core_web_sm")', 'en_core_web_sm'),
    ('a.py', 'import easyocr\nfrom TTS.api import TTS\nt=TTS("tts_models/multilingual/multi-dataset/xtts_v2")', 'tts_models/multilingual/multi-dataset/xtts_v2'),
    ('a.py', 'from insightface.app import FaceAnalysis\napp=FaceAnalysis(name="buffalo_l")', 'buffalo_l'),
    ('a.py', 'from deepface import DeepFace\nDeepFace.represent(img,model_name="Facenet512")', 'Facenet512'),
    ('a.js', 'const r=await env.AI.run("@cf/meta/llama-3.1-8b-instruct",{messages})', '@cf/meta/llama-3.1-8b-instruct'),
    ('a.ts', 'import {google} from "@ai-sdk/google"\nconst r=await generateText({model:google("gemini-2.5-flash"),prompt})', 'gemini-2.5-flash'),
    ('a.ts', 'const r=await generateText({model:"anthropic/claude-sonnet-4.5",prompt})', 'anthropic/claude-sonnet-4.5'),
    ('a.py', 'client.audio.speech.create(model="eleven_multilingual_v2",voice="x",input=t)', 'eleven_multilingual_v2'),
    ('a.py', 'el.text_to_speech.convert(text=t,voice_id=v,model_id="eleven_turbo_v2_5")', 'eleven_turbo_v2_5'),
    ('a.js', 'export const MODEL_DIRNAME="nomic-embed-text-v1.5"', 'nomic-embed-text-v1.5'),
    ('a.js', 'const GROQ_MODELS=(process.env.GROQ_MODELS||"qwen/qwen3.8-27b").split(","); await groq.chat.completions.create({model:GROQ_MODELS[0],messages})', 'qwen/qwen3.8-27b'),
    ('a.py', 'import argparse\np=argparse.ArgumentParser()\np.add_argument("--base-model",default="openai/whisper-small")\nargs=p.parse_args()\nm=W.from_pretrained(args.base_model)', 'openai/whisper-small'),
    ('a.rs', 'pub const MODEL_NAME: &str = "Qwen3-Coder-30B-A3B-Instruct-Q4_K_M.gguf";', 'Qwen3-Coder-30B-A3B-Instruct-Q4_K_M.gguf'),
    ('a.swift', 'let vad = dir.appending(path: "ggml-silero-v6.2.0.bin")', 'ggml-silero-v6.2.0.bin'),
    ('a.js', 'function pick(){switch(x){case 1:return "gpt-4o";default:return "gpt-4o-mini"}}\nopenai.chat.completions.create({model:pick(),messages})', 'gpt-4o'),
    ('a.sh', 'ollama pull llama3.2:3b', 'llama3.2:3b'),
    ('Dockerfile', 'FROM ollama/ollama\nRUN ollama pull mistral:7b', 'mistral:7b'),
    ('Modelfile', 'FROM llama3.2:1b\nSYSTEM hi', 'llama3.2:1b'),
    ('a.go', 'req := openai.ChatCompletionRequest{Model: "gpt-4o-mini", Messages: m}', 'gpt-4o-mini'),
    ('A.java', 'OpenAiChatModel.builder().modelName("gpt-4o-mini").build();', 'gpt-4o-mini'),
    ('application.properties', 'spring.ai.openai.chat.options.model=gpt-4o', 'gpt-4o'),
    ('a.php', "<?php $r=$client->chat()->create(['model' => 'gpt-3.5-turbo','messages'=>$m]);", 'gpt-3.5-turbo'),
    ('a.rb', 'client.chat(parameters:{model: "gpt-4o", messages: m})', 'gpt-4o'),
    ('a.dart', 'final m=GenerativeModel(model: "gemini-1.5-flash", apiKey: k);', 'gemini-1.5-flash'),
    ('a.kt', 'val m=GenerativeModel(modelName = "gemini-1.5-flash", apiKey=k)', 'gemini-1.5-flash'),
    ('a.swift', 'let q=ChatQuery(messages:m, model: "gpt-4o")', 'gpt-4o'),
    ('a.cs', 'var c=new ChatClient(model: "gpt-4o", apiKey: k);', 'gpt-4o'),
    ('a.rs', 'let r=json!({"model":"gpt-4o-mini","messages":m});', 'gpt-4o-mini'),
    ('index.html', '<script>\nfetch(U,{method:"POST",body:JSON.stringify({model:"gpt-4o-mini",messages:m})})\n</script>', 'gpt-4o-mini'),
    ('get.sh', 'curl -LO https://huggingface.co/ggml-org/whisper-vad/resolve/main/ggml-silero.bin', 'ggml-org/whisper-vad'),
    ('app/models.json', '{"models": [\n  {"name": "openai/gpt-oss-120b", "effort": "low"},\n  {"name": "qwen/qwen3.8-27b", "effort": "none"}\n]}', 'openai/gpt-oss-120b'),
    ('P.java', 'new Preset("DeepSeek", "https://api.deepseek.com/v1", "deepseek-chat"),\nString model;', 'deepseek-chat'),
    ('a.dart', "final models = [\n  'gpt-4o',\n  'claude-3-5-sonnet-latest',\n];", 'claude-3-5-sonnet-latest'),
    ('a.py', 'PARAPHRASER = "humarin/chatgpt_paraphraser_on_T5_base"\nm = AutoModel.from_pretrained(PARAPHRASER)', 'humarin/chatgpt_paraphraser_on_T5_base'),
    ('a.py', 'MODEL_NAME = "pinecone-sparse-english-v0"\nembed(model=MODEL_NAME)', 'pinecone-sparse-english-v0'),
    ('a.py', 'url = f"https://generativelanguage.googleapis.com/v1beta/models/{MODEL}:generateContent"\nMODEL = "gemini-2.0-flash"', 'gemini-2.0-flash'),
    ('a.js', 'export const JUDGES = [{ id: "openai/gpt-5.6-sol", company: "openai" }, { id: "google/gemini-2.5-pro", company: "google" }]\n// model', 'google/gemini-2.5-pro'),
    ('det.py', 'MODEL_FILES = {"face": "face_detection_yunet_2023mar.onnx"}', 'face_detection_yunet_2023mar.onnx'),
]


@pytest.mark.parametrize("file, text, name", FOUND)
def test_found(tmp_path, file, text, name):
    assert name in names(tmp_path, file, text)


@pytest.mark.parametrize("file, text", [
    ("run.sh", 'echo "Try: ollama pull qwen2.5:3b"\n# ollama pull llama3'),
    ("a.go", 'if strings.HasPrefix(model, "claude-3") {}\n// Model: "gpt-4o"'),
    ("a_test.go", 'Model: "gpt-4o"'), ("a.rs", 'let k = "gemma4.rope.freq_base"; // model\n#[cfg(test)]\nmod t { let model = "gpt-4o"; }'),
    ("a.py", 'hf_hub_download("facebook/xnli-v2", "a.parquet", repo_type="dataset")'), ("a.py", 'SPACE_REPO_ID = "me/my-demo-2"\nmodel = 1'),
    ("a.py", 'session = InferenceSession("model_int8.onnx")'), ("a.py", 'MODEL_DIR = "models/ml-32m"\nload_model(MODEL_DIR)'),
    ("a.js", 'const PRICES = {"gpt-4o": 2.5}; const user = {id: "acme/widget-2", model: "T-1000"}'), ("a.py", 'tool = which("whisper-ctranslate2")  # model'),
])
def test_not_a_model(tmp_path, file, text):
    assert names(tmp_path, file, text) == []


ERRORS = [
    ("a.py", 'TASKS = [{"task_id": "code_001"}, {"task_id": "code_002"}]'),
    ("a.py", 'msg = f"{weight:.4f}  (seed {seed:.4f})"'),
    ("a.py", "import os\nport = os.getenv('QWEN3_PORT', '8000')"),
    ("a.py", 'from huggingface_hub import snapshot_download\nsnapshot_download(repo_id="DCI-Agent/dci-bench", repo_type="dataset")'),
    ("a.js", "const BBJ_PLUGINS_REPO = 'BBj-Plugins/webforj-bbjship'; const DEFAULT_REPO = 'acme/widget-2'"),
    ("a.py", 'experiment_name = "yolov10m_color_run1"\nschema = {"schema_version": "yolo_replay10k_v8"}'),
    ("a.py", 'trainer = dict(metric_for_best_model="macro_f1")\nst.text_input("id", placeholder="username/my-finetuned-model")'),
    ("a.swift", 'let badURL = dir.appendingPathComponent("error.gguf"); let evil = "evil.gguf"'),
    ("a.py", 'EFFORT_SUPPORTED_PREFIXES = ("claude-fable-5", "claude-opus-4")'),
    ("a.py", 'torch.save(quantized.state_dict(), OUT / "cnn_int8_static.pth")'),
]


@pytest.mark.parametrize("file,text", ERRORS)
def test_errors_seen_in_real_projects(tmp_path, file, text):
    assert names(tmp_path, file, text) == []


KEPT = [
    ("types.go", 'const EmbeddingModelBGELarge EmbeddingModel = "bge-large"', "bge-large"),
    ("application.yml", "model: ${OLLAMA_EMBEDDING_MODEL:mxbai-embed-large}", "mxbai-embed-large"),
    ("a.py", 'vad = load("models/silero_vad.onnx")', "silero_vad.onnx"),
    ("flow.json", r'{"jsCode": "const body = JSON.stringify({\n  model: \"anthropic/claude-sonnet-4-20250514\",\n  input: prompt words here})"}', "claude-sonnet-4-20250514"),
]


@pytest.mark.parametrize("file,text,model", KEPT)
def test_not_lost_with_the_errors(tmp_path, file, text, model):
    assert any(model in n for n in names(tmp_path, file, text))


MORE_ERRORS = [
    ("a.py", 'from transformers import AutoModel\ndef fail(code):\n    return AutoModel.from_pretrained(code)\n\ncode = "secure-chat/invalid-key"\nreturn_({"code": "moderation/not-found"})'),
    ("a.js", 'const TASK = "text-to-image"; const model = {tags: ["image-to-video"], kind: "text-to-video"}'),
    ("bug.json", '{"repository": "fluxcd/flux2", "model": ""}'),
    ("bug.json", '{"repository": "ling0322/libwaifu"}'),
    ("a.py", 'print(f"{span:.3f}")\nmodel = f"{span:.6f}"'),
    ("a.py", 'DB = "local/journal-2.sqlite3"\nSCORE_TEMPLATE_PATH = "model-servers/qwen3_reranker.jinja"'),
    ("a.yaml", "template: qwen3_nothink"),
]


@pytest.mark.parametrize("file,text", MORE_ERRORS)
def test_errors_of_the_second_batch(tmp_path, file, text):
    assert names(tmp_path, file, text) == []


ORDINARY = [      # found in projects drawn by language and date alone
    ("parts.py", 'model = "functional-5V"\nprice = 3'),
    ("hub.py", "import torch\nmodel = torch.hub.load('pytorch/vision:v0.10.0', load_it())"),
    ("zero.py", 'import torch\nfile = os.path.join(d, "zero_pp_rank_0_mp_rank_00_model_states.pt")\nother = "mp_rank_00_model_states.pt"'),
    ("registry.py", 'import torch\nNETWORKS = {"llama": ("llama", "LlamaForCausalLM"), "qwen2": ("qwen2", "Qwen2ForCausalLM")}\nVISION = ["qwen2_vl", "qwen2_5_vl"]'),
    ("a.json", '{"url": "https://raw.githubusercontent.com/deepseek-ai/deepseek-harness/master/package.json"}'),
    ("a.ps1", "[ValidateSet('grok-build', 'claude-code')] $client"),
    ("a.py", 'if "gemma-tokenizer-2b" not in tokenizer.name_or_path: pass'),
    ("internal/testdata/session.json", '{"model": "gemini-2.5-pro"}'),
]


@pytest.mark.parametrize("file,text", ORDINARY)
def test_errors_of_ordinary_projects(tmp_path, file, text):
    assert names(tmp_path, file, text) == []


def test_a_family_alone_is_a_model_for_ollama(tmp_path):
    assert names(tmp_path, "a.py", 'import ollama\nMODELS = ["llama3.2", "mistral", "qwen2.5"]') != []


ORDINARY_2 = [
    ("config.json", '{"model_type": "qwen3", "architectures": ["Qwen3ForCausalLM"]}'),
    ("unet.py", 'import torch\nPARTS = ["patch_embedding", "text_embedding", "time_embedding"]\nsave = getattr(model, "finalize_pending_int8", None)'),
    ("loader.py", 'import torch\nfor section in ("qwen3_config", "language_config"): pass'),
    ("audio.rs", 'fn name() { f.write_str("wav_16000"); f.write_str("pcm_44100") } // elevenlabs'),
    ("routes.ts", "const ROUTES = [{id: 'llm7-free'}]"),
    ("Tests/CoreTests/BarTests.swift", 'XCTAssertEqual(model, "gpt-5.5")'),
]


@pytest.mark.parametrize("file,text", ORDINARY_2)
def test_errors_of_the_second_batch_of_ordinary_projects(tmp_path, file, text):
    assert names(tmp_path, file, text) == []


@pytest.mark.parametrize("name,start,beside,model", [
    ("seabios.bin", b"\x00\x10", "", False), ("mflac0_rc4_key.bin", b"abc", "", False), ("producer.metadata.v9.bin", b"\x4e", "", False),
    ("pytorch_model-00001-of-00002.bin", b"", "", True), ("ggml-base.en.bin", b"", "", True), ("small.bin", b"lmgg\x01", "", True),
    ("old.bin", b"\x80\x02}", "", True), ("speaker.bin", b"abc", '{"model_type": "bert"}', True), ("speaker.bin", b"abc", '{"name": "app"}', False),
])
def test_a_bin_file_must_show_that_it_is_a_model(tmp_path, name, start, beside, model):
    from aibom.scanner.models import scan_models
    (tmp_path / name).write_bytes(start)
    if beside:
        (tmp_path / "config.json").write_text(beside)
    assert [m.path for m in scan_models(str(tmp_path))] == ([name] if model else [])


@pytest.mark.parametrize("file,text", [
    ("page.tsx", '<div className="span-2">AI</div>'), ("ci.yml", "artifact: falcon-1024-bench-data # torch"), ("rae.py", "import torch\nencoder_cls: str = 'Dinov2withNorm'"),
    ("serve.py", 'import vllm\nrun(reasoning_parser="qwen3")'),
])
def test_errors_of_the_third_batch_of_ordinary_projects(tmp_path, file, text):
    assert names(tmp_path, file, text) == []


def test_pkl_is_also_a_language(tmp_path):
    from aibom.scanner.models import scan_models
    (tmp_path / "Taskfile.pkl").write_text('amends "package://x"\nlocal sources = 1\n')
    (tmp_path / "churn.pkl").write_bytes(b"\x80\x04\x95abc")
    assert [m.path for m in scan_models(str(tmp_path))] == ["churn.pkl"]
