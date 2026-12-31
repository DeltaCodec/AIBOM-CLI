"""Files that reach an AI by a way the calls do not show.

A document that people upload is cut into pieces, kept in a search index and read back when somebody asks: the
company that answers receives those pieces, and so does the one that makes the index. The code between the two
ends runs at different moments, so there is no line to follow, and what is found here is only ever "likely".
"""
from __future__ import annotations

import re

_UPLOAD = re.compile(
    r"accept_file=(?:True|[\"']multiple)|UploadFile\b|\.file_uploader\(|\.camera_input\(|request\.files\b|\breq\.files?\b|\bmulter\(|useDropzone|gr\.(?:File|UploadButton|Image)\(|AskFileMessage|"
    r"\b(?:message|msg)\.(?:photo|document)\b|instanceof File\b|type=[\"']file[\"']|\.files\b.{0,20}\.arrayBuffer")
_CUT = re.compile(r"TextSplitter|SentenceSplitter|VectorStoreIndex|SimpleDirectoryReader|(?:from|add)_documents\(|(?:from|add)Documents\(|"
                  r"\bcreate_?chunks\(|\bmake_?chunks\(|\bfrom_texts\(|\badd_texts\(|(?:chunk|split)_?(?:text|document|pages?)s?\(|(?:chunk|split)(?:Text|Document)s?\(", re.I)
_SEARCH = re.compile(r"similarity_?search|as_?retriever|\.query\(|query_points|\bretriev|\btop_?k\b|match_documents|\.knn_search\(|\.search\(", re.I)
_EMBED = re.compile(r"embed", re.I)
# A picture, a page or a recording put in the request to a model
_PART = re.compile(r"""["']type["']\s*:\s*["'](?:image_url|input_image|image|input_file|document|input_audio)["']|\btype:\s*["'](?:image_url|input_image|image|document|file)["']|"""
                   r"""inline_data|inlineData|Part\.from_(?:bytes|data|uri)|genai\.upload_file|\.files\.upload\(""")
_GEMINI = re.compile(r"google\.genai|google import genai|google\.generativeai")
_PICTURE = re.compile(r"PIL\.Image|\bImage\.open\(")            # Gemini takes the picture itself: send_message([prompt, image])
_OWN_MODEL = re.compile(r"(?m)^\s*(?:import|from)\s+(?:torch|torchvision|tensorflow|keras|onnxruntime|ultralytics|timm)\b|joblib\.load\(")
_READS_TEXT = re.compile(r"(?i)pdf|docx|extract_text|\.decode\(|ocr|tesseract|whisper")


def _place(texts: dict[str, str], sign: re.Pattern) -> str:
    """The first place of *sign*, in the server when it is there and not only in the page."""
    found = [(path.endswith((".tsx", ".jsx")), path, m) for path, text in sorted(texts.items()) if (m := sign.search(text))]
    if not found:
        return ""
    _, path, m = min(found, key=lambda f: f[0])
    return f"{path}:{texts[path].count(chr(10), 0, m.start()) + 1}"


def reached_by_files(texts: dict[str, str], calls: list) -> list[tuple[object, str]]:
    """[(call, where the file comes in)]: one call of each company that likely receives what people upload."""
    where = _place(texts, _UPLOAD)
    if not where:
        return []
    sent = [c for c in calls if c.content in ("personal", "user_content", "undetermined")]
    chosen = []
    indexed = [t for t in texts.values() if _CUT.search(t)]
    if indexed and any(_SEARCH.search(t) for t in texts.values()) and any(_EMBED.search(t) for t in texts.values()):
        chosen += [c for c in sent if c.content != "undetermined" or _EMBED.search(texts.get(c.file, ""))]
    with_part = {path for path, text in texts.items() if _PART.search(text) or _GEMINI.search(text) and _PICTURE.search(text)}
    if with_part:
        near = [c for c in sent if c.file in with_part]
        chosen += near or (sent if len({c.provider for c in sent}) == 1 else [])
    out: dict[str, tuple[object, str]] = {}
    for c in chosen:
        out.setdefault(c.provider, (c, where))
    told = {c.provider for c in calls for o in c.origins if o.kind == "file"}
    return [found for provider, found in out.items() if provider not in told]


def read_by_an_own_model(texts: dict[str, str], where: str) -> bool:
    """Whether the file that comes in at *where* is a picture for a model of the project itself, and not text for the AI."""
    text = texts.get(where.rpartition(":")[0], "")
    return bool(_OWN_MODEL.search(text)) and not _PART.search(text) and not _READS_TEXT.search(text)
