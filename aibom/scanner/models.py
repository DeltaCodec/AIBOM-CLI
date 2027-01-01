import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from .model_inspector import ModelInspection, inspect_model_dir, inspect_pickle_file
from .textfile import read_text

MODEL_EXTENSIONS = {
    ".pt", ".pth", ".bin", ".ckpt", ".safetensors",
    ".h5", ".pb", ".onnx", ".tflite", ".pkl", ".pickle", ".joblib",
    ".mlmodel", ".engine", ".plan",
}

TRAINING_SCRIPT_PATTERNS = {
    "train.py", "train_*.py", "finetune.py", "finetune_*.py",
    "pretrain.py", "run_training.py", "main.py",
}

HF_SOURCE_FILES = {"config.json", "tokenizer.json", "tokenizer_config.json", "model_card.md"}

KNOWN_CHECKPOINT_DIRS = {
    "checkpoints", "checkpoint", "ckpts", "saved_models",
    "weights", "models", "model", "artifacts",
}


@dataclass
class ModelFile:
    name: str
    path: str
    size_bytes: int
    source: str = "unknown"
    source_id: Optional[str] = None
    license: Optional[str] = None
    version: Optional[str] = None
    sha256: Optional[str] = None
    expected_hash: Optional[str] = None
    tamper_detected: Optional[bool] = None
    is_checkpoint: bool = False
    is_training_script: bool = False
    inspection: Optional[ModelInspection] = None
    detection_method: str = "file"
    level: str = ""                 # "used" | "option", for a model found by its name
    line: int = 0
    used_at: str = ""


def scan_models(
    project_path: str,
    config_models: list[dict] | None = None,
    code_refs: list | None = None,
    hf_cache_models: list | None = None,
) -> list[ModelFile]:
    # Build expected-hash lookup from config (by name or source_id)
    _expected: dict[str, str] = {}
    for entry in (config_models or []):
        eh = entry.get("expected_hash") or entry.get("hash")
        if eh:
            _expected[entry.get("name", "").lower()] = eh
            if entry.get("source_id"):
                _expected[entry["source_id"].lower()] = eh
    models: list[ModelFile] = []
    root = Path(project_path)
    inspected_dirs: dict[Path, bool] = {}    # dir → True when inspected as a whole

    root_resolved = root.resolve()
    for item in root.rglob("*"):
        if item.is_symlink() or not item.is_file():
            continue
        if item.suffix.lower() in MODEL_EXTENSIONS and _may_be_a_model(item):
            entry = _build_model_entry(item, root)
            if item.parent not in inspected_dirs:
                entry.inspection = inspect_model_dir(item.parent)
                inspected_dirs[item.parent] = entry.inspection is not None
            if not inspected_dirs[item.parent]:
                entry.inspection = inspect_pickle_file(item)
            # Apply tamper detection if config provided expected hash
            _check_key = (entry.source_id or entry.name).lower()
            if _check_key in _expected:
                entry.expected_hash = _expected[_check_key]
                if entry.sha256 is None:
                    entry.sha256 = _sha256(item)
                entry.tamper_detected = entry.sha256 != entry.expected_hash
            models.append(entry)
        elif _is_training_script(item.name):
            models.append(ModelFile(
                name=item.name,
                path=str(item.relative_to(root)),
                size_bytes=item.stat().st_size,
                source="local",
                is_training_script=True,
            ))

    def _seen_keys(m: ModelFile) -> set[str]:
        keys = {m.name.lower()}
        if m.source_id:
            keys.add(m.source_id.lower())
        return keys

    seen: set[str] = set()
    for m in models:
        seen.update(_seen_keys(m))

    # HF cache models supersede file-based entries for the same model ID
    for hf_m in (hf_cache_models or []):
        hf_keys = _seen_keys(hf_m)
        if hf_keys & seen:
            # Replace the weaker file-based entry with the richer cache entry
            models = [m for m in models if not (_seen_keys(m) & hf_keys)]
            seen -= hf_keys
        models.append(hf_m)
        seen.update(hf_keys)

    for ref in (code_refs or []):
        keys = {ref.name.lower()}
        if not keys & seen:
            seen.update(keys)
            models.append(ModelFile(
                name=ref.name,
                path=ref.file,
                size_bytes=0,
                source=ref.source,
                source_id=ref.name,
                detection_method="code",
                level=getattr(ref, "level", ""),
                line=ref.line,
                used_at=getattr(ref, "used_at", ""),
            ))

    for entry in (config_models or []):
        name = entry.get("name", "unknown")
        if name.lower() not in seen:
            seen.add(name.lower())
            expected = entry.get("expected_hash") or entry.get("hash")
            mf = ModelFile(
                name=name,
                path=entry.get("path", ""),
                size_bytes=0,
                source=entry.get("source", "unknown"),
                source_id=entry.get("source_id"),
                license=entry.get("license"),
                version=entry.get("version"),
                expected_hash=expected,
            )
            # Verify hash if expected and path exists — reject path traversal
            if expected and mf.path:
                p = Path(mf.path)
                try:
                    resolved = (root / p).resolve() if not p.is_absolute() else p.resolve()
                    resolved.relative_to(root_resolved)  # raises ValueError if outside root
                    if resolved.exists() and resolved.is_file() and not resolved.is_symlink():
                        mf.sha256 = _sha256(resolved)
                        mf.tamper_detected = mf.sha256 != expected
                except (ValueError, OSError):
                    pass
            models.append(mf)

    return models


def _build_model_entry(path: Path, root: Path) -> ModelFile:
    stat = path.stat()
    source = _guess_source(path)
    hf_id = _infer_hf_model_id(path) or _guess_hf_id(path)
    is_checkpoint = any(p.lower() in KNOWN_CHECKPOINT_DIRS for p in path.parts)

    return ModelFile(
        name=hf_id or path.name,
        path=str(path.relative_to(root)),
        size_bytes=stat.st_size,
        source=source,
        source_id=hf_id,
        is_checkpoint=is_checkpoint,
        sha256=_sha256(path) if stat.st_size < 500 * 1024 * 1024 else None,
    )


_MODEL_BIN = re.compile(r"(?:pytorch_|openvino_|diffusion_|flax_|adapter_)?model(?:[-_.].*)?\.bin|(?:ggml|gguf|rknn)[-_].*\.bin|.*(?:weights?|lora|ckpt|checkpoint|embeddings?)[-_.\w]*\.bin", re.I)


def _may_be_a_model(path: Path) -> bool:
    suffix = path.suffix.lower()
    if suffix == ".pkl":                                             # also of Pkl, the language of Apple for settings: text, and no pickle
        try:
            with path.open("rb") as f:
                start = f.read(200)
        except OSError:
            return False
        return not start or start[:1] in b"\x80\x1f(\x78]}cN.IF" and not re.match(rb"(?:import|amends|module|local|class|///?|@)\b|//", start.lstrip())
    return suffix not in (".bin", ".engine", ".plan") or _holds_a_model(path)


def _holds_a_model(path: Path) -> bool:
    """A .bin (or a .plan, an .engine) can be anything: a BIOS, a key, what a compiler leaves. Of a model it says so in its name, in its first bytes or beside it."""
    if _MODEL_BIN.fullmatch(path.with_suffix(".bin").name):
        return True
    try:
        with path.open("rb") as f:
            start = f.read(64)
        if start[:4] in (b"ggml", b"lmgg", b"GGUF", b"tjgg") or start[:2] == b"\x80\x02" or start[:4] == b"PK\x03\x04" and b"/data.pkl" in start:
            return True
        config = path.with_name("config.json")
        return config.is_file() and config.stat().st_size < 1_000_000 and re.search(r'"(?:model_type|architectures|_class_name)"', read_text(config)) is not None
    except OSError:
        return False


def _is_training_script(name: str) -> bool:
    name_lower = name.lower()
    return (
        name_lower.startswith(("train.", "train_", "training"))
        or name_lower.startswith("finetune")
        or name_lower == "pretrain.py"
        or name_lower == "run_training.py"
    ) and name_lower.endswith(".py")


def _guess_source(path: Path) -> str:
    siblings = {f.name for f in path.parent.iterdir() if f.is_file()}
    if HF_SOURCE_FILES & siblings:
        return "huggingface"
    name_lower = path.name.lower()
    if "torch" in name_lower or path.suffix in {".pt", ".pth"}:
        return "pytorch"
    if path.suffix in {".h5", ".pb", ".tflite"}:
        return "tensorflow"
    if path.suffix == ".onnx":
        return "onnx"
    return "local"


def _infer_hf_model_id(path: Path) -> Optional[str]:
    """Walk up the path looking for a models--org--name directory."""
    for parent in path.parents:
        if parent.name.startswith("models--"):
            parts = parent.name[len("models--"):].split("--")
            return "/".join(parts)
    return None


def _guess_hf_id(path: Path) -> Optional[str]:
    """Fall back: read _name_or_path from config.json (may be a local path, not an HF ID)."""
    config = path.parent / "config.json"
    if config.exists():
        try:
            import json
            data = json.loads(read_text(config))
            val = data.get("_name_or_path", "")
            # Only use it if it looks like an HF model ID (org/name), not a local path
            if val and "/" in val and not val.startswith("/") and not val.startswith("."):
                return val
        except Exception:
            pass
    return None


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()
