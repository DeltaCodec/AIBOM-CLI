"""Builds aibom/data/model_catalog.json.gz: the AI models that exist, from public sources.

    python tools/build_catalog.py            # download everything
    python tools/build_catalog.py --cache D  # keep the downloads in D, and use them if they are there

Sources: LiteLLM (MIT), today's list and those of old releases, because a model that was shut down leaves the new ones; models.dev (MIT); and the
names of the most used public models of Hugging Face, from its API. Only names and dates are kept. What was in the last catalogue is never dropped."""
from __future__ import annotations

import argparse
import datetime
import gzip
import io
import json
import re
import tarfile
import urllib.request
import zipfile
from pathlib import Path

import tomllib

OUT = Path(__file__).parents[1] / "aibom" / "data" / "model_catalog.json.gz"
LITELLM = "https://raw.githubusercontent.com/BerriAI/litellm/main/model_prices_and_context_window.json"
OLD_LITELLM = ("1.10.0", "1.53.1", "1.55.0", "1.60.0", "1.65.0", "1.75.0", "1.80.0")
MODELS_DEV = "https://codeload.github.com/sst/models.dev/tar.gz/HEAD"
HUB = "https://huggingface.co/api/models?sort={}&direction=-1&limit=1000&expand[]=downloads&expand[]=likes&expand[]=pipeline_tag"
_NOT_NAMES = re.compile(r"^(?:sample_spec|ft:|\d+(?:-x-\d+)?/|(?:low|medium|high|standard|hd)/)|/(?:\d+-x-\d+)/|[*]")


def _get(url: str, cache: Path | None, name: str) -> bytes:
    if cache and (cache / name).is_file():
        return (cache / name).read_bytes()
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "model-catalog"}), timeout=60) as r:
        data = r.read()
    if cache:
        cache.mkdir(parents=True, exist_ok=True)
        (cache / name).write_bytes(data)
    return data


def litellm(cache: Path | None) -> tuple[set[str], dict[str, dict]]:
    names, ends = set(), {}
    today = json.loads(_get(LITELLM, cache, "litellm.json"))
    lists = [today]
    for version in OLD_LITELLM:
        try:
            info = json.loads(_get(f"https://pypi.org/pypi/litellm/{version}/json", cache, f"litellm-{version}.info"))
            url = next(u["url"] for u in info["urls"] if u["filename"].endswith(".whl"))
            wheel = zipfile.ZipFile(io.BytesIO(_get(url, cache, f"litellm-{version}.whl")))
            lists += [json.loads(wheel.read(n)) for n in wheel.namelist() if re.search(r"model_prices\w*\.json$", n)][:1]
        except (OSError, StopIteration, ValueError) as error:
            print("skipped litellm", version, error)
    for found in lists:
        names |= {n for n, v in found.items() if isinstance(v, dict) and not _NOT_NAMES.search(n)}
    for name, v in today.items():
        # The date of a model is the one its own maker gives: other sellers have theirs
        if isinstance(v, dict) and v.get("deprecation_date") and "/" not in name and str(v.get("deprecation_source", "")).startswith("https://"):
            ends[name.lower()] = {"date": v["deprecation_date"], "source": v["deprecation_source"], **({"next": v["successor_model"]} if v.get("successor_model") else {})}
    return names, ends


def models_dev(cache: Path | None) -> set[str]:
    names = set()
    with tarfile.open(fileobj=io.BytesIO(_get(MODELS_DEV, cache, "models.dev.tgz")), mode="r:gz") as tar:
        for member in tar:
            if member.isfile() and (m := re.search(r"/providers/[^/]+/models/(.+)\.toml$", member.name)):
                try:
                    tomllib.loads(tar.extractfile(member).read().decode())          # type: ignore[union-attr]
                except (tomllib.TOMLDecodeError, UnicodeDecodeError):
                    continue
                names.add(m[1])
    return names


def hub(cache: Path | None, pages: dict[str, int]) -> list[tuple[str, int, int]]:
    out: dict[str, tuple[str, int, int]] = {}
    for sort, count in pages.items():
        if cache and (cache / f"hub-{sort}.json").is_file():
            rows = json.loads((cache / f"hub-{sort}.json").read_text())
        else:
            rows, url = [], HUB.format(sort)
            for _ in range(count):
                with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "model-catalog"}), timeout=60) as r:
                    rows += [(m["id"], m.get("downloads", 0), m.get("likes", 0)) for m in json.load(r)]
                    following = re.search(r'<([^>]+)>; rel="next"', r.headers.get("link") or "")
                if not following:
                    break
                url = following[1]
            if cache:
                (cache / f"hub-{sort}.json").write_text(json.dumps(rows))
        for name, downloads, likes, *_ in rows:
            out[name] = (name, downloads, likes)
    return list(out.values())


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path)
    cache = parser.parse_args().cache
    names, ends = litellm(cache)
    names |= models_dev(cache)
    # From the Hub, those that people chose and use; one that nobody liked is mostly a test
    repos = {n for n, downloads, likes in hub(cache, {"downloads": 40, "likes": 20}) if likes >= 3 or downloads >= 50_000}
    if OUT.is_file():
        last = json.loads(gzip.decompress(OUT.read_bytes()))
        names |= set(last["hosted"])
        repos |= set(last["hub"])
        ends = last["ends"] | ends
    OUT.parent.mkdir(exist_ok=True)
    data = {"built": datetime.date.today().isoformat(), "hosted": sorted(names), "hub": sorted(repos), "ends": dict(sorted(ends.items()))}
    OUT.write_bytes(gzip.compress(json.dumps(data, separators=(",", ":")).encode(), 9, mtime=0))
    print(f"{len(names)} hosted, {len(repos)} on the Hub, {len(ends)} with an end date, {OUT.stat().st_size // 1024} KiB")


if __name__ == "__main__":
    main()
