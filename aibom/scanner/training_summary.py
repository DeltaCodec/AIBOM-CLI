"""Whether a model on Hugging Face says what it was trained on.

The EU AI Act (art. 53) asks who offers a general-purpose model for a public summary of the content used to train it, and California (AB 2013) for a
similar documentation. There is no register of them: the link is in the page of the model, when there is one. This reads that page and finds it.

"not found" is about the page and nothing else. The summary may be on the site of the company, or not be due yet, so it never means a broken law."""
from __future__ import annotations

import re
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit

import requests

from aibom import __version__
from aibom.scanner import cited_data

PAGE = "https://huggingface.co/{}/raw/main/README.md"
PUBLISHED, NOT_FOUND, NOT_READ = "published", "not found", "not read"
_LONGEST = 2_000_000


@dataclass(frozen=True)
class TrainingSummary:
    state: str
    url: str = ""
    model: str = ""           # the page where it was found: the model itself or the one it was made from
    datasets: tuple[str, ...] = ()       # those the text of the page says it was trained on

    def as_dict(self, checked: str) -> dict:
        return {"state": self.state, **({"url": self.url, "foundIn": self.model} if self.url else {}), "checked": checked}


_GAP = r"[\s_\-]{0,3}"
_TRAINING = rf"train(?:ing)?{_GAP}(?:data|content|dataset)s?"
# What a link, or the address behind it, is called
_NAMED = re.compile(rf"public{_GAP}summary{_GAP}(?:of|about|for|on){_GAP}(?:the{_GAP})?(?:{_TRAINING}|content)|(?:eu|public){_GAP}(?:public{_GAP})?summary|{_TRAINING}{_GAP}(?:public{_GAP})?summary"
                    rf"|summary{_GAP}(?:of|about){_GAP}(?:the{_GAP})?{_TRAINING}|{_TRAINING}{_GAP}(?:documentation|disclosure|transparency)|eu{_GAP}data{_GAP}transparency|data[_\-]summary[_\-]card", re.I)
# What the line of the link says about it
_LINE = re.compile(rf"summary (?:of|about) (?:the )?(?:content|data) used (?:for|in|to) (?:the )?train|public summary of (?:the )?{_TRAINING}", re.I)
# A title over a summary written in the page itself
_TITLE = re.compile(rf"^\s*(?:#+|\*\*)[^|]{{0,60}}?\b(?:public summary of (?:the )?{_TRAINING}|{_TRAINING} (?:public )?(?:summary|disclosure))\b[^|]{{0,60}}$", re.I)
_LINK = re.compile(r"\[(?P<text>[^\[\]]{0,300})\]\(\s*<?(?P<url>https?://[^\s)>]+)|<(?P<auto>https?://[^\s>]+)>|(?:href|src)\s*=\s*[\"'](?P<html>https?://[^\"']+)|(?P<bare>https?://[^\s<>()\[\]\"'|]+)", re.I)
# The empty form of the Commission and the text of the law are cited beside the summary, and are not one
_LAW = re.compile(r"(?:^|\.)(?:europa\.eu|artificialintelligenceact\.eu|ca\.gov|arxiv\.org|doi\.org)$", re.I)


def _links(line: str) -> Iterable[tuple[str, str]]:
    for m in _LINK.finditer(line):
        url = m["url"] or m["auto"] or m["html"] or m["bare"].rstrip(".,;:")
        try:
            host = urlsplit(url).hostname or ""
        except ValueError:
            continue
        if host and not _LAW.search(host):
            yield m["text"] or "", url


def find(page: str, address: str) -> str:
    """The address of the summary in the *page* of a model, or "". *address* is of the page, for a summary written in it."""
    page = re.sub(r"^(```|~~~).*?^\1", "", page[:_LONGEST], flags=re.S | re.M)
    lines = page.splitlines()
    for line in lines:
        said = _LINE.search(line)
        links = list(_links(line))
        for text, url in links:
            parts = urlsplit(url)
            if _NAMED.search(text) or _NAMED.search(unquote(f"{parts.hostname} {parts.path}")):
                return url
        if said and len(links) and len({u for _, u in links}) == 1:
            return links[0][1]
    for i, line in enumerate(lines):
        if _TITLE.match(line):
            body = []
            for below in lines[i + 1:i + 40]:
                if below.lstrip().startswith("#") or _TITLE.match(below):
                    break
                body.append(below)
            links = [u for b in body for _, u in _links(b)]
            text = " ".join(body)
            if len(text) > 200:
                return address
            if len(set(links)) == 1:
                return links[0]
    return ""


def _read(model: str) -> str | None:
    try:
        answer = requests.get(PAGE.format(model), timeout=10, headers={"User-Agent": f"veribom/{__version__}"})
        return answer.text if answer.status_code == 200 else None
    except requests.RequestException:
        return None


def look(model: str) -> TrainingSummary:
    """The summary linked in the page of *model*."""
    page = _read(model)
    if page is None:
        return TrainingSummary(NOT_READ)
    url = find(page, f"https://huggingface.co/{model}")
    cited = tuple(cited_data.find(page))
    return TrainingSummary(PUBLISHED, url, model, cited) if url else TrainingSummary(NOT_FOUND, datasets=cited)


def look_all(models: Iterable[str]) -> dict[str, TrainingSummary]:
    models = sorted(models)
    with ThreadPoolExecutor(6) as pool:
        return dict(zip(models, pool.map(look, models)))


def nearest(model: str, line: list[str], pages: dict[str, TrainingSummary]) -> TrainingSummary:
    """The summary of *model* or, if it has none, of the closest model of the *line* it was made from."""
    return next((pages[n] for n in line if n in pages and pages[n].state == PUBLISHED), pages[model])
