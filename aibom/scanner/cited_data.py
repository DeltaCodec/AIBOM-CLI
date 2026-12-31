"""The training datasets that a model page only links in its text, and not in the field made for them.

Most links to a dataset in a page are something else: a logo, a sample to try the model, a benchmark, the text used to quantize it. So a link counts
only when its own sentence, the line that opens its list or the title over it says that the model was trained on it."""
from __future__ import annotations

import re

_LINK = re.compile(r"https?://(?:www\.)?(?:huggingface\.co|hf\.co)/datasets/([A-Za-z0-9][\w.-]*/[A-Za-z0-9][\w.-]*)(/[^\s)\"'>\]]*)?", re.I)
_FRONT = re.compile(r"\A\s*---\r?\n.*?\r?\n---\s*$", re.S | re.M)
_CODE = re.compile(r"^[ \t]*(```|~~~).*?^[ \t]*\1[ \t]*$", re.S | re.M)
_TITLE = re.compile(r"^\s*(#{1,6})\s+(.*)|^\s*\*\*([^*\n]{2,90})\*\*\s*:?\s*(?:<br>)?\s*$|^\s*<h([1-6])[^>]*>(.*?)</h", re.I)
_ITEM = re.compile(r"^\s*(?:[-*+•]|\d+[.)]|\|)\s*")

_TRAINED = re.compile(
    r"\b(?:pre-?|post-?|re-?|co-?)?train(?:ed|ing)?\b(?!\s+(?:code|script|config|log|curve|loss|run|framework|repo|recipe|checkpoint))|\bfine-?tun(?:ed|ing|e)\b|\bSFT\b|\bDPO\b|\bGRPO\b|\bRLHF\b"
    r"|\bdistill(?:ed|ation)\b|\binstruction[- ]tun|\btraining (?:data|set|corpus|mix)|\blearn(?:ed|s) from\b", re.I)
_DATA_TITLE = re.compile(r"train|fine-?tun|\bSFT\b|\bDPO\b|^\W*(?:data|datasets?|data ?sets? used|data sources?|corpus|corpora)\W*$|dataset (?:details|description|summary)|data (?:mix|composition)", re.I)
# What a dataset is also linked for
_OTHER = re.compile(
    r"\beval(?:uat\w*|s)?\b|\bbenchmark\w*|\btest(?:ed|ing|s|[- ]set)?\b|\bcalibrat\w+|\bimatrix\b|\bquanti[sz]\w+|\bleaderboard|\bmetrics?\b|\bwin ?rates?\b|\bheld[- ]?out\b|\bzero-shot results"
    r"|\bused (?:in|for) the creation of|\bnot (?:been )?(?:trained|used)|\bwithout\b.{0,30}\btrain|\bdecontaminat\w+|\bto (?:fine-?tune|train) (?:your|the base|on your)|\byour own\b", re.I)
_OTHER_TITLE = re.compile(r"\bhow to\b|\busage\b|\bquick ?start|\bget(?:ting)? started|(?:fine-?tun\w*|training) (?:code|guide|script)|\backnowledg|\bcitation|\brelated\b|\bresults?\b|\bperformance\b|\blimitations?\b", re.I)
_FILE = re.compile(r"^/(?:resolve|blob|raw)/|\.(?:png|jpe?g|gif|svg|webp|wav|mp3|mp4|flac|md|pdf)\b", re.I)


def _said(before: str, after: str = "") -> int:
    """1: it was trained on it. -1: it is there for something else. 0: it does not say. In "trained on A and evaluated on B", the closest word before counts."""
    cues = sorted([(m.start(), 1) for m in _TRAINED.finditer(before)] + [(m.start(), -1) for m in _OTHER.finditer(before)])
    if cues:
        return cues[-1][1]
    return -1 if _OTHER.search(after) else 1 if _TRAINED.search(after) else 0


def _around(line: str, start: int, end: int) -> tuple[str, str]:
    """The sentence of the link, before and after it, without the addresses."""
    before = re.split(r"(?<=[.!?;])\s+(?=[A-Z\[*_(])|<br\s*/?>", line[:start])[-1]
    after = re.split(r"(?<=[.!?;])\s+(?=[A-Z\[*_(])|<br\s*/?>", line[end:])[0]
    return re.sub(r"https?://\S+", " ", before), re.sub(r"https?://\S+", " ", after)


def find(page: str) -> list[str]:
    """The datasets, as owner/name, that the text of the *page* says the model was trained on."""
    page = _CODE.sub("", _FRONT.sub("", page[:2_000_000], count=1))
    found: dict[str, None] = {}
    titles: dict[int, str] = {}
    intro = ""
    for line in page.splitlines():
        if t := _TITLE.match(line):
            if not _LINK.search(line):
                level = len(t[1]) if t[1] else int(t[4]) if t[4] else 7
                titles = {k: v for k, v in titles.items() if k < level} | {level: t[2] or t[3] or t[5] or ""}
                intro = ""
                continue
        links = list(_LINK.finditer(line))
        if not links:
            if line.strip() and not _ITEM.match(line):
                intro = line                                   # what opens the list below it
            continue
        for m in links:
            if m[2] and _FILE.search(m[2]) or re.search(r"!\[[^\]]*\]\($|<(?:img|source|audio|video)[^>]*$", line[:m.start()], re.I):
                continue
            said = _said(*_around(line, m.start(), m.end()))
            if not said and _ITEM.match(line):
                said = _said(re.sub(r"https?://\S+", " ", intro))
            if not said:
                for level in sorted(titles, reverse=True):     # the closest title that says something
                    title = titles[level]
                    said = -1 if _OTHER_TITLE.search(title) or _said(title) < 0 else 1 if _DATA_TITLE.search(title) else 0
                    if said:
                        break
            if said > 0:
                found[m[1].rstrip(".")] = None
        if not _ITEM.match(line):
            intro = line
    return list(found)
