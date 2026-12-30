"""Reads text files whatever program saved them: PowerShell's ">" writes UTF-16."""
from __future__ import annotations

import codecs
from pathlib import Path

_BOMS = (
    (codecs.BOM_UTF8, "utf-8-sig"),
    (codecs.BOM_UTF32_LE, "utf-32"), (codecs.BOM_UTF32_BE, "utf-32"),     # before UTF-16, which they start with
    (codecs.BOM_UTF16_LE, "utf-16"), (codecs.BOM_UTF16_BE, "utf-16"),
)


def encoding_of(start: bytes) -> str:
    """Encoding of a file from its first bytes: its mark, or the zeros that UTF-16 leaves in plain text."""
    for bom, name in _BOMS:
        if start.startswith(bom):
            return name
    if len(start) >= 4:
        even, odd = start[0::2].count(0), start[1::2].count(0)
        half = len(start) // 2
        if odd > half * 0.7 and not even:
            return "utf-16-le"
        if even > half * 0.7 and not odd:
            return "utf-16-be"
    return "utf-8"


def read_text(path: Path) -> str:
    """The text of a file, without the bytes that cannot be decoded. Raises OSError."""
    data = path.read_bytes()
    return data.decode(encoding_of(data[:4096]), errors="ignore").replace("\r\n", "\n").replace("\r", "\n")
