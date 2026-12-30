"""The region a project chooses for an AI service, when it is written in the code.

It is where the request goes in, by choice of the project. It does not prove where the data is processed:
the provider may route it elsewhere, and only the contract and the settings of the account say so.
"""
from __future__ import annotations

import re
from typing import Optional

GLOBAL = "global"            # anywhere the provider has machines

_AWS = {
    "sa-east-1": "BR", "ca-central-1": "CA", "ca-west-1": "CA", "mx-central-1": "MX", "eu-west-1": "IE", "eu-west-2": "GB", "eu-west-3": "FR",
    "eu-central-1": "DE", "eu-central-2": "CH", "eu-north-1": "SE", "eu-south-1": "IT", "eu-south-2": "ES", "ap-northeast-1": "JP",
    "ap-northeast-2": "KR", "ap-northeast-3": "JP", "ap-southeast-1": "SG", "ap-southeast-2": "AU", "ap-southeast-3": "ID", "ap-southeast-4": "AU",
    "ap-southeast-5": "MY", "ap-southeast-7": "TH", "ap-south-1": "IN", "ap-south-2": "IN", "ap-east-1": "HK", "me-south-1": "BH",
    "me-central-1": "AE", "il-central-1": "IL", "af-south-1": "ZA",
}
_GOOGLE = {
    "southamerica-east1": "BR", "southamerica-west1": "CL", "northamerica-northeast1": "CA", "northamerica-northeast2": "CA",
    "northamerica-south1": "MX", "europe-west1": "BE", "europe-west2": "GB", "europe-west3": "DE", "europe-west4": "NL", "europe-west6": "CH",
    "europe-west8": "IT", "europe-west9": "FR", "europe-west10": "DE", "europe-west12": "IT", "europe-north1": "FI", "europe-southwest1": "ES",
    "europe-central2": "PL", "asia-east1": "TW", "asia-east2": "HK", "asia-northeast1": "JP", "asia-northeast2": "JP", "asia-northeast3": "KR",
    "asia-south1": "IN", "asia-south2": "IN", "asia-southeast1": "SG", "asia-southeast2": "ID", "australia-southeast1": "AU",
    "australia-southeast2": "AU", "me-west1": "IL", "me-central1": "QA", "me-central2": "SA", "africa-south1": "ZA",
}
_AWS_REGION = re.compile(r"\b(?:us|eu|ap|sa|ca|me|af|il|mx)-(?:gov-)?(?:north|south|central)?(?:east|west|north|south|central)?-\d\b")
_GOOGLE_REGION = re.compile(r"\b(?:us|europe|asia|southamerica|northamerica|australia|me|africa)-(?:north|south|central)?(?:east|west|north|south|central)?\d{1,2}\b")
_VERTEX = re.compile(r"(?i)vertex|aiplatform")
_VERTEX_GLOBAL = re.compile(r"""["'`]global["'`]|https://aiplatform\.googleapis\.com""")
_VERTEX_CHOSEN = re.compile(r"\}-aiplatform\.googleapis\.com")             # the address is put together from a setting
_OPENAI_HOST = re.compile(r"https://([a-z]{2})\.api\.openai\.com")
# "us.anthropic.claude-...": Bedrock routes the request among the regions of that part of the world
_BEDROCK_PROFILE = re.compile(r"^(global|us|eu|apac|jp|au|ca)\.(?=[a-z0-9]+\.)")
_PARTS = {"us": "US", "eu": "EU", "jp": "JP", "au": "AU", "ca": "CA", "gb": "GB", "in": "IN", "kr": "KR", "sg": "SG", "ae": "AE"}


def place_of(region: Optional[str]) -> Optional[str]:
    """Country of a region (two letters), "EU", "global", or None when it is not known."""
    if not region:
        return None
    region = region.lower()
    if region in (GLOBAL, "apac"):
        return GLOBAL                    # several countries
    if region in _PARTS:
        return _PARTS[region]
    return _AWS.get(region) or _GOOGLE.get(region) or ("US" if re.match(r"us-[a-z]", region) else None)


_SIGN = {"AWS (Bedrock)": re.compile(r"(?i)bedrock"), "Google": _VERTEX, "OpenAI": _OPENAI_HOST}


def may_use_project_region(provider: str, text: str) -> bool:
    """A Gemini call with a key of AI Studio has nothing to do with the region of Vertex in another file."""
    return provider == "AWS (Bedrock)" or provider in _SIGN and bool(_SIGN[provider].search(text))


def project_region(provider: str, texts: dict[str, str]) -> Optional[str]:
    """The only region of the files about *provider*: it is often in a settings file, away from the calls."""
    sign = _SIGN.get(provider)
    found = {_regions(provider, text) for text in texts.values() if sign and sign.search(text)} if sign else set()
    found = {r for regions in found for r in regions}
    return found.pop() if len(found) == 1 else None


def written_region(provider: str, model: Optional[str], text: str) -> Optional[str]:
    """The region that a file writes for *provider*; None when it writes none, or more than one."""
    profile = _BEDROCK_PROFILE.match(model or "") if provider == "AWS (Bedrock)" else None
    if profile:
        return profile[1]
    found = _regions(provider, text)
    return next(iter(found)) if len(found) == 1 else None


def _regions(provider: str, text: str) -> frozenset[str]:
    if provider == "AWS (Bedrock)":
        return frozenset(m for m in _AWS_REGION.findall(text) if place_of(m))
    if provider == "Google" and _VERTEX.search(text):
        found = frozenset(m for m in _GOOGLE_REGION.findall(text) if place_of(m))
        if _VERTEX_CHOSEN.search(text) and not found:
            return frozenset()
        return found | {GLOBAL} if _VERTEX_GLOBAL.search(text) else found
    return frozenset(_OPENAI_HOST.findall(text)) if provider == "OpenAI" else frozenset()
