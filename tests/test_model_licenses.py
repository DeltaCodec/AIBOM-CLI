"""The license of a model is the one that its public page gives, whatever way the code loads it."""
from types import SimpleNamespace

import pytest

from aibom.output.spdx3 import to_spdx3
from aibom.scanner import hub


def model(name, source="unknown", license=None, level="used"):
    return SimpleNamespace(name=name, source_id=name, source=source, license=license, level=level)


@pytest.fixture
def asked(monkeypatch):
    names = []

    def page(name):
        names.append(name)
        return hub.HFModelCard(name, license="apache-2.0")
    monkeypatch.setattr(hub, "_fetch_model_card", page)
    return names


def test_a_model_that_is_only_named_in_the_code_also_gets_its_license(asked):
    models = [model("Qwen/Qwen3-VL-4B-Instruct"), model("openai/whisper-tiny", level="option")]
    hub.read_licenses(models, {})
    assert [m.license for m in models] == ["apache-2.0", "apache-2.0"]


def test_only_public_names_leave_the_computer(asked):
    models = [model("acme-clinic/triage-v2"), model("gpt-4o"), model("models/checkpoints"), model("openai/gpt-4o"), model("/home/ana/model")]
    hub.read_licenses(models, {})
    assert asked == [] and {m.license for m in models} == {None}


def test_what_is_already_known_is_neither_asked_again_nor_changed(asked):
    card = hub.HFModelCard("openai/whisper-tiny", license="mit")
    models = [model("openai/whisper-tiny"), model("openai/whisper-tiny"), model("openai/whisper-small", license="from the file")]
    pages = hub.read_licenses(models, {"openai/whisper-tiny": card})
    assert asked == ["openai/whisper-small"] and [m.license for m in models] == ["mit", "mit", "from the file"]
    assert pages["openai/whisper-tiny"] is card


def test_a_page_that_does_not_open_leaves_the_license_unknown(monkeypatch):
    monkeypatch.setattr(hub, "_fetch_model_card", lambda name: None)
    m = model("openai/whisper-tiny")
    hub.read_licenses([m], {})
    assert m.license is None


@pytest.mark.parametrize("card,tags,license", [
    ({"license": "mit"}, [], "mit"), ({}, ["license:gemma"], "gemma"), ({"license": "other", "license_name": "flux-1-dev"}, [], "flux-1-dev"),
    ({"license": "other"}, [], "other"), ({"license": ["mit", "apache-2.0"]}, [], "mit OR apache-2.0"), ({"license": ["mit"]}, [], "mit"),
    ({"license": []}, [], None), ({"license": "unknown"}, [], None), ({"license": {"a": 1}}, [], None), ({}, [], None),
])
def test_the_ways_of_writing_a_license(card, tags, license):
    assert hub._license(card, tags) == license


@pytest.mark.parametrize("written,spdx", [
    ("apache-2.0", "Apache-2.0"), ("mit", "MIT"), ("gemma", "LicenseRef-gemma"), ("llama3.3", "LicenseRef-llama3.3"), ("other", "LicenseRef-other"),
    ("flux-1-dev non commercial", "LicenseRef-flux-1-dev-non-commercial"), ("NOASSERTION", None),
])
def test_in_spdx_a_license_out_of_its_list_is_a_reference(written, spdx):
    bom = {"name": "x", "createdAt": "2027-01-01T00:00:00Z", "elements": [{"SPDXID": "SPDXRef-Model-a", "type": "ai_model", "name": "a/b", "licenseConcluded": written}]}
    found = [e["simplelicensing_licenseExpression"] for e in to_spdx3(bom)["@graph"] if e["type"] == "simplelicensing_LicenseExpression"]
    assert found == ([spdx] if spdx else [])


def test_the_dashboard_shows_the_license():
    from aibom.panel import _models
    bom = {"elements": [{"type": "ai_model", "name": "a/b", "usage": "used", "licenseConcluded": "apache-2.0"}, {"type": "ai_model", "name": "c", "usage": "used", "licenseConcluded": "NOASSERTION"}]}
    assert [m["license"] for m in _models(bom, [])] == ["apache-2.0", ""]
