"""Every text of the report and of the dashboard exists in Portuguese and in English."""
import ast
import re
from pathlib import Path

import pytest

from aibom.messages import lgpd_text, verdict_text
from aibom.report import ai_use, describe

ROOT = Path(__file__).parent.parent / "aibom"
_PT = re.compile(r"(?i)\b(?:não|dados?|que|para|foi|informe|há|falta|os|uma?|das?|com|sem|é|em|arquivos?|código)\b")
_EN = re.compile(r"(?i)\b(?:the|with|to|not|of|is|are|and|in|may|found|review|packages?|files?|calls?|models?|none|all)\b")


def _texts(path: str, name: str, position: int) -> set[str]:
    """The texts given to Finding() or Row() in the code, with 2 in the place of each value."""
    found = set()

    def build(node) -> list[str]:
        if isinstance(node, ast.Constant):
            return [str(node.value)]
        if isinstance(node, ast.JoinedStr):
            out = [""]
            for part in node.values:
                out = [a + b for a in out for b in build(part)]
            return out
        if isinstance(node, ast.FormattedValue):
            v = node.value
            return build(v) if isinstance(v, ast.IfExp) else [f"2 {v.args[1].value}s"] if isinstance(v, ast.Call) and getattr(
                v.func, "id", "") == "_n" else ["2"]
        if isinstance(node, ast.BinOp):
            return [a + b for a in build(node.left) for b in build(node.right)]
        if isinstance(node, ast.IfExp):
            return build(node.body) + build(node.orelse)
        return []

    for node in ast.walk(ast.parse((ROOT / path).read_text())):
        if isinstance(node, ast.Call) and getattr(node.func, "id", "") == name and len(node.args) > position:
            found |= set(build(node.args[position]))
        if name == "Row" and isinstance(node, (ast.AugAssign, ast.Assign)) and isinstance(node.value, (ast.List, ast.IfExp)):
            for part in ast.walk(node.value):
                if isinstance(part, ast.JoinedStr):
                    found |= set(build(part))
    # Two values are words and not data
    found = {t.replace("O código 2 a", "O código envia conteúdo a").replace("2 may be", "personal data may be") for t in found}
    return {t for t in found if re.search(r"[a-zà-ú]{3}", t)}


def _left(text: str) -> str:
    # Names of settings stay as they are written in aibom.yaml
    return re.sub(r"\b\w+_\w+\b|\((?:controlador|operador)\)|consentimento\.\w+|categorias", "", text)


def test_lgpd_findings_in_english():
    texts = _texts("compliance/lgpd/rules.py", "Finding", 2)
    assert len(texts) > 25
    wrong = {t: lgpd_text(t, "en") for t in texts if _PT.search(_left(lgpd_text(t, "en")))}
    assert not wrong
    assert all(lgpd_text(t, "pt") == t for t in texts)


def test_verdict_in_portuguese():
    texts = _texts("compliance/verdict.py", "Row", 2)
    assert len(texts) > 25
    wrong = {t: verdict_text(t, "pt") for t in texts if _EN.search(verdict_text(t, "pt"))}
    assert not wrong
    assert all(verdict_text(t, "en") == t for t in texts)


@pytest.mark.parametrize("english,portuguese", [
    ("1 package with a license to review", "1 biblioteca com licença a revisar"),
    ("4 to fix now; 14 to fix soon; 72 to review", "4 para corrigir já; 14 para corrigir em breve; 72 a revisar"),
    ("1 item could not be analyzed", "1 item não pôde ser analisado"),
    ("2 items could not be analyzed", "2 itens não puderam ser analisados"),
    ("1 data file with personal data (1 committed to git)", "1 arquivo com dados pessoais (1 no Git)"),
    ("7 packages not checked (no exact version)", "7 bibliotecas não verificadas (sem versão exata)"),
])
def test_verdict_reads_well(english, portuguese):
    assert verdict_text(english, "pt") == portuguese


def _service(**changes):
    return {"type": "ai_service", "provider": "OpenAI", "providerCountry": "US", "personalData": "possible", "personalFields": [],
            "sensitiveData": False, "userContent": [{"kind": "typed", "where": "a.py:1", "proven": True}], **changes}


def test_health_is_said_only_when_people_send_something():
    bom = {"elements": [_service()], "summary": {"aboutHealth": True}}
    assert "PODE TER DADO DE SAÚDE" in ai_use(bom, "pt")[0] and "MAY HOLD HEALTH DATA" in ai_use(bom, "en")[0]
    bom["elements"] = [_service(userContent=[], personalData="undetermined")]
    assert "SAÚDE" not in ai_use(bom, "pt")[0]
    action = {"level": "review", "kind": "user_content", "origins": ["typed"], "proven": True, "linked": True, "from": "a.py:1",
              "providers": ["OpenAI"], "where": "a.py:2"}
    assert "saúde" in describe(action | {"aboutHealth": True}, "pt").why and "saúde" not in describe(action, "pt").why


def test_what_people_send_is_shown_with_the_fields():
    bom = {"elements": [_service(personalData="found", personalFields=["cpf"])], "summary": {}}
    assert ai_use(bom, "pt") == ["OpenAI (EUA): cpf, o que as pessoas digitam"]


@pytest.mark.parametrize("name,readme,expected", [
    ("medical-chatbot", "", True), ("app", "Helps patients describe their symptoms.", True),
    ("app", "Runs a health check of the server.", False), ("app", "A doctor of code.", False), ("app", "Finds the disease of slow code.", False),
])
def test_project_about_health(tmp_path, name, readme, expected):
    from aibom.scanner.ai_review import about_health
    (tmp_path / name).mkdir()
    (tmp_path / name / "README.md").write_text(readme)
    assert about_health(tmp_path / name) == expected


def full_bom(minimal_bom):
    """One of everything that the dashboard can show."""
    return minimal_bom | {
        "name": "AI-BOM: demo v0.0.0", "createdAt": "2026-01-02T03:04:05Z",
        "summary": minimal_bom["summary"] | {"totalDependencies": 14, "aboutHealth": True, "nonCompliantLicenses": 1},
        "elements": [
            *({"SPDXID": f"SPDXRef-Dep-{i}", "name": f"npm:p{i}", "versionInfo": "1.0", "licenseConcluded": "MIT",
               "complianceStatus": ("compliant", "non-compliant", "unknown")[min(i, 2)]} for i in range(14)),
            {"SPDXID": "x", "type": "ai_model", "name": "m", "tamperDetected": True, "euAiActRisk": {"level": "high"},
             "inspection": {"paramCountEstimate": 7e9}},
            {"SPDXID": "y", "type": "ai_model", "name": "train.py", "isTrainingScript": True},
            {"SPDXID": "z", "type": "dataset", "name": "d", "confidence": "INFERRED", "reviewRequired": True},
            _service(model=None, versionPinned=None, detectedIn=["a.py:1", "b.py:2"], testOnly=False),
            _service(provider="unknown provider", providerCountry=None, model="m", versionPinned=False, detectedIn=[], personalData="found",
                     sensitiveData=True, personalFields=["cpf"]),
        ],
        "cvesByPackage": {f"npm:p{i}==1.0": [{"severity": s, "priority": "act"} for s in ("CRITICAL", "HIGH", "MODERATE", "LOW", "?")[i % 5:]]
                          for i in range(12)},
        "llmApiCalls": [{"provider": "OpenAI", "file": "a.py", "line": 1, "content": "user_content", "personalFields": []}],
        "personalData": [{"path": "a.csv", "trackedByGit": True, "personalColumns": [{"column": "cpf", "sensitive": False}]}],
        "gdprFlags": [{"dataset": "d", "regulation": "LGPD", "riskLevel": "HIGH", "reason": "keyword"}],
        "lgpd": {"findings": [{"status": s, "treatment": None, "message": "Falta a base legal.", "article": "art. 7", "evidence": []}
                              for s in ("contradiction", "confirm", "pending")]},
        "scanIssues": ["x: y"], "aiNotAnalyzed": ["c.js"],
        "firstActions": [{"level": "review", "kind": "user_content", "origins": ["typed"], "proven": True, "linked": True, "from": "a.py:1",
                          "providers": ["OpenAI"], "where": "a.py:2", "aboutHealth": True}]}


def _words(node) -> list[str]:
    """The texts of a page, in the order in which they are read."""
    if isinstance(node, (list, tuple)):
        return [w for n in node for w in _words(n)]
    if isinstance(node, str):
        return [node]
    return _words(getattr(node, "children", None)) if node is not None and hasattr(node, "children") else []


def test_dashboard_in_both_languages(minimal_bom):
    layouts = pytest.importorskip("aibom.dashboard.layouts", exc_type=ImportError)
    bom = full_bom(minimal_bom)
    pt, en = _words(layouts.page_layout(bom, "pt")), _words(layouts.page_layout(bom, "en"))
    assert "AGIR AGORA" in pt and "ACT NOW" in en
    assert "Falta a base legal." in pt and "The legal basis is missing." in en
    data = {"Datasets", "Dataset", "Status", "LGPD", "Script", "OK", "ok"}
    assert not [w for w in pt if w not in data and _EN.search(re.sub(r"--[\w-]+|\bdatasets?\b", "", w)) and " " in w]
    assert not [w for w in en if _PT.search(w) and " " in w]
    assert len(layouts.sections(bom, "pt")) == 5 and layouts.sections(bom, "pt")[0] == ("overview", "Resumo")


def test_dashboard_of_an_empty_project_and_of_a_big_one(minimal_bom):
    layouts = pytest.importorskip("aibom.dashboard.layouts", exc_type=ImportError)
    from aibom.dashboard.charts import flaws_bar
    assert [key for key, _ in layouts.sections(minimal_bom, "en")] == ["overview", "packages", "privacy"]
    layouts.page_layout(minimal_bom, "pt")
    big = minimal_bom | {"cvesByPackage": {f"p{i}==1": [{"severity": "HIGH"}] * (i + 1) for i in range(700)}}
    fig, height = flaws_bar(big, "en")
    assert len(fig.data[0].y) == 10 and height < 400       # it was 17 thousand pixels tall
