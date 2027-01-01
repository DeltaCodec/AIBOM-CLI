"""
Exports a native BOM (see spdx.py) as SPDX 3.0.1 JSON-LD.

Spec: https://spdx.github.io/spdx-spec/v3.0.1/
Covers what the standard can express: packages, AI models and services, datasets, licenses,
checksums and vulnerabilities. Verdicts, privacy reasons and the audit trail
exist only in the native format.
"""
from __future__ import annotations

import re
import uuid
from urllib.parse import quote

from aibom.compliance.licenses import _normalize

_CONTEXT = "https://spdx.org/rdf/3.0.1/spdx-context.jsonld"
_CREATION_INFO = "_:creationInfo"
_SHA256_RE = re.compile(r"[0-9a-fA-F]{64}")
# The licenses of the Hub that SPDX also has, by the same name. The others are of one company or model
_IN_SPDX = re.compile(r"mit|isc|unlicense|wtfpl|zlib|ncsa|postgresql|ms-pl|(?:apache|afl|artistic|bsd|bsl|cc|cc0|cdla|ecl|epl|eupl|[al]?gpl|gfdl|lppl|mpl|ofl|osl)-[a-z0-9.-]*\d[a-z0-9.-]*", re.I)
_PRESENCE = {True: "yes", False: "noAssertion"}   # "not flagged" is not proof of absence


def to_spdx3(bom: dict) -> dict:
    base = f"https://aibom.local/spdx3/{uuid.uuid4()}"
    created = _timestamp(bom["createdAt"])
    graph: list[dict] = [{
        "type": "CreationInfo",
        "@id": _CREATION_INFO,
        "specVersion": "3.0.1",
        "created": created,
        "createdBy": [f"{base}#agent"],
    }]
    elements: list[dict] = []
    used_ids: set[str] = set()

    def add(type_: str, id_hint: str, **props) -> str:
        frag = re.sub(r"[^A-Za-z0-9._-]", "-", id_hint)
        unique, n = frag, 2
        while unique in used_ids:
            unique, n = f"{frag}-{n}", n + 1
        used_ids.add(unique)
        elem = {"type": type_, "spdxId": f"{base}#{unique}", "creationInfo": _CREATION_INFO}
        elem.update({k: v for k, v in props.items() if v not in (None, "", [])})
        elements.append(elem)
        return elem["spdxId"]

    def relate(source: str, kind: str, targets: list[str], completeness: str | None = None) -> None:
        if targets:
            add("Relationship", "rel", **{
                "from": source, "relationshipType": kind, "to": list(dict.fromkeys(targets)), "completeness": completeness,
            })

    licenses: dict[str, str] = {}

    def license_of_model(source: str, name: str | None) -> None:
        """The Hub has names of its own, as "gemma": in SPDX, a license out of its list is a LicenseRef."""
        if name and name not in ("NOASSERTION", "UNKNOWN") and " OR " not in name:
            name = _normalize(name) if _IN_SPDX.fullmatch(name) else "LicenseRef-" + re.sub(r"[^A-Za-z0-9.-]+", "-", name)
        license_of(source, name)

    def license_of(source: str, expression: str | None) -> None:
        if not expression or expression in ("NOASSERTION", "UNKNOWN"):
            return
        if expression not in licenses:
            licenses[expression] = add(
                "simplelicensing_LicenseExpression", f"license-{len(licenses) + 1}",
                simplelicensing_licenseExpression=expression,
            )
        relate(source, "hasConcludedLicense", [licenses[expression]])

    add("SoftwareAgent", "agent", name="veribom")

    native = bom.get("elements", [])
    root_elem = next((e for e in native if "aiExtension" in e), {})
    root = add(
        "software_Package", "project",
        name=root_elem.get("name") or bom.get("name"),
        software_packageVersion=root_elem.get("versionInfo"),
    )

    organizations: dict[str, str] = {}

    def organization(name: str | None) -> str | None:
        if not name or name in ("local model", "unknown provider"):
            return None
        if name not in organizations:
            organizations[name] = add("Organization", f"org-{name}", name=name)
        return organizations[name]

    vulns: dict[str, str] = {}
    service_ids: list[str] = []
    dep_ids, model_ids, dataset_ids = [], [], []
    line_ids: dict[str, str] = {}                              # model of Hugging Face -> its package here
    named_datasets: dict[str, str] = {}
    lines: list[list[dict]] = []
    for e in native:
        if e.get("SPDXID", "").startswith("SPDXRef-Dep-"):
            version = e.get("versionInfo")
            version = None if version in ("unknown", "editable") else version
            if e["name"].startswith("npm:"):
                purl = f"pkg:npm/{quote(e['name'].removeprefix('npm:'), safe='/')}"
            else:
                purl = f"pkg:pypi/{re.sub(r'[-_.]+', '-', e['name']).lower()}"
            if version:
                purl += f"@{quote(version, safe='')}"
            dep = add("software_Package", f"dep-{e['name']}", name=e["name"],
                      software_packageVersion=version, software_packageUrl=purl)
            dep_ids.append(dep)
            license_of(dep, e.get("licenseConcluded"))
            found = []
            for c in e.get("cves", []):
                if c["vulnId"] not in vulns:
                    vulns[c["vulnId"]] = add(
                        "security_Vulnerability", f"vuln-{c['vulnId']}",
                        name=c["vulnId"],
                        description=c.get("description"),
                        security_publishedTime=_timestamp(c.get("published")),
                        security_modifiedTime=_timestamp(c.get("modified")),
                        externalIdentifier=[_identifier(i) for i in dict.fromkeys(
                            [c["vulnId"], *([c["cveId"]] if c.get("cveId") else [])]
                        )],
                    )
                found.append(vulns[c["vulnId"]])
            relate(dep, "hasAssociatedVulnerability", found)
        elif e.get("type") == "ai_model" and not e.get("isTrainingScript"):
            insp = e.get("inspection") or {}
            model = add(
                "ai_AIPackage", f"model-{e['name']}", name=e["name"],
                verifiedUsing=_hashes(e),
                ai_typeOfModel=[insp["architecture"]] if insp.get("architecture") else None,
                **_training(_own(e)),
            )
            model_ids.append(model)
            if line := (e.get("trainingLine") or {}).get("models"):
                line_ids.setdefault(line[0]["model"], model)
                lines.append(line)
            license_of_model(model, e.get("licenseConcluded"))
        elif e.get("type") == "ai_service":
            trained_by = organization(e.get("modelProvider"))
            service_ids.append(add(
                "ai_AIPackage", f"service-{e['name']}", name=e["name"],
                comment=("Hosted service called over the network; not distributed with the project"
                         if e.get("hosted") else "Model served at a local address"),
                software_packageVersion=e.get("model"),
                suppliedBy=organization(e["provider"]),
                originatedBy=[trained_by] if trained_by else None,
                ai_useSensitivePersonalInformation="yes" if e.get("sensitiveData") else "noAssertion",
            ))
        elif e.get("type") == "dataset":
            ds = add(
                "dataset_DatasetPackage", f"dataset-{e['name']}", name=e["name"],
                verifiedUsing=_hashes(e),
                software_packageVersion=_text(e.get("versionInfo")),
                dataset_datasetType=["noAssertion"],
                dataset_hasSensitivePersonalInformation=_PRESENCE[
                    bool(e.get("gdprRelevant") or e.get("lgpdRelevant"))],
            )
            dataset_ids.append(ds)
            named_datasets.setdefault(e["name"].lower(), ds)
            license_of(ds, e.get("licenseConcluded"))

    # The models that those of the project were made from: not in the project, and part of where its AI comes from
    known = {m["model"]: m for line in lines for m in line}
    for name, m in known.items():
        if name not in line_ids:
            line_ids[name] = add("ai_AIPackage", f"origin-{name}", name=name, **_training(m))
    for name, m in known.items():
        named = []
        for d in (*m.get("datasets", []), *m.get("citedInText", [])):
            if d.lower() not in named_datasets:
                named_datasets[d.lower()] = add("dataset_DatasetPackage", f"dataset-{d}", name=d, dataset_datasetType=["noAssertion"])
            named.append(named_datasets[d.lower()])
        if m.get("copy"):
            for origin in m["madeFrom"]:
                relate(line_ids[origin], "hasVariant", [line_ids[name]])
            continue
        # Only what the author named: nobody outside can say that it is all
        relate(line_ids[name], "trainedOn", named, "incomplete")
        relate(line_ids[name], "descendantOf", [line_ids[o] for o in m.get("madeFrom", {}) if o in line_ids])

    for s in bom.get("mcpServers", []):
        if s["role"] != "uses" or s.get("kind") == "local address":
            continue
        source, kind, version = s.get("source", ""), s.get("kind"), s.get("version") if s.get("pinned") else None
        purl = f"pkg:{kind}/{quote(source, safe='/')}" + (f"@{quote(version, safe='')}" if version else "") if kind in ("npm", "pypi", "docker") and "github.com" not in source else None
        service_ids.append(add("software_Package", f"mcp-{source}", name=source, software_packageVersion=version, software_packageUrl=purl,
                               comment="MCP server used by the project: it gives tools to an AI" + (". Called over the network" if kind == "address" else "")))
    for r in bom.get("modelRunners", []):
        version = r["version"] if r["pinned"] else None
        service_ids.append(add("software_Package", f"runner-{r['image']}-{r['version']}", name=r["image"], software_packageVersion=version,
                               software_packageUrl=f"pkg:docker/{quote(r['image'], safe='/')}" + (f"@{quote(version, safe='')}" if version else ""), comment="Program that runs models on the machines of the project"))
    relate(root, "dependsOn", dep_ids + service_ids)
    relate(root, "contains", model_ids + dataset_ids)

    members = [e["spdxId"] for e in elements]
    add("SpdxDocument", "document", name=bom.get("name"), rootElement=[root],
        element=members, profileConformance=[
            "core", "software", "simpleLicensing", "security", "ai", "dataset"])
    return {"@context": _CONTEXT, "@graph": graph + elements}


def _own(elem: dict) -> dict:
    return ((elem.get("trainingLine") or {}).get("models") or [{}])[0]


def _training(member: dict) -> dict:
    """What the page of a model says of its training, in the words of SPDX."""
    if not member:
        return {}
    said = {"silent": "Its page on Hugging Face names no training dataset and links no public summary of training content",
            "not read": "Its page on Hugging Face could not be read"}.get(member["state"], "As named by its author on Hugging Face; it may not be all")
    url = str(member.get("summary") or "")
    return {"ai_informationAboutTraining": said,
            "externalRef": [{"type": "ExternalRef", "externalRefType": "documentation", "locator": [url], "comment": "Public summary of training content"}]
            if url.startswith(("https://", "http://")) else None}


def _text(value: object) -> str | None:
    return None if value is None else str(value)


def _timestamp(value: str | None) -> str | None:
    """SPDX wants whole seconds in UTC: 2024-01-31T12:00:00Z."""
    m = re.match(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}", value or "")
    return f"{m.group(0)}Z" if m else None


def _hashes(elem: dict) -> list[dict]:
    return [
        {"type": "Hash", "algorithm": "sha256", "hashValue": c["checksumValue"].lower()}
        for c in elem.get("checksums", [])
        if _SHA256_RE.fullmatch(str(c.get("checksumValue")))
    ]


def _identifier(vuln_id: str) -> dict:
    kind = "cve" if vuln_id.startswith("CVE-") else "securityOther"
    return {"type": "ExternalIdentifier", "externalIdentifierType": kind, "identifier": vuln_id}
