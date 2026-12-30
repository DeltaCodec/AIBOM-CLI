from __future__ import annotations

import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, replace
from typing import Optional
from urllib.parse import quote

import requests
from cvss import CVSS3, CVSS4
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from aibom.cache import osv_cache, vuln_cache

_OSV_URL = "https://api.osv.dev/v1/vulns/{}"
_OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
_NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={}"
_NVD_METRIC_KEYS = ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")
_SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MODERATE": 2, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}

# NVD allows 5 req/30s without an API key — serialize calls with min 7s gap to stay safe
_nvd_lock = threading.Lock()
_nvd_last_call: float = 0.0
_NVD_MIN_INTERVAL = 7.0
# Real projects have hundreds of advisories; past this, an unrated one stays "UNKNOWN"
_NVD_MAX_LOOKUPS = 8
_nvd_lookups = 0


@dataclass
class CVEDetail:
    vuln_id: str
    cve_id: Optional[str]
    aliases: list[str]
    description: str
    severity: str
    cvss_score: Optional[float]
    cvss_vector: Optional[str]
    installed_version: str
    fix_versions: list[str]
    suggestion: str
    published: Optional[str]
    modified: Optional[str]
    summary: str = ""            # the advisory's title
    exploited: bool = False      # in CISA's list of flaws used in real attacks


_TRIES = 4
_FETCH_FAILED = "Fix status unknown — details could not be fetched"


def _osv_entry(vuln_id: str) -> dict:
    """One advisory. A busy server or network is tried again: a flaw without details loses its urgency."""
    for attempt in range(_TRIES):
        try:
            resp = requests.get(_OSV_URL.format(quote(vuln_id, safe="")), timeout=20)
            resp.raise_for_status()
            return resp.json()
        except (requests.RequestException, ValueError) as exc:
            status = getattr(getattr(exc, "response", None), "status_code", None)
            if attempt == _TRIES - 1 or status in (400, 404):
                raise
            time.sleep(_RETRY_WAIT * 2 ** attempt)
    raise AssertionError("unreachable")


_RETRY_WAIT = 0.7


def without_details(found: dict[str, list[CVEDetail]]) -> int:
    """How many flaws are known only by their id."""
    return sum(d.suggestion == _FETCH_FAILED for details in found.values() for d in details)


def scan_cves_direct(deps: list, batch_size: int = 500) -> None:
    """Query OSV batch API and populate dep.vulnerabilities in-place.

    Works for any package/version — no pip-audit, no installation required.
    Sets dep.cve_status so callers can tell "no vulnerabilities" from "not checked":
    packages without an exact version are "unresolved", lookup errors are "failed".
    """
    queryable = []
    for d in deps:
        if d.version in ("unknown", "editable", None, ""):
            d.cve_status = "unresolved"
        else:
            queryable.append(d)
    if not queryable:
        return

    # Serve cached entries; only query uncached ones
    uncached = []
    for d in queryable:
        hit = osv_cache.get(f"{d.name}-{d.version}")
        if hit is not None:
            d.vulnerabilities = hit
            d.cve_status = "checked"
        else:
            uncached.append(d)

    if not uncached:
        return

    # Process in batches to respect OSV limits
    for i in range(0, len(uncached), batch_size):
        batch = uncached[i : i + batch_size]
        queries = [
            {"package": {"name": d.package, "ecosystem": d.ecosystem}, "version": d.version}
            for d in batch
        ]
        try:
            results = _osv_query(queries)
        except Exception:
            results = [None] * len(batch)
        for dep, vuln_ids in zip(batch, results):
            if vuln_ids is None:
                dep.cve_status = "failed"
                continue
            # querybatch returns ids only; enrich_cves() fills in description and fixes.
            dep.vulnerabilities = [
                {"id": vid, "description": "", "fix_versions": []} for vid in vuln_ids
            ]
            dep.cve_status = "checked"
            osv_cache.set(f"{dep.name}-{dep.version}", dep.vulnerabilities)


_MAX_OSV_PAGES = 20


def _osv_query(queries: list[dict]) -> list[Optional[list[str]]]:
    """Return the vulnerability ids for each query, following result pages.

    An entry is None when its results are incomplete.
    """
    found: list[Optional[list[str]]] = [[] for _ in queries]
    pending = list(enumerate(queries))
    for _ in range(_MAX_OSV_PAGES):
        resp = requests.post(_OSV_BATCH_URL, json={"queries": [q for _, q in pending]}, timeout=30)
        resp.raise_for_status()
        results = resp.json()["results"]
        if len(results) != len(pending):
            raise ValueError("OSV returned an unexpected number of results")
        next_pending = []
        for (idx, query), result in zip(pending, results):
            found[idx].extend(v["id"] for v in result.get("vulns") or [])
            token = result.get("next_page_token")
            if token:
                next_pending.append((idx, {**query, "page_token": token}))
        pending = next_pending
        if not pending:
            return found
    for idx, _ in pending:
        found[idx] = None
    return found


def _osv_event_versions(vuln: dict, package: str, event_type: str) -> list[str]:
    """Extract the versions of *package* named by "fixed" or "last_affected" events."""
    npm = package.startswith("npm:")
    name = package.removeprefix("npm:")
    versions: set[str] = set()
    for affected in vuln.get("affected", []):
        pkg = affected.get("package", {})
        if pkg.get("ecosystem") != ("npm" if npm else "PyPI"):
            continue
        other = pkg.get("name", "")
        if other != name and (npm or canonicalize_name(other) != canonicalize_name(name)):
            continue
        for r in affected.get("ranges", []):
            if r.get("type") == "GIT":
                continue    # commit hashes, not versions
            for event in r.get("events", []):
                v = event.get(event_type)
                if v and _version_key(v) is not None:
                    versions.add(v)
    return sorted(versions, key=_version_key)


def _version_key(version: str) -> Optional[tuple]:
    """Sort key for a PEP 440 or a semver version, or None when it is neither."""
    m = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)(?:-([\w.-]+))?(?:\+[\w.-]+)?", version)
    if m:
        # Zero-padded, so that beta.10 comes after beta.9; a release comes after its previews
        pre = re.sub(r"\d+", lambda d: d.group().zfill(9), m[4]) if m[4] else "~"
        return (0, int(m[1]), int(m[2]), int(m[3]), 0, pre)
    try:
        v = Version(version)
    except InvalidVersion:
        return None
    major, minor, patch, *rest = (*v.release, 0, 0, 0)
    pre = "~" if not v.is_prerelease else f"{(v.pre or ('dev', v.dev))[0]}{str((v.pre or ('', v.dev))[1]).zfill(9)}"
    return (v.epoch, major, minor, patch, (rest or [0])[0] * 1000 + (v.post or 0), pre)


_KEV_URL = ("https://raw.githubusercontent.com/cisagov/kev-data/main/"
            "known_exploited_vulnerabilities.json")


def known_exploited() -> Optional[set[str]]:
    """CVE ids that CISA knows to be used in real attacks, or None if the list is unreachable."""
    cached = vuln_cache.get("kev")
    if cached is None:
        try:
            resp = requests.get(_KEV_URL, timeout=20)
            resp.raise_for_status()
            cached = [v["cveID"] for v in resp.json()["vulnerabilities"]]
        except Exception:
            return None
        vuln_cache.set("kev", cached)
    return set(cached)


def enrich_cves(dependencies: list, max_workers: int = 24) -> dict[str, list[CVEDetail]]:
    """Query OSV API for each vuln and return {package: [CVEDetail]}.

    Vulns are already scoped to the installed version by scan_cves_direct(); their
    description and fix versions are filled in here.
    Falls back to NVD API when OSV carries no severity data.
    """
    tasks: list[tuple[str, str, dict]] = []
    for dep in dependencies:
        for v in getattr(dep, "vulnerabilities", []):
            tasks.append((dep.name, dep.version, v))

    if not tasks:
        return {}

    results: dict[str, list[CVEDetail]] = {}

    def fetch(pkg: str, installed: str, v: dict) -> tuple[str, CVEDetail]:
        return pkg, _fetch_osv(v, installed, pkg)

    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {pool.submit(fetch, pkg, ver, v): (pkg, ver, v) for pkg, ver, v in tasks}
        for future in as_completed(futures):
            try:
                pkg, detail = future.result()
                results.setdefault(pkg, []).append(detail)
            except Exception:
                pkg, ver, v = futures[future]
                results.setdefault(pkg, []).append(_fallback(v, ver))

    exploited = known_exploited() or set()
    for pkg, found in results.items():
        results[pkg] = _merge_aliases(found)
        for d in results[pkg]:
            d.exploited = bool(exploited & {d.vuln_id, d.cve_id, *d.aliases})

    details = {(pkg, d.installed_version, i): d
               for pkg, lst in results.items() for d in lst for i in (d.vuln_id, *d.aliases)}
    for dep in dependencies:
        merged = {}
        for v in dep.vulnerabilities:
            d = details.get((dep.name, dep.version, v.get("id", "")))
            if d:
                merged[d.vuln_id] = {"id": d.vuln_id, "description": d.description[:300],
                                     "fix_versions": d.fix_versions}
            else:
                merged[v.get("id", "")] = v
        dep.vulnerabilities = list(merged.values())

    for pkg in results:
        results[pkg].sort(key=lambda d: _SEVERITY_ORDER.get(d.severity, 0), reverse=True)

    return results


def _release_of(version: str) -> str:
    """"0.24.dev0" and "2.0.0-rc.1" are test versions: advise the release that follows them."""
    semver = re.fullmatch(r"(v?\d+\.\d+\.\d+)-[\w.-]+", version)
    if semver:
        return semver[1]
    try:
        v = Version(version)
    except InvalidVersion:
        return version
    return v.base_version if v.is_prerelease else version


def _merge_aliases(found: list[CVEDetail]) -> list[CVEDetail]:
    """One entry per flaw: OSV lists the same one under GHSA, PYSEC and CVE ids."""
    groups: list[list[CVEDetail]] = []
    for d in found:
        ids = {d.vuln_id, *d.aliases}
        same = [g for g in groups if g[0].installed_version == d.installed_version
                and any(ids & {o.vuln_id, *o.aliases} for o in g)]
        groups = [g for g in groups if g not in same] + [[d, *(o for g in same for o in g)]]
    merged = []
    for group in groups:
        # Prefer the entry that says how to fix it, then the one with a known severity
        best = max(group, key=lambda d: (bool(d.fix_versions), _SEVERITY_ORDER.get(d.severity, 0) > 0,
                                         d.vuln_id.startswith("GHSA-"), d.vuln_id))
        worst = max(group, key=lambda d: _SEVERITY_ORDER.get(d.severity, 0))
        ids = {i for d in group for i in (d.vuln_id, *d.aliases)}
        merged.append(replace(
            best, summary=best.summary or next((d.summary for d in group if d.summary), ""), aliases=sorted(ids - {best.vuln_id}), severity=worst.severity,
            cvss_score=worst.cvss_score or best.cvss_score,
            cvss_vector=worst.cvss_vector or best.cvss_vector,
            cve_id=best.cve_id or next((i for i in sorted(ids) if i.startswith("CVE-")), None)))
    return merged


def clean_version(package: str, ecosystem: str, version: str) -> tuple[str, int]:
    """(the first version from *version* on without serious flaws, serious flaws left).

    The version that fixes today's flaws can have others, that came with it or were found since.
    """
    for _ in range(6):
        ids = _osv_query([{"package": {"name": package, "ecosystem": ecosystem}, "version": version}])[0] or []
        found = _merge_aliases([_fetch_osv({"id": i}, version, package) for i in ids])
        serious = [d for d in found if d.severity in ("HIGH", "CRITICAL")]
        fixes = [d.suggestion.removeprefix("Upgrade to ") for d in serious if d.suggestion.startswith("Upgrade to ")]
        if not fixes:
            return version, len(serious)
        version = max(fixes, key=lambda v: _version_key(v) or ())
    return version, len(serious)


def has_no_fix(suggestion: str) -> bool:
    return suggestion.startswith(("No fix", "No confirmed fix"))


def _make_suggestion(
    installed: str, fix_versions: list[str], last_affected: list[str] | None = None
) -> str:
    if not fix_versions:
        if last_affected:
            # Later releases may be fixed, or may just not have been assessed yet
            return f"No confirmed fix — last version known to be affected is {last_affected[-1]}"
        return "No fix available — monitor for patches"
    inst = _version_key(installed)
    if inst is None:
        return f"Upgrade to {fix_versions[0]}"
    above = [v for v in fix_versions if _version_key(v) and _version_key(v) > inst]
    if above:
        fix = min(above, key=_version_key)
        # A project already on test versions can take one; the final release may not exist yet
        return f"Upgrade to {fix if _release_of(installed) != installed else _release_of(fix)}"
    return "Already at or above fix version"


def _parse_cvss_severity(vector: str) -> tuple[str, Optional[float]]:
    """Return (severity_label, base_score) from a CVSS vector string."""
    try:
        if vector.startswith("CVSS:4"):
            obj = CVSS4(vector)
            return obj.severity.upper(), float(obj.base_score)
        obj = CVSS3(vector)
        return obj.severities()[0].upper(), float(obj.base_score)
    except Exception:
        return "UNKNOWN", None


def _fetch_ghsa_severity(ghsa_id: str) -> tuple[str, Optional[float], Optional[str]]:
    """Fetch severity from the GHSA entry in OSV — no rate limit, usually has CVSS."""
    cached = vuln_cache.get(f"ghsa-{ghsa_id}")
    if cached is not None:
        return tuple(cached)  # type: ignore[return-value]
    try:
        data = _osv_entry(ghsa_id)

        cvss_vector = None
        for sev in data.get("severity", []):
            if sev.get("type") in ("CVSS_V3", "CVSS_V4"):
                cvss_vector = sev.get("score")
                break

        db = data.get("database_specific", {})
        raw_sev = db.get("severity", "").upper()

        if raw_sev in _SEVERITY_ORDER:
            score = None
            if cvss_vector:
                _, score = _parse_cvss_severity(cvss_vector)
            result = (raw_sev, score, cvss_vector)
            vuln_cache.set(f"ghsa-{ghsa_id}", list(result))
            return result
        if cvss_vector:
            sev, score = _parse_cvss_severity(cvss_vector)
            result = (sev, score, cvss_vector)
            vuln_cache.set(f"ghsa-{ghsa_id}", list(result))
            return result
    except Exception:
        pass
    return "UNKNOWN", None, None


def _fetch_nvd_severity(cve_id: str) -> tuple[str, Optional[float], Optional[str]]:
    """Return (severity, score, vector) from NVD. Rate-limited to 1 call per 7s."""
    cached = vuln_cache.get(f"nvd-{cve_id}")
    if cached is not None:
        return tuple(cached)  # type: ignore[return-value]
    global _nvd_last_call, _nvd_lookups
    with _nvd_lock:
        if _nvd_lookups >= _NVD_MAX_LOOKUPS:
            return "UNKNOWN", None, None
        _nvd_lookups += 1
        wait = _NVD_MIN_INTERVAL - (time.monotonic() - _nvd_last_call)
        if wait > 0:
            time.sleep(wait)
        try:
            resp = requests.get(_NVD_URL.format(quote(cve_id, safe="")), timeout=15)
            _nvd_last_call = time.monotonic()
            resp.raise_for_status()
            data = resp.json()
            metrics = data["vulnerabilities"][0]["cve"].get("metrics", {})
            for key in _NVD_METRIC_KEYS:
                entries = metrics.get(key, [])
                if entries:
                    d = entries[0].get("cvssData", {})
                    sev = d.get("baseSeverity", "UNKNOWN").upper()
                    score = d.get("baseScore")
                    vector = d.get("vectorString")
                    result = (sev, score, vector)
                    vuln_cache.set(f"nvd-{cve_id}", list(result))
                    return result
        except requests.ConnectionError:
            _nvd_lookups = _NVD_MAX_LOOKUPS      # not reachable: do not wait for it again
        except Exception:
            _nvd_last_call = time.monotonic()
    return "UNKNOWN", None, None


def _fetch_osv(v: dict, installed: str, package: str) -> CVEDetail:
    vid = v.get("id", "")
    cache_key = f"osv6-{vid}-{canonicalize_name(package)}-{installed}"

    cached = vuln_cache.get(cache_key)
    if cached is not None:
        return CVEDetail(**cached)

    try:
        data = _osv_entry(vid)

        fix_versions = _osv_event_versions(data, package, "fixed")
        last_affected = _osv_event_versions(data, package, "last_affected")
        aliases = data.get("aliases", [])
        cve_id = next((a for a in aliases if a.startswith("CVE-")), None)
        description = (data.get("details") or v.get("description") or "").strip()
        published = data.get("published")
        modified = data.get("modified")

        cvss_vector = None
        for sev in data.get("severity", []):
            if sev.get("type") in ("CVSS_V3", "CVSS_V4"):
                cvss_vector = sev.get("score")
                break

        db = data.get("database_specific", {})
        raw_sev = db.get("severity", "").upper()

        severity = "UNKNOWN"
        cvss_score = None

        if raw_sev in _SEVERITY_ORDER:
            severity = raw_sev
            if cvss_vector:
                _, cvss_score = _parse_cvss_severity(cvss_vector)
        elif cvss_vector:
            severity, cvss_score = _parse_cvss_severity(cvss_vector)

        # Still unknown — try GHSA alias (same OSV API, no rate limit, has CVSS for most entries)
        if severity == "UNKNOWN":
            ghsa_id = next((a for a in aliases if a.startswith("GHSA-")), None)
            if ghsa_id:
                severity, cvss_score, ghsa_vector = _fetch_ghsa_severity(ghsa_id)
                if ghsa_vector and not cvss_vector:
                    cvss_vector = ghsa_vector

        # Last resort — NVD API (rate-limited, only if GHSA also failed)
        if severity == "UNKNOWN" and cve_id:
            severity, cvss_score, nvd_vector = _fetch_nvd_severity(cve_id)
            if nvd_vector and not cvss_vector:
                cvss_vector = nvd_vector

        detail = CVEDetail(
            vuln_id=vid,
            cve_id=cve_id,
            aliases=aliases,
            description=description,
            severity=severity,
            cvss_score=cvss_score,
            cvss_vector=cvss_vector,
            installed_version=installed,
            fix_versions=fix_versions,
            suggestion=_make_suggestion(installed, fix_versions, last_affected),
            published=published,
            modified=modified,
            summary=(data.get("summary") or "").strip(),
        )
        vuln_cache.set(cache_key, asdict(detail))
        return detail
    except Exception:
        return _fallback(v, installed)


def _fallback(v: dict, installed: str) -> CVEDetail:
    """Details could not be fetched: say so instead of claiming there is no fix."""
    vid = v.get("id", "")
    fix_versions = v.get("fix_versions", [])
    return CVEDetail(
        vuln_id=vid,
        cve_id=vid if vid.startswith("CVE-") else None,
        aliases=[],
        description=v.get("description", ""),
        severity="UNKNOWN",
        cvss_score=None,
        cvss_vector=None,
        installed_version=installed,
        fix_versions=fix_versions,
        suggestion=(
            _make_suggestion(installed, fix_versions) if fix_versions
            else _FETCH_FAILED
        ),
        published=None,
        modified=None,
    )
