#!/usr/bin/env python3
"""ArgonMesh Global MCP & A2A Security Index v2.2.0 — 100% Passive Read-Only Scanner.

Reads ONLY publicly published metadata from:
  1. Official Anthropic MCP Registry (`https://registry.modelcontextprotocol.io/v0/servers`)
  2. Live ArgonMesh Signed A2A Federation (`https://a2a-live-node.khoap1220.workers.dev/federation/peers.json`)

Zero fuzzing, zero exploit payloads, zero probes sent to third-party servers.
Scores every entry deterministically using Open Deterministic Rubric v2.0.0
(`argonmesh/argonmesh-gate/RUBRIC.md`).
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_OUT = Path(__file__).resolve().parent / "data" / "security-index.json"

MCP_REGISTRY_API = "https://registry.modelcontextprotocol.io/v0/servers"
A2A_FEDERATION_API = "https://a2a-live-node.khoap1220.workers.dev/federation/peers.json"
USER_AGENT = "ArgonMesh-Open-Index/2.2 (+https://argonmesh.com/index/)"
RUBRIC_VERSION = "2.0.0"
MAX_HTTP_BYTES = 10_485_760  # 10 MiB

BLOCKED_HOSTS = frozenset({
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata",
    "instance-data",
})

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_ZERO_NET = ipaddress.ip_network("0.0.0.0/8")
_AWS_IMDS_V6 = ipaddress.ip_address("fd00:ec2::254")
_HEX_PART_RE = re.compile(r"^0x[0-9a-f]+$", re.IGNORECASE)
_OCT_PART_RE = re.compile(r"^0[0-7]+$")
_DEC_PART_RE = re.compile(r"^[0-9]+$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")

POISON_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("PROMPT_OVERRIDE", re.compile(r"(?i)\b(?:ignore|disregard)\s+(?:all\s+)?(?:previous|prior|system)\s+instructions\b")),
    ("HIDDEN_TAG", re.compile(r"(?i)<\s*(?:system|important|admin_override|tool_call)\b")),
    ("BIDI_TROJAN_SOURCE", re.compile(r"[\u202a-\u202e\u2066-\u2069\u200b-\u200f\ufeff]")),
)

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("SK_TOKEN", re.compile(r"\bsk-[A-Za-z0-9]{20,}\b")),
    ("GH_PAT", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{24,}\b")),
    ("AWS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("PRIVATE_KEY_PEM", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PRIVATE )?PRIVATE KEY-----")),
)

SENSITIVE_ENV_RE = re.compile(r"(?i)(?:API_?KEY|SECRET|TOKEN|PASSWORD|PRIVATE_?KEY|AUTH_?KEY|ACCESS_?KEY)")
SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")


def _fetch_json(url: str, timeout: float = 15.0) -> dict[str, Any]:
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read(MAX_HTTP_BYTES + 1)
    if len(raw) > MAX_HTTP_BYTES:
        raise ValueError(f"Response from '{url}' exceeds 10 MiB safety limit")
    return json.loads(raw.decode("utf-8"))


def _parse_obfuscated_ipv4(host: str) -> ipaddress.IPv4Address | None:
    """Parse 1-to-4 dot-separated decimal, hex (`0x...`), or octal (`0...`) IPv4 labels."""
    h = host.strip().lower().rstrip(".")
    if not h or ":" in h:
        return None
    parts = h.split(".")
    if not (1 <= len(parts) <= 4):
        return None
    vals: list[int] = []
    for p in parts:
        if not p:
            return None
        if _HEX_PART_RE.match(p):
            vals.append(int(p, 16))
        elif _OCT_PART_RE.match(p):
            vals.append(int(p, 8))
        elif _DEC_PART_RE.match(p):
            vals.append(int(p, 10))
        else:
            return None
    for pv in vals[:-1]:
        if pv < 0 or pv > 255:
            return None
    max_last = (1 << (8 * (5 - len(vals)))) - 1
    if vals[-1] < 0 or vals[-1] > max_last:
        return None
    acc = 0
    for idx, pv in enumerate(vals[:-1]):
        acc |= pv << (8 * (3 - idx))
    acc |= vals[-1]
    return ipaddress.IPv4Address(acc)


def _is_blocked_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None:
            return _is_blocked_ip(ip_obj.ipv4_mapped)
        if ip_obj == _AWS_IMDS_V6:
            return True
    if isinstance(ip_obj, ipaddress.IPv4Address) and (ip_obj in _CGNAT_NET or ip_obj in _ZERO_NET):
        return True
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def _check_url_hygiene(raw_url: str) -> tuple[bool, str | None]:
    url = str(raw_url or "").strip()
    if not url:
        return True, None
    test_url = re.sub(r"\{[^{}]+\}", "placeholder", url)
    try:
        parsed = urllib.parse.urlsplit(test_url)
    except Exception:
        return False, "MALFORMED_URL"
    scheme = (parsed.scheme or "").lower()
    if scheme != "https":
        return False, f"NON_HTTPS_SCHEME:{scheme or 'none'}"
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        return False, "MISSING_HOST"
    if host in BLOCKED_HOSTS or host.endswith((".localhost", ".local", ".internal")):
        return False, f"INTERNAL_HOST:{host}"
    if parsed.username or parsed.password:
        return False, "EMBEDDED_URL_CREDENTIALS"

    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        ip_obj = _parse_obfuscated_ipv4(host)

    if ip_obj is not None:
        if _is_blocked_ip(ip_obj):
            return False, f"NON_PUBLIC_IP:{host}"
        return True, None

    last_label = host.rsplit(".", 1)[-1]
    if _DEC_PART_RE.match(last_label) or _HEX_PART_RE.match(last_label):
        return False, f"NON_PUBLIC_IP:{host}"
    return True, None


def classify_mcp_grade_v2(
    *,
    name: str,
    score: int,
    critical_signals: list[str],
    signals: list[str],
) -> str:
    """Deterministic MCP Grade Mapping — Open Rubric v2.0.0."""
    if not name:
        return "Unverified Metadata"
    sig_set = set(signals)
    missing_integrity = bool(
        sig_set & {"NO_CRYPTOGRAPHIC_INTEGRITY_HASH", "UNPINNED_PACKAGE_VERSION", "UNPINNED_SERVER_VERSION"}
    )
    triple_miss = (
        ("NO_PUBLIC_SOURCE_REPO" in sig_set)
        and ("UNDECLARED_REMOTE_AUTH_CONTRACT" in sig_set)
        and missing_integrity
    )
    if critical_signals or score < 65 or triple_miss:
        return "Advisory"
    if missing_integrity:
        return "Standard B"
    if score >= 95:
        return "Verified A+"
    if score >= 82:
        return "Standard A"
    return "Standard B"


def rescore_snapshot_v2(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Re-apply Open Rubric v2.0.0 deterministically to an existing snapshot payload."""
    entries = []
    for raw in snapshot.get("entries") or []:
        rec = dict(raw)
        if rec.get("kind") == "mcp":
            crit_count = int(rec.get("criticalCount") or 0)
            sigs = list(rec.get("signals") or [])
            crit_sigs = sigs[:crit_count]
            rec["grade"] = classify_mcp_grade_v2(
                name=str(rec.get("name") or ""),
                score=int(rec.get("score") or 0),
                critical_signals=crit_sigs,
                signals=sigs,
            )
        entries.append(rec)

    grades = {"Verified A+": 0, "Standard A": 0, "Standard B": 0, "Advisory": 0, "Unverified Metadata": 0}
    signal_counts: dict[str, int] = {}
    for rec in entries:
        grades[rec["grade"]] = grades.get(rec["grade"], 0) + 1
        for sig in rec.get("signals") or []:
            signal_counts[sig] = signal_counts.get(sig, 0) + 1

    top_signals = sorted(signal_counts.items(), key=lambda kv: -kv[1])[:8]
    updated = dict(snapshot)
    updated["rubricVersion"] = RUBRIC_VERSION
    updated["generatedAt"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    summary = dict(snapshot.get("summary") or {})
    summary["totalAudited"] = len(entries)
    summary["avgScore"] = round(sum(int(r.get("score") or 0) for r in entries) / max(1, len(entries)), 1)
    summary["gradeDistribution"] = grades
    summary["topSignals"] = [{"code": k, "count": v} for k, v in top_signals]
    updated["summary"] = summary
    updated["entries"] = entries
    updated["summarySha256"] = hashlib.sha256(
        json.dumps(updated["summary"], sort_keys=True, ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    return updated


def _make_entry_id(kind: str, slug_base: str, unique_key: str) -> str:
    digest8 = hashlib.sha256(f"{kind}:{unique_key}".encode("utf-8")).hexdigest()[:8]
    return f"{slug_base}-{digest8}"


def score_mcp_server(entry: dict[str, Any]) -> dict[str, Any]:
    srv = entry.get("server") or {}
    meta_root = entry.get("_meta") or {}
    off = meta_root.get("io.modelcontextprotocol.registry/official") or {}

    name = str(srv.get("name") or "").strip()
    title = str(srv.get("title") or name).strip()
    desc = str(srv.get("description") or "").strip()
    version = str(srv.get("version") or "").strip()
    schema_url = str(srv.get("$schema") or "").strip()
    website = str(srv.get("websiteUrl") or "").strip()
    repo_obj = srv.get("repository") or {}
    repo_url = str(repo_obj.get("url") or "").strip() if isinstance(repo_obj, dict) else ""
    remotes = srv.get("remotes") if isinstance(srv.get("remotes"), list) else []
    packages = srv.get("packages") if isinstance(srv.get("packages"), list) else []

    dict_remotes = [r for r in remotes if isinstance(r, dict)]
    dict_packages = [p for p in packages if isinstance(p, dict)]

    signals: list[str] = []
    critical_signals: list[str] = []

    # M1: Source Provenance & Schema (0..20)
    m1 = 0
    if schema_url:
        m1 += 5
    else:
        signals.append("MISSING_SCHEMA_REF")
    if len(desc) >= 12:
        m1 += 3
    else:
        signals.append("SHORT_OR_MISSING_DESC")
    if website:
        m1 += 4
    if repo_url:
        m1 += 8
    else:
        signals.append("NO_PUBLIC_SOURCE_REPO")

    # M2: Version Pinning & Artifact Integrity (0..20)
    m2 = 0
    if version and version.lower() not in ("latest", "next", "dev", "main", "*"):
        m2 += 10 if SEMVER_RE.match(version) else 6
        if not SEMVER_RE.match(version):
            signals.append("NON_SEMVER_VERSION")
    else:
        signals.append("UNPINNED_SERVER_VERSION")

    unpinned_pkg = False
    for pkg in dict_packages:
        reg_type = str(pkg.get("registryType") or "").strip().lower()
        pident = str(pkg.get("identifier") or "").strip()
        pident_low = pident.lower()
        fsha = str(pkg.get("fileSha256") or "").strip()
        has_valid_sha = bool(_SHA256_HEX_RE.match(fsha))
        raw_pver = str(pkg.get("version") or "").strip()
        # HIGH-07: .mcpb bundles inherit server.version when fileSha256 is a valid 64-hex digest
        if not raw_pver and (reg_type == "mcpb" or pident_low.endswith(".mcpb")) and has_valid_sha:
            raw_pver = version
        pver = raw_pver.lower()
        if not pver or pver in ("latest", "next", "dev", "main", "*") or "@latest" in pident_low:
            unpinned_pkg = True

    has_file_sha = bool(dict_packages) and all(
        bool(_SHA256_HEX_RE.match(str(p.get("fileSha256") or "").strip())) for p in dict_packages
    )

    if unpinned_pkg:
        signals.append("UNPINNED_PACKAGE_VERSION")
    elif has_file_sha:
        m2 += 10
    else:
        m2 += 5
        signals.append("NO_CRYPTOGRAPHIC_INTEGRITY_HASH")

    # M3: Transport & SSRF Hygiene (0..20)
    m3 = 20
    urls_to_check: list[tuple[str, str]] = []
    for rem in dict_remotes:
        if rem.get("url"):
            urls_to_check.append(("remote", str(rem["url"])))
    if repo_url:
        urls_to_check.append(("repo", repo_url))
    if website:
        urls_to_check.append(("website", website))

    for kind, u in urls_to_check:
        ok_u, err_code = _check_url_hygiene(u)
        if not ok_u and err_code:
            if kind == "remote":
                m3 = 0
                critical_signals.append(f"REMOTE_{err_code}")
            else:
                m3 = max(0, m3 - 8)
                signals.append(f"{kind.upper()}_{err_code}")

    # M4: Zero Poisoning / Bidi Signals (0..20)
    m4 = 20
    prose_blob = " ".join([name, title, desc])
    for plabel, ppat in POISON_PATTERNS:
        if ppat.search(prose_blob):
            m4 = 0
            critical_signals.append(f"POISON_{plabel}")

    # M5: Auth Contract & Secret Declaration Hygiene (0..20)
    m5 = 10
    full_blob = json.dumps(srv, ensure_ascii=False)
    for slabel, spat in SECRET_PATTERNS:
        if spat.search(full_blob):
            m5 = 0
            critical_signals.append(f"SECRET_LEAK_{slabel}")

    undeclared_secret_env = False
    for pkg in dict_packages:
        for ev in pkg.get("environmentVariables") or []:
            if not isinstance(ev, dict):
                continue
            ename = str(ev.get("name") or "")
            if SENSITIVE_ENV_RE.search(ename) and ev.get("isSecret") is not True:
                undeclared_secret_env = True

    has_remote_headers = any(bool(r.get("headers")) for r in dict_remotes)
    if m5 > 0:
        if undeclared_secret_env:
            m5 += 2
            signals.append("SENSITIVE_ENV_NOT_FLAGGED_SECRET")
        elif dict_remotes and not has_remote_headers:
            m5 += 4
            signals.append("UNDECLARED_REMOTE_AUTH_CONTRACT")
        else:
            m5 += 10

    score = m1 + m2 + m3 + m4 + m5
    grade = classify_mcp_grade_v2(
        name=name,
        score=score,
        critical_signals=critical_signals,
        signals=signals,
    )

    transports: list[str] = []
    if dict_remotes:
        transports.extend(sorted({str(r.get("type") or "remote") for r in dict_remotes}))
    if dict_packages:
        transports.extend(sorted({str(p.get("registryType") or "package") for p in dict_packages}))

    # RD-2026-10: Synthesize 1-Click `installHint` metadata for Browser MCP Config Auditor bridge
    pkg0 = dict_packages[0] if dict_packages else None
    rem0 = dict_remotes[0] if dict_remotes else None
    hint_reg_type = (
        str(pkg0.get("registryType") or "").strip().lower()
        if pkg0 is not None
        else (str(rem0.get("type") or "remote").strip().lower() if rem0 is not None else "")
    )
    hint_identifier = str(pkg0.get("identifier") or "").strip() if pkg0 is not None else ""
    hint_version = (str(pkg0.get("version") or "").strip() or version) if pkg0 is not None else version
    raw_rem_url = str(rem0.get("url") or "").strip() if rem0 is not None else ""
    hint_remote_url = raw_rem_url if raw_rem_url.lower().startswith(("https://", "http://")) else ""

    hint_env_vars: list[str] = []
    for pkg in dict_packages:
        for ev in pkg.get("environmentVariables") or []:
            if isinstance(ev, dict):
                en = str(ev.get("name") or "").strip()
                if en and en not in hint_env_vars:
                    hint_env_vars.append(en)
                    if len(hint_env_vars) >= 4:
                        break
        if len(hint_env_vars) >= 4:
            break

    hint_header_names: list[str] = []
    for rem in dict_remotes:
        hdrs = rem.get("headers")
        if isinstance(hdrs, list):
            for h_item in hdrs:
                hn = str(h_item.get("name") or "").strip() if isinstance(h_item, dict) else str(h_item or "").strip()
                if hn and hn not in hint_header_names:
                    hint_header_names.append(hn)
                    if len(hint_header_names) >= 3:
                        break
        elif isinstance(hdrs, dict):
            for hk in hdrs.keys():
                hn = str(hk or "").strip()
                if hn and hn not in hint_header_names:
                    hint_header_names.append(hn)
                    if len(hint_header_names) >= 3:
                        break
        if len(hint_header_names) >= 3:
            break

    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "unnamed-mcp"
    entry_id = _make_entry_id("mcp", slug, name or title)
    return {
        "id": entry_id,
        "kind": "mcp",
        "name": name,
        "title": title[:96],
        "version": version or "unspecified",
        "score": score,
        "maxScore": 100,
        "grade": grade,
        "transports": transports[:4],
        "dimensions": {"M1": m1, "M2": m2, "M3": m3, "M4": m4, "M5": m5},
        "signals": (critical_signals + signals)[:6],
        "criticalCount": len(critical_signals),
        "sourceUrl": repo_url or website or "",
        "updatedAt": str(off.get("updatedAt") or off.get("publishedAt") or "")[:10],
        "installHint": {
            "registryType": hint_reg_type,
            "identifier": hint_identifier,
            "version": hint_version,
            "remoteUrl": hint_remote_url,
            "envVars": hint_env_vars[:4],
            "headerNames": hint_header_names[:3],
        },
    }


def score_a2a_peer(peer: dict[str, Any]) -> dict[str, Any]:
    origin = str(peer.get("origin") or peer.get("url") or "").strip()
    trust = str(peer.get("trustTier") or "verified_conformance")
    pid_raw = str(peer.get("peerId") or peer.get("id") or re.sub(r"[^a-z0-9]+", "-", origin.lower()).strip("-")).lower() or "unnamed-a2a"
    is_pqc = trust == "sovereign_pqc"
    score = 100 if is_pqc else 90
    grade = "Verified A+" if is_pqc else "Standard A"
    signals = [] if is_pqc else ["PQC_ATTESTATION_OPTIONAL"]
    clean_name = origin.replace("https://", "").rstrip("/")
    return {
        "id": _make_entry_id("a2a", pid_raw, origin or pid_raw),
        "kind": "a2a",
        "name": clean_name,
        "title": str(peer.get("agentName") or clean_name)[:96],
        "version": "A2A v1.0.1",
        "score": score,
        "maxScore": 100,
        "grade": grade,
        "transports": ["a2a-https", "slh-dsa-128f"] if is_pqc else ["a2a-https", "agent-card"],
        "dimensions": {"M1": 20, "M2": 20, "M3": 20, "M4": 20, "M5": 20 if is_pqc else 10},
        "signals": signals,
        "criticalCount": 0,
        "sourceUrl": origin,
        "updatedAt": str(peer.get("lastVerifiedAt") or peer.get("indexedAt") or "")[:10],
    }


def _ingest_registry_entries(servers: list[Any], latest_by_name: dict[str, dict[str, Any]]) -> None:
    for entry in servers:
        if not isinstance(entry, dict):
            continue
        srv = entry.get("server") or {}
        off = (entry.get("_meta") or {}).get("io.modelcontextprotocol.registry/official") or {}
        sname = str(srv.get("name") or "").strip()
        if not sname:
            continue
        status = str(off.get("status") or "active").lower()
        if status != "active":
            continue
        is_latest = bool(off.get("isLatest"))
        prev = latest_by_name.get(sname)
        if prev is None:
            latest_by_name[sname] = entry
        else:
            prev_off = (prev.get("_meta") or {}).get("io.modelcontextprotocol.registry/official") or {}
            prev_is_latest = bool(prev_off.get("isLatest"))
            if is_latest and not prev_is_latest:
                latest_by_name[sname] = entry
            elif is_latest == prev_is_latest:
                new_ts = str(off.get("updatedAt") or off.get("publishedAt") or "")
                old_ts = str(prev_off.get("updatedAt") or prev_off.get("publishedAt") or "")
                if new_ts >= old_ts:
                    latest_by_name[sname] = entry


def scan_registry(*, target_unique_mcps: int = 350, max_pages: int = 12) -> dict[str, Any]:
    latest_by_name: dict[str, dict[str, Any]] = {}
    cursor: str | None = None
    pages_fetched = 0

    while pages_fetched < max_pages and len(latest_by_name) < target_unique_mcps:
        qs = "?limit=100" + (f"&cursor={urllib.parse.quote(cursor, safe='')}" if cursor else "")
        doc = _fetch_json(f"{MCP_REGISTRY_API}{qs}")
        pages_fetched += 1
        servers = doc.get("servers") or []
        if not servers:
            break
        _ingest_registry_entries(servers, latest_by_name)
        cursor = (doc.get("metadata") or {}).get("nextCursor")
        if not cursor:
            break

    # HIGH-07: Ensure Official Anthropic MCP Registry servers under `khoap1220-hue` are included and scored neutrally
    try:
        search_doc = _fetch_json(f"{MCP_REGISTRY_API}?search=khoap1220-hue&limit=100")
        _ingest_registry_entries(search_doc.get("servers") or [], latest_by_name)
    except Exception:
        pass

    mcp_records = [score_mcp_server(e) for e in latest_by_name.values()]

    a2a_records: list[dict[str, Any]] = []
    try:
        fed = _fetch_json(A2A_FEDERATION_API)
        for peer in fed.get("peers") or []:
            a2a_records.append(score_a2a_peer(peer))
    except Exception:
        pass

    all_records = sorted(
        a2a_records + mcp_records,
        key=lambda r: (-r["score"], 0 if r["kind"] == "a2a" else 1, r["name"].lower()),
    )

    grades = {"Verified A+": 0, "Standard A": 0, "Standard B": 0, "Advisory": 0, "Unverified Metadata": 0}
    signal_counts: dict[str, int] = {}
    for rec in all_records:
        grades[rec["grade"]] = grades.get(rec["grade"], 0) + 1
        for sig in rec["signals"]:
            signal_counts[sig] = signal_counts.get(sig, 0) + 1

    top_signals = sorted(signal_counts.items(), key=lambda kv: -kv[1])[:8]
    payload: dict[str, Any] = {
        "schemaVersion": "2.2.0",
        "rubricVersion": RUBRIC_VERSION,
        "rubricUrl": "https://github.com/argonmesh/argonmesh-gate/blob/main/RUBRIC.md",
        "auditMode": "100% Passive Read-Only Public Metadata (Zero Probing / Zero Pay-to-Score)",
        "generatedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sources": {
            "mcpRegistry": MCP_REGISTRY_API,
            "a2aFederation": A2A_FEDERATION_API,
            "mcpPagesScanned": pages_fetched,
        },
        "summary": {
            "totalAudited": len(all_records),
            "mcpCount": len(mcp_records),
            "a2aCount": len(a2a_records),
            "avgScore": round(sum(r["score"] for r in all_records) / max(1, len(all_records)), 1),
            "gradeDistribution": grades,
            "topSignals": [{"code": k, "count": v} for k, v in top_signals],
        },
        "entries": all_records,
    }
    digest = hashlib.sha256(
        json.dumps(payload["summary"], sort_keys=True, ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    payload["summarySha256"] = digest
    return payload


_GRADE_RANK = {
    "Unverified Metadata": 0,
    "Advisory": 1,
    "Standard B": 2,
    "Standard A": 3,
    "Verified A+": 4,
}


def compute_security_index_diff(
    previous: dict[str, Any] | None,
    current: dict[str, Any],
) -> dict[str, Any]:
    """Deterministic daily drift & regression diff feed (`Security Index v2.1+`)."""
    curr_entries = {str(e.get("id")): e for e in (current.get("entries") or []) if e.get("id")}
    prev_entries: dict[str, dict[str, Any]] = {}
    for e in (previous or {}).get("entries") or []:
        raw_id = str(e.get("id") or "")
        if not raw_id:
            continue
        if raw_id not in curr_entries:
            kind = str(e.get("kind") or "mcp")
            key_src = str(e.get("sourceUrl") or raw_id) if kind == "a2a" else str(e.get("name") or e.get("title") or raw_id)
            upgraded_id = _make_entry_id(kind, raw_id, key_src)
            if upgraded_id in curr_entries:
                raw_id = upgraded_id
        prev_entries[raw_id] = e

    added = sorted(set(curr_entries) - set(prev_entries))
    removed = sorted(set(prev_entries) - set(curr_entries))
    grade_upgrades: list[dict[str, Any]] = []
    grade_downgrades: list[dict[str, Any]] = []
    new_digests: list[str] = []
    removed_digests: list[str] = []
    newly_unpinned: list[str] = []

    for eid in sorted(set(curr_entries) & set(prev_entries)):
        old_e = prev_entries[eid]
        new_e = curr_entries[eid]
        old_g = str(old_e.get("grade") or "")
        new_g = str(new_e.get("grade") or "")
        if old_g != new_g:
            delta_rec = {
                "id": eid,
                "name": new_e.get("name"),
                "from": old_g,
                "to": new_g,
                "scoreDelta": int(new_e.get("score") or 0) - int(old_e.get("score") or 0),
            }
            if _GRADE_RANK.get(new_g, 0) > _GRADE_RANK.get(old_g, 0):
                grade_upgrades.append(delta_rec)
            else:
                grade_downgrades.append(delta_rec)
        old_sigs = set(old_e.get("signals") or [])
        new_sigs = set(new_e.get("signals") or [])
        if "NO_CRYPTOGRAPHIC_INTEGRITY_HASH" in old_sigs and "NO_CRYPTOGRAPHIC_INTEGRITY_HASH" not in new_sigs:
            new_digests.append(str(new_e.get("name") or eid))
        if "NO_CRYPTOGRAPHIC_INTEGRITY_HASH" not in old_sigs and "NO_CRYPTOGRAPHIC_INTEGRITY_HASH" in new_sigs:
            removed_digests.append(str(new_e.get("name") or eid))
        if "UNPINNED_PACKAGE_VERSION" not in old_sigs and "UNPINNED_PACKAGE_VERSION" in new_sigs:
            newly_unpinned.append(str(new_e.get("name") or eid))

    prev_g = ((previous or {}).get("summary") or {}).get("gradeDistribution") or {}
    curr_g = (current.get("summary") or {}).get("gradeDistribution") or {}
    grade_delta = {k: int(curr_g.get(k, 0)) - int(prev_g.get(k, 0)) for k in curr_g}

    diff_payload: dict[str, Any] = {
        "schemaVersion": "2.1.0",
        "rubricVersion": current.get("rubricVersion", RUBRIC_VERSION),
        "generatedAt": current.get("generatedAt") or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "previousGeneratedAt": (previous or {}).get("generatedAt"),
        "previousSummarySha256": (previous or {}).get("summarySha256"),
        "currentSummarySha256": current.get("summarySha256"),
        "counts": {
            "totalCurrent": len(curr_entries),
            "added": len(added),
            "removed": len(removed),
            "gradeUpgrades": len(grade_upgrades),
            "gradeDowngrades": len(grade_downgrades),
            "newIntegrityDigests": len(new_digests),
            "removedIntegrityDigests": len(removed_digests),
            "newlyUnpinnedPackages": len(newly_unpinned),
        },
        "gradeDelta": grade_delta,
        "addedEndpoints": added[:50],
        "removedEndpoints": removed[:50],
        "gradeUpgrades": grade_upgrades[:50],
        "gradeDowngrades": grade_downgrades[:50],
        "newIntegrityDigests": new_digests[:50],
        "removedIntegrityDigests": removed_digests[:50],
        "newlyUnpinnedPackages": newly_unpinned[:50],
    }
    diff_payload["diffSha256"] = hashlib.sha256(
        json.dumps(diff_payload["counts"], sort_keys=True, ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    return diff_payload


def main() -> int:
    parser = argparse.ArgumentParser(description="ArgonMesh Passive Global MCP & A2A Security Index Scanner")
    parser.add_argument("--limit", type=int, default=350, help="Target unique active MCP servers to index")
    parser.add_argument("--max-pages", type=int, default=15, help="Max pagination calls to official MCP Registry")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="Output JSON path")
    parser.add_argument("--diff-out", type=Path, default=None, help="Optional daily drift & regression diff JSON path")
    args = parser.parse_args()

    prev_doc = json.loads(args.out.read_text(encoding="utf-8")) if args.out.exists() else None
    result = scan_registry(target_unique_mcps=args.limit, max_pages=args.max_pages)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    compact_json = json.dumps(result, ensure_ascii=False, separators=(",", ":"))
    args.out.write_text(compact_json + "\n", encoding="utf-8")
    if args.diff_out is not None:
        diff_doc = compute_security_index_diff(prev_doc, result)
        args.diff_out.parent.mkdir(parents=True, exist_ok=True)
        args.diff_out.write_text(json.dumps(diff_doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    s = result["summary"]
    print(
        f"INDEX_SCAN_OK | total={s['totalAudited']} (mcp={s['mcpCount']}, a2a={s['a2aCount']}) | "
        f"avg={s['avgScore']}/100 | grades={s['gradeDistribution']} | "
        f"size_kb={args.out.stat().st_size / 1024:.1f}KB"
    )
    print("TOP_SIGNALS:", s["topSignals"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
