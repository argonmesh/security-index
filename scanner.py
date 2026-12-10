#!/usr/bin/env python3
"""ArgonMesh Global MCP & A2A Security Index — 100% Passive Read-Only Scanner.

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
USER_AGENT = "ArgonMesh-Open-Index/2.0 (+https://argonmesh.com/index/)"
RUBRIC_VERSION = "2.0.0"

BLOCKED_HOSTS = frozenset({
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata",
    "instance-data",
})

POISON_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("PROMPT_OVERRIDE", re.compile(r"(?i)\b(?:ignore|disregard)\s+(?:all\s+)?(?:previous|prior|system)\s+instructions\b")),
    ("HIDDEN_TAG", re.compile(r"(?i)<\s*(?:system|important|admin_override|tool_call)\b[^>]*>")),
    ("BIDI_TROJAN_SOURCE", re.compile(r"[\u202a-\u202e\u2066-\u2069\u200b-\u200f\ufeff]")),
)

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("SK_TOKEN", re.compile(r"\bsk-[A-Za-z0-9]{20,}\b")),
    ("GH_PAT", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{24,}\b")),
    ("AWS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("PRIVATE_KEY_PEM", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PRIVATE )?PRIVATE KEY-----")),
)

SENSITIVE_ENV_RE = re.compile(r"(?i)(?:API_?KEY|SECRET|TOKEN|PASSWORD|PRIVATE_?KEY|AUTH_?KEY|ACCESS_?KEY)")
SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")


def _fetch_json(url: str, timeout: float = 15.0) -> dict[str, Any]:
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _check_url_hygiene(raw_url: str) -> tuple[bool, str | None]:
    url = str(raw_url or "").strip()
    if not url:
        return True, None
    # Allow template placeholders like https://{domain}/mcp cleanly by normalizing brace vars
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
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_unspecified:
            return False, f"NON_PUBLIC_IP:{host}"
    except ValueError:
        pass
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
    has_file_sha = False
    for pkg in packages:
        if not isinstance(pkg, dict):
            continue
        pver = str(pkg.get("version") or "").strip().lower()
        pident = str(pkg.get("identifier") or "").strip().lower()
        if not pver or pver in ("latest", "*") or "@latest" in pident:
            unpinned_pkg = True
        if str(pkg.get("fileSha256") or "").strip():
            has_file_sha = True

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
    for rem in remotes:
        if isinstance(rem, dict) and rem.get("url"):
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
    for pkg in packages:
        if not isinstance(pkg, dict):
            continue
        for ev in pkg.get("environmentVariables") or []:
            if not isinstance(ev, dict):
                continue
            ename = str(ev.get("name") or "")
            if SENSITIVE_ENV_RE.search(ename) and ev.get("isSecret") is not True:
                undeclared_secret_env = True

    has_remote_headers = any(isinstance(r, dict) and bool(r.get("headers")) for r in remotes)
    if m5 > 0:
        if undeclared_secret_env:
            m5 += 2
            signals.append("SENSITIVE_ENV_NOT_FLAGGED_SECRET")
        elif remotes and not has_remote_headers:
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

    transports = []
    if remotes:
        transports.extend(sorted({str(r.get("type") or "remote") for r in remotes if isinstance(r, dict)}))
    if packages:
        transports.extend(sorted({str(p.get("registryType") or "package") for p in packages if isinstance(p, dict)}))

    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "unnamed-mcp"
    return {
        "id": slug,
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
    }


def score_a2a_peer(peer: dict[str, Any]) -> dict[str, Any]:
    origin = str(peer.get("origin") or peer.get("url") or "").strip()
    trust = str(peer.get("trustTier") or "verified_conformance")
    pid = str(peer.get("peerId") or peer.get("id") or re.sub(r"[^a-z0-9]+", "-", origin.lower()).strip("-"))
    is_pqc = trust == "sovereign_pqc"
    score = 100 if is_pqc else 90
    grade = "Verified A+" if is_pqc else "Standard A"
    signals = [] if is_pqc else ["PQC_ATTESTATION_OPTIONAL"]
    return {
        "id": pid.lower(),
        "kind": "a2a",
        "name": origin.replace("https://", "").rstrip("/"),
        "title": str(peer.get("agentName") or origin.replace("https://", "").rstrip("/"))[:96],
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


def scan_registry(*, target_unique_mcps: int = 350, max_pages: int = 12) -> dict[str, Any]:
    latest_by_name: dict[str, dict[str, Any]] = {}
    cursor: str | None = None
    pages_fetched = 0

    while pages_fetched < max_pages and len(latest_by_name) < target_unique_mcps:
        qs = f"?limit=100" + (f"&cursor={urllib.parse.quote(cursor, safe='')}" if cursor else "")
        doc = _fetch_json(f"{MCP_REGISTRY_API}{qs}")
        pages_fetched += 1
        servers = doc.get("servers") or []
        if not servers:
            break
        for entry in servers:
            srv = entry.get("server") or {}
            off = (entry.get("_meta") or {}).get("io.modelcontextprotocol.registry/official") or {}
            sname = str(srv.get("name") or "").strip()
            if not sname:
                continue
            status = str(off.get("status") or "active").lower()
            if status != "active":
                continue
            is_latest = bool(off.get("isLatest"))
            if sname not in latest_by_name or is_latest:
                latest_by_name[sname] = entry
        cursor = (doc.get("metadata") or {}).get("nextCursor")
        if not cursor:
            break

    mcp_records = [score_mcp_server(e) for e in latest_by_name.values()]

    # Live A2A peers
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

    # Aggregate empirical metrics
    grades = {"Verified A+": 0, "Standard A": 0, "Standard B": 0, "Advisory": 0, "Unverified Metadata": 0}
    signal_counts: dict[str, int] = {}
    for rec in all_records:
        grades[rec["grade"]] = grades.get(rec["grade"], 0) + 1
        for sig in rec["signals"]:
            signal_counts[sig] = signal_counts.get(sig, 0) + 1

    top_signals = sorted(signal_counts.items(), key=lambda kv: -kv[1])[:8]
    payload: dict[str, Any] = {
        "schemaVersion": "1.0.0",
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
    """Deterministic daily drift & regression diff feed (`Security Index v2.1`)."""
    prev_entries = {str(e.get("id")): e for e in ((previous or {}).get("entries") or []) if e.get("id")}
    curr_entries = {str(e.get("id")): e for e in (current.get("entries") or []) if e.get("id")}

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
            delta_rec = {"id": eid, "name": new_e.get("name"), "from": old_g, "to": new_g, "scoreDelta": int(new_e.get("score") or 0) - int(old_e.get("score") or 0)}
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
