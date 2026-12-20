"""SHA-256 artifact bundling, integrity verification, compatibility checks, and diffing."""

from __future__ import annotations

import hashlib
import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import SCHEMA_VERSION

ALIASES = {"pynq-z2": "xc7z020", "arty-a7-35t": "xc7a35t", "arty-a7-100t": "xc7a100t"}


def resolve_target(name: str) -> str:
    k = name.strip().lower()
    return ALIASES.get(k, k)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _git_info(cwd: Path) -> dict[str, Any]:
    info: dict[str, Any] = {"commit": None, "dirty": None}
    try:
        commit = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=str(cwd), capture_output=True, text=True, timeout=3)
        if commit.returncode == 0:
            info["commit"] = commit.stdout.strip()
        dirty = subprocess.run(["git", "status", "--porcelain"], cwd=str(cwd), capture_output=True, text=True, timeout=3)
        if dirty.returncode == 0:
            info["dirty"] = bool(dirty.stdout.strip())
    except (OSError, subprocess.SubprocessError):
        pass
    return info


def pack_manifest(config_path: Path, out_path: Path, *, target: str = "xc7z020") -> dict[str, Any]:
    if not config_path.exists():
        raise ValueError(f"Pack config not found: {config_path}")
    raw = json.loads(config_path.read_text(encoding="utf-8"))
    base_dir = config_path.parent
    canon = resolve_target(str(raw.get("target", target)))
    name = str(raw.get("name", config_path.stem))
    version = str(raw.get("version", "0.1.0"))
    clocks = dict(raw.get("clocks_mhz", {}))
    tools = dict(raw.get("tool_versions", {}))

    artifacts_in = raw.get("artifacts", [])
    if not isinstance(artifacts_in, list) or not artifacts_in:
        raise ValueError("Pack config must include non-empty 'artifacts' list")

    entries: list[dict[str, Any]] = []
    findings: list[dict[str, str]] = []
    csr_fingerprint: str | None = None

    for item in artifacts_in:
        role = str(item["role"])
        rel = str(item["path"])
        fp = (base_dir / rel).resolve()
        if not fp.exists():
            raise ValueError(f"Artifact file missing for role {role!r}: {fp}")
        digest = sha256_file(fp)
        size = fp.stat().st_size
        entry = {
            "role": role,
            "path": rel,
            "stem": fp.stem,
            "suffix": fp.suffix.lower(),
            "size_bytes": size,
            "sha256": digest,
        }
        entries.append(entry)
        if role == "csr":
            csr_fingerprint = digest

    # Compatibility checks at pack time
    compat = _check_compatibility(entries, target=canon, expected_part=str(raw.get("part", "")))
    findings.extend(compat)

    manifest: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "tool": "bit-manifest",
        "command": "pack",
        "status": "fail" if any(f["severity"] == "ERROR" for f in findings) else ("warn" if any(f["severity"] == "WARNING" for f in findings) else "pass"),
        "target": canon,
        "inputs": {"config": config_path.as_posix(), "name": name, "version": version},
        "metrics": {
            "artifact_count": len(entries),
            "total_bytes": sum(e["size_bytes"] for e in entries),
            "csr_fingerprint": csr_fingerprint,
            "compatible": not any(f["severity"] == "ERROR" for f in findings),
            "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "clocks_mhz": clocks,
            "tool_versions": tools,
            "git": _git_info(base_dir),
            "part": str(raw.get("part", canon)),
            "entries": entries,
        },
        "findings": findings,
        "artifacts": [out_path.as_posix()],
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


def _check_compatibility(entries: list[dict[str, Any]], *, target: str, expected_part: str = "") -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    by_role = {e["role"]: e for e in entries}
    if "bitstream" in by_role and "hwh" in by_role:
        if by_role["bitstream"]["stem"] != by_role["hwh"]["stem"]:
            findings.append(
                {
                    "severity": "ERROR",
                    "code": "BM_STEM_MISMATCH",
                    "message": f"Bitstream stem '{by_role['bitstream']['stem']}' != HWH stem '{by_role['hwh']['stem']}' (PYNQ Overlay requires matching names).",
                    "location": "bitstream/hwh",
                }
            )
    if expected_part and target not in expected_part.lower():
        findings.append(
            {
                "severity": "WARNING",
                "code": "BM_PART_MISMATCH",
                "message": f"Declared part '{expected_part}' does not match target '{target}'.",
                "location": "part",
            }
        )
    return findings


def verify_manifest(
    manifest_path: Path,
    *,
    root_dir: Path | None = None,
    check_compatibility: bool = True,
) -> dict[str, Any]:
    if not manifest_path.exists():
        raise ValueError(f"Manifest not found: {manifest_path}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    base = (root_dir or manifest_path.parent).resolve()
    entries = manifest.get("metrics", {}).get("entries", [])
    findings: list[dict[str, str]] = []
    ok_count = 0
    bad_count = 0

    for e in entries:
        fp = (base / e["path"]).resolve()
        if not fp.exists():
            bad_count += 1
            findings.append({"severity": "ERROR", "code": "BM_MISSING", "message": f"Missing artifact ({e['role']}): {e['path']}", "location": e["path"]})
            continue
        actual = sha256_file(fp)
        if actual != e["sha256"]:
            bad_count += 1
            findings.append({"severity": "ERROR", "code": "BM_HASH_MISMATCH", "message": f"SHA-256 mismatch for {e['path']}: expected {e['sha256'][:12]}..., got {actual[:12]}...", "location": e["path"]})
        else:
            ok_count += 1

    if check_compatibility:
        findings.extend(
            _check_compatibility(
                entries,
                target=str(manifest.get("target", "")),
                expected_part=str(manifest.get("metrics", {}).get("part", "")),
            )
        )

    has_err = any(f["severity"] == "ERROR" for f in findings)
    has_warn = any(f["severity"] == "WARNING" for f in findings)
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": "bit-manifest",
        "command": "verify",
        "status": "fail" if has_err else ("warn" if has_warn else "pass"),
        "target": str(manifest.get("target", "xc7z020")),
        "inputs": {"manifest": manifest_path.as_posix(), "root": base.as_posix(), "check_compatibility": check_compatibility},
        "metrics": {"verified_ok": ok_count, "failed_count": bad_count, "total_entries": len(entries), "integrity_ok": bad_count == 0},
        "findings": findings,
        "artifacts": [],
    }


def diff_manifests(base_path: Path, cand_path: Path) -> dict[str, Any]:
    bm = json.loads(base_path.read_text(encoding="utf-8"))
    cm = json.loads(cand_path.read_text(encoding="utf-8"))
    b_map = {e["role"]: e for e in bm.get("metrics", {}).get("entries", [])}
    c_map = {e["role"]: e for e in cm.get("metrics", {}).get("entries", [])}
    findings: list[dict[str, str]] = []
    changes: list[dict[str, Any]] = []

    if bm.get("target") != cm.get("target"):
        changes.append({"kind": "target_changed", "from": bm.get("target"), "to": cm.get("target"), "breaking": True})
        findings.append({"severity": "ERROR", "code": "BM_DIFF_TARGET", "message": f"Target changed: {bm.get('target')} -> {cm.get('target')}", "location": "target"})

    for role in sorted(set(b_map) | set(c_map)):
        if role not in c_map:
            changes.append({"kind": "removed", "role": role, "breaking": True})
            findings.append({"severity": "ERROR", "code": "BM_DIFF_REMOVED", "message": f"Artifact role '{role}' removed.", "location": role})
        elif role not in b_map:
            changes.append({"kind": "added", "role": role, "breaking": False})
            findings.append({"severity": "INFO", "code": "BM_DIFF_ADDED", "message": f"Artifact role '{role}' added.", "location": role})
        elif b_map[role]["sha256"] != c_map[role]["sha256"]:
            changes.append({"kind": "hash_changed", "role": role, "breaking": True})
            findings.append({"severity": "WARNING", "code": "BM_DIFF_MODIFIED", "message": f"Artifact '{role}' SHA-256 changed.", "location": role})

    breaking = any(c["breaking"] for c in changes)
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": "bit-manifest",
        "command": "diff",
        "status": "fail" if any(f["severity"] == "ERROR" for f in findings) else ("warn" if changes else "pass"),
        "target": str(cm.get("target", "xc7z020")),
        "inputs": {"baseline": base_path.as_posix(), "candidate": cand_path.as_posix()},
        "metrics": {"change_count": len(changes), "breaking": breaking, "changes": changes},
        "findings": findings,
        "artifacts": [],
    }
