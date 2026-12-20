"""CLI for bit-manifest."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Sequence

from .manifest import diff_manifests, pack_manifest, verify_manifest

VALID_FORMATS = ("text", "json", "md")


def _render(payload: dict[str, Any], fmt: str) -> str:
    if fmt == "json":
        return json.dumps(payload, indent=2)
    cmd = payload["command"]
    m = payload["metrics"]
    if fmt == "md":
        lines = [f"# bit-manifest {cmd} — `{payload['status'].upper()}`", ""]
        if cmd == "pack":
            lines.append(f"- Packed **{m['artifact_count']}** artifacts ({m['total_bytes']} bytes) · target `{payload['target']}`")
        elif cmd == "verify":
            lines.append(f"- Verified **{m['verified_ok']} / {m['total_entries']}** artifacts · integrity=`{m['integrity_ok']}`")
        else:
            lines.append(f"- Changes: **{m['change_count']}** · breaking=`{m['breaking']}`")
        for f in payload.get("findings", []):
            lines.append(f"- **[{f['severity']}]** `{f['code']}`: {f['message']}")
        return "\n".join(lines)

    if cmd == "pack":
        lines = [f"bit-manifest pack [{payload['target']}] - Status: {payload['status'].upper()} | Artifacts: {m['artifact_count']} ({m['total_bytes']} B)"]
    elif cmd == "verify":
        lines = [f"bit-manifest verify [{payload['target']}] - Status: {payload['status'].upper()} | OK: {m['verified_ok']}/{m['total_entries']}"]
    else:
        lines = [f"bit-manifest diff - Status: {payload['status'].upper()} | Changes: {m['change_count']} | Breaking: {m['breaking']}"]
    for f in payload.get("findings", []):
        lines.append(f"  [{f['severity']}] {f['code']}: {f['message']}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="bit-manifest", description="FPGA bitstream/HWH/CSR/driver SHA-256 manifest bundler & verifier.")
    sub = p.add_subparsers(dest="command", required=True)

    pp = sub.add_parser("pack", help="Bundle deployment artifacts into a SHA-256 manifest")
    pp.add_argument("config", type=Path)
    pp.add_argument("--out", type=Path, required=True)
    pp.add_argument("--target", default="xc7z020")
    pp.add_argument("--format", dest="fmt", choices=VALID_FORMATS, default="text")

    pv = sub.add_parser("verify", help="Verify SHA-256 integrity and compatibility of a manifest")
    pv.add_argument("manifest", type=Path)
    pv.add_argument("--root", type=Path, default=None)
    pv.add_argument("--check-compatibility", action="store_true", default=True)
    pv.add_argument("--format", dest="fmt", choices=VALID_FORMATS, default="text")
    pv.add_argument("--strict", action="store_true")

    pd = sub.add_parser("diff", help="Diff two release manifests")
    pd.add_argument("baseline", type=Path)
    pd.add_argument("candidate", type=Path)
    pd.add_argument("--format", dest="fmt", choices=VALID_FORMATS, default="text")
    pd.add_argument("--strict", action="store_true")
    return p


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "pack":
            res = pack_manifest(args.config, args.out, target=args.target)
            print(_render(res, args.fmt))
            return 0
        if args.command == "verify":
            res = verify_manifest(args.manifest, root_dir=args.root, check_compatibility=args.check_compatibility)
            print(_render(res, args.fmt))
            return 2 if (args.strict and res["status"] == "fail") else 0
        if args.command == "diff":
            res = diff_manifests(args.baseline, args.candidate)
            print(_render(res, args.fmt))
            return 2 if (args.strict and res["metrics"]["breaking"]) else 0
    except (ValueError, KeyError, json.JSONDecodeError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0
