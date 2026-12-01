"""Offline Python stdio grader for @integraledger/lcp-conformance vectors."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

PHASES = ["P1", "P3", "P4", "P5", "P6", "P8"]


def run_subject(req: dict) -> dict:
    proc = subprocess.run(
        [sys.executable, "-m", "lcp_python.cli_subject"],
        input=json.dumps(req, ensure_ascii=True) + "\n",
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if proc.stderr:
        sys.stderr.write(proc.stderr)
    return json.loads(proc.stdout)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--vectors",
        default="../.tmp_conformance/package/vectors",
        help="Path to unpacked vectors directory",
    )
    parser.add_argument("--phase", default="P8", choices=PHASES)
    args = parser.parse_args()

    vectors_dir = Path(args.vectors).resolve()
    manifest = json.loads((vectors_dir / "conformance/corpus-manifest.json").read_text("utf-8"))
    up_to = PHASES.index(args.phase)

    total_pass = total_fail = total_unimpl = 0
    print(f"{'AREA':<30} {'PHASE':<6} {'PASS':>6} {'FAIL':>6} {'UNIMPL':>8}")
    print("-" * 62)

    for area in manifest["areas"]:
        if PHASES.index(area["phase"]) > up_to:
            continue
        schema = json.loads((vectors_dir / area["schema"]).read_text("utf-8")) if "schema" in area else None
        cases = json.loads((vectors_dir / area["file"]).read_text("utf-8"))["cases"]

        a_pass = a_fail = a_unimpl = 0
        for case in cases:
            req = {"class": area["class"], "input": case.get("input")}
            if schema is not None:
                req["schema"] = schema
            res = run_subject(req)

            err = res.get("error")
            if isinstance(err, str) and err.startswith("unimplemented-class:"):
                a_unimpl += 1
            elif "error" in case:
                if err == case["error"]:
                    a_pass += 1
                else:
                    a_fail += 1
            else:
                if "error" not in res and json.dumps(res.get("output"), sort_keys=False) == json.dumps(case.get("expected"), sort_keys=False):
                    a_pass += 1
                else:
                    a_fail += 1

        total_pass += a_pass
        total_fail += a_fail
        total_unimpl += a_unimpl
        print(f"{area['id']:<30} {area['phase']:<6} {a_pass:>6} {a_fail:>6} {a_unimpl:>8}")

    print("-" * 62)
    print(f"{'TOTAL':<30} {args.phase:<6} {total_pass:>6} {total_fail:>6} {total_unimpl:>8}")


if __name__ == "__main__":
    main()
