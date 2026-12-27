#!/usr/bin/env python3
"""Runs the mathematical, cryptanalytic, and statistical verification suite
for OHQC (Origami Hamming Quasi-Cyclic KEM).

Every check prints its verification report to stdout. With --record (or when
results/<check>.txt is not yet present in full mode), the deterministic output
is written to analysis/results/<check>.txt headed by the command line; in
default full mode when results/<check>.txt already exists, output parity
against the recorded reference log is verified automatically. All temporary C
and Go binaries in analysis/build/ are removed on exit so zero untracked
binaries remain in the working tree.

    python3 analysis/run.py
    python3 analysis/run.py list
    python3 analysis/run.py <check> [--quick] [--record]
    python3 analysis/run.py all [--quick] [--record]
    python3 analysis/run.py clean
"""

import argparse
import os
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
BUILD = HERE / "build"
PY = HERE / "py"
RESULTS = HERE / "results"
GOBIN = BUILD / "kat_runner"
CBIN = BUILD / "gf2_poly_check"


def cleanup_build() -> None:
    """Safely remove temporary C/Go build and bytecode artifacts under analysis/."""
    here_resolved = HERE.resolve()
    for target_dir in (BUILD, HERE / "__pycache__", PY / "__pycache__"):
        if not target_dir.exists():
            continue
        resolved = target_dir.resolve()
        assert resolved.is_absolute(), f"refusing non-absolute cleanup path: {resolved}"
        resolved.relative_to(here_resolved)
        print(f"[cleanup] removing {resolved}", flush=True)
        for cur, dirs, files in os.walk(resolved, topdown=False, followlinks=False):
            cur_p = Path(cur).resolve()
            cur_p.relative_to(here_resolved)
            for fname in files:
                fpath = cur_p / fname
                fpath.resolve().relative_to(here_resolved)
                fpath.unlink()
            for dname in dirs:
                dpath = cur_p / dname
                dpath.resolve().relative_to(here_resolved)
                dpath.rmdir()
        resolved.rmdir()


def sh(cmd, out, env=None):
    """Run cmd, echo and collect its stdout; fail on a non-zero exit."""
    cmd = [str(c) for c in cmd]
    p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, env=env)
    out.append(p.stdout)
    sys.stdout.write(p.stdout)
    sys.stdout.flush()
    if p.returncode != 0:
        sys.stderr.write(p.stderr)
        raise SystemExit(f"command failed ({p.returncode}): {' '.join(cmd)}")
    return p.stdout


def py(script, *args):
    return [sys.executable, "-B", str(PY / script), *map(str, args)]


def prepare(need_go=False, need_c=False):
    BUILD.mkdir(exist_ok=True)
    if need_go:
        tmp = BUILD / f"kat_runner.{os.getpid()}.tmp"
        has_arch_glue = (ROOT / "ohqc_amd64.go").exists() or (ROOT / "ohqc_arm64.go").exists()
        build_cmd = ["go", "build"]
        if not has_arch_glue:
            build_cmd += ["-tags", "purego"]
        build_cmd += ["-o", str(tmp), "./analysis/go"]
        subprocess.run(build_cmd, cwd=ROOT, check=True)
        os.replace(tmp, GOBIN)
    if need_c:
        subprocess.run(["make", "-s", "-C", str(HERE / "c"), f"BUILD={BUILD}"], check=True)


def c_dfr_model2(q, out):
    sh(py("dfr_model2.py", *(["--quick"] if q else [])), out)


def c_isd_bounds(q, out):
    sh(py("isd_doom_bounds.py", *(["--quick"] if q else [])), out)


def c_origami_2adic(q, out):
    sh(py("origami_bijection_2adic.py", *(["--quick"] if q else [])), out)


def c_sampler_tv(q, out):
    sh(py("sampler_tv_bound.py", *(["--quick"] if q else [])), out)


def c_poly_check(q, out):
    sh([str(CBIN), *(["--quick"] if q else [])], out)


def c_kat_summary(q, out):
    sh([str(GOBIN), *(["--quick"] if q else [])], out)


def c_origami_reduced_round(q, out):
    sh(py("origami_reduced_round.py", *(["--quick"] if q else [])), out)


CHECKS = {
    "dfr_model2": (
        c_dfr_model2,
        False,
        False,
        "Soft-Margin GMD-RS & BM-RS Certified Model-2 DFR, ML union bound & equivariance (A)",
        "25 s",
        "12 s",
    ),
    "isd_bounds": (
        c_isd_bounds,
        False,
        False,
        "OHQC-M vs FIPS 207 v5.1 classical & quantum ISD bounds (Prange, Dumer, BJMM, MAGE, KT17) (B)",
        "18 s",
        "5 s",
    ),
    "origami_2adic": (
        c_origami_2adic,
        False,
        False,
        "Klimov-Shamir single-cycle, 2-adic Hensel contraction, Delta_v2 & 512b SAC (C)",
        "25 s",
        "6 s",
    ),
    "sampler_tv": (
        c_sampler_tv,
        False,
        False,
        "320-bit Floyd rational TV distance (< 2^-296) & Knuth 0-1 Batcher sort proof (D)",
        "1 s",
        "1 s",
    ),
    "poly_check": (
        c_poly_check,
        False,
        True,
        "C99 GF(2)[X]/(X^n-1) Karatsuba/Toom-3 headroom, GF(2^8), RS & 100k Dup-RM Top-2 margins (E)",
        "1 s",
        "1 s",
    ),
    "kat_summary": (
        c_kat_summary,
        True,
        False,
        "Go cross-tier canonical KAT digests, implicit rejection & canonicality check (F)",
        "1 s",
        "1 s",
    ),
    "origami_reduced_round": (
        c_origami_reduced_round,
        False,
        False,
        "reduced-round Origami-512 SAC/BIC, RX, boomerang, integrals & 16r Tropical DP (G)",
        "18 s",
        "6 s",
    ),
}


def run_one(name: str, quick: bool, record: bool) -> None:
    fn, need_go, need_c, desc, _, _ = CHECKS[name]
    header = f"$ python3 analysis/run.py {name}{' --quick' if quick else ''}\n"
    print(f"== {name}: {desc}", flush=True)
    try:
        prepare(need_go=need_go, need_c=need_c)
        out = []
        t0 = time.time()
        fn(quick, out)
        elapsed = time.time() - t0
    finally:
        cleanup_build()

    full_text = header + "".join(out)
    RESULTS.mkdir(exist_ok=True)
    suffix = "_quick" if quick else ""
    target = RESULTS / f"{name}{suffix}.txt"

    if record or (not quick and not target.exists()):
        target.write_text(full_text, encoding="utf-8")
        print(f"== {name}: done in {elapsed:.1f} s (wrote results/{target.name})", flush=True)
    elif not quick and target.exists():
        expected = target.read_text(encoding="utf-8")
        if full_text != expected:
            raise SystemExit(
                f"output drift against results/{target.name} (re-run with --record if intentional)"
            )
        print(f"== {name}: done in {elapsed:.1f} s (verified against results/{target.name})", flush=True)
    else:
        print(f"== {name}: done in {elapsed:.1f} s", flush=True)


def main() -> None:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument(
        "check",
        nargs="?",
        default="all",
        help="'list', 'all', 'clean', or a single check name (default: 'all')",
    )
    ap.add_argument(
        "--quick",
        action="store_true",
        help="reduced sample counts / search grids for rapid verification",
    )
    ap.add_argument(
        "--record",
        action="store_true",
        help="write analysis/results/<check>.txt (or <check>_quick.txt with --quick)",
    )
    a = ap.parse_args()

    try:
        if a.check == "list":
            for k, (_, _, _, d, full, quick_t) in CHECKS.items():
                print(f"{k:22s} {d}  [full: {full}; --quick: {quick_t}]")
        elif a.check == "clean":
            cleanup_build()
        elif a.check == "all":
            failed = []
            for k in CHECKS:
                try:
                    run_one(k, a.quick, a.record)
                except (SystemExit, subprocess.CalledProcessError) as e:
                    print(f"== {k}: FAILED ({e})", flush=True)
                    failed.append(k)
            if failed:
                raise SystemExit(f"failed checks: {', '.join(failed)}")
        elif a.check in CHECKS:
            run_one(a.check, a.quick, a.record)
        else:
            raise SystemExit(f"unknown check {a.check!r}; see 'list'")
    finally:
        cleanup_build()


if __name__ == "__main__":
    main()
