"""Shared helpers for all experiments."""
from __future__ import annotations

import argparse
import csv
import json
import os
import statistics
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import numpy as np  # noqa: E402
import yaml  # noqa: E402

from acx.crypto.hashes import keccak256  # noqa: E402


def parse_args(desc: str, extra=None):
    ap = argparse.ArgumentParser(description=desc, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", default=os.path.join(ROOT, "config", "experiment.yaml"))
    ap.add_argument("--quick", action="store_true", help="use tiny parameters (smoke test)")
    if extra:
        extra(ap)
    return ap.parse_args()


def load_config(path: str) -> dict:
    with open(path) as f:
        cfg = yaml.safe_load(f)
    cfg["fisco"]["python_sdk"] = os.path.expanduser(cfg["fisco"]["python_sdk"])
    if not os.path.isabs(cfg["fisco"]["build_dir"]):
        cfg["fisco"]["build_dir"] = os.path.join(ROOT, cfg["fisco"]["build_dir"])
    cfg["results_dir"] = os.path.join(ROOT, cfg.get("results_dir", "results"))
    return cfg


def backend(cfg, warmup: bool = True):
    """Chain backend; by default one client per account is created up front, so that no
    experiment pays SDK client start-up inside a timed region."""
    from acx.chain.fisco import make_backend

    be = make_backend(cfg)
    if warmup:
        t0 = time.perf_counter()
        be.warmup({role: 1 for role in be.roles()})
        if be.name != "mock":
            print(f"[backend] {len(be.roles())} accounts connected in {time.perf_counter() - t0:.1f}s", flush=True)
    return be


def outdir(cfg, name: str) -> str:
    d = os.path.join(cfg["results_dir"], name)
    os.makedirs(d, exist_ok=True)
    return d


def write_csv(path: str, rows: list, quiet: bool = False):
    if not rows:
        return
    keys = list(rows[0].keys())
    for r in rows[1:]:
        for k in r:
            if k not in keys:
                keys.append(k)
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=keys)
        w.writeheader()
        w.writerows(rows)
    if not quiet:
        print(f"  -> {os.path.relpath(path, ROOT)} ({len(rows)} rows)")


def write_json(path: str, obj):
    with open(path, "w") as f:
        json.dump(obj, f, indent=2, default=str)


def mean_std(xs):
    xs = list(xs)
    if not xs:
        return 0.0, 0.0
    return statistics.fmean(xs), (statistics.stdev(xs) if len(xs) > 1 else 0.0)


def random_ids(n: int, seed: int) -> list:
    rng = np.random.default_rng(seed)
    raw = rng.integers(0, 256, size=(n, 32), dtype=np.uint8)
    return [bytes(r) for r in raw]


def raw_chunks(ids: list, groups: int) -> np.ndarray:
    """32-bit chunks used by acx.filters.positions: shape (n, 8*groups), uint64.

    chunk[8g + j] = (keccak256(x || g) >> 32j) & 0xffffffff
    """
    buf = b"".join(keccak256(x + bytes([g])) for x in ids for g in range(groups))
    words = np.frombuffer(buf, dtype=">u4").reshape(len(ids), groups, 8)[:, :, ::-1]
    return words.reshape(len(ids), 8 * groups).astype(np.uint64)


def positions_from_chunks(chunks: np.ndarray, count: int, size: int) -> np.ndarray:
    return (chunks[:, :count] % np.uint64(size)).astype(np.int64)


class Timer:
    def __enter__(self):
        self.t0 = time.perf_counter()
        return self

    def __exit__(self, *a):
        self.ms = (time.perf_counter() - self.t0) * 1000


def setup_plot():
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    plt.rcParams.update({"font.family": "serif", "font.size": 10, "axes.grid": True, "grid.alpha": 0.3,
                         "figure.dpi": 150, "savefig.bbox": "tight"})
    return plt


COLORS = {"AnonCert": "#C0392B", "CertChain": "#2E86C1", "PROCESS": "#27AE60",
          "CBF (8-bit)": "#2E86C1", "CBF (256-bit)": "#8E44AD", "BCCBF": "#C0392B", "CGBF": "#27AE60"}


def chunked(seq, n):
    for i in range(0, len(seq), n):
        yield seq[i:i + n]
