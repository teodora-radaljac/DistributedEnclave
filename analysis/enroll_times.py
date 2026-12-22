#!/usr/bin/env python3
"""Per-worker enrollment timing from one campaign's logs.

Joins three sources by worker IP:

  verifier log   ENROLL / ENROLL_REJECT lines from fort/server: the
                 server-side phases (TLS handshake, authenticator, evidence
                 verification, CSR, signing) and the wall-clock time the
                 certificates were sent (done_unix).
  worker logs    FORT_ENROLL line from the worker's fort-client: the
                 worker-side phases (TCP, TLS, authenticator including the
                 SEV-SNP report fetch, issue round trip), and FORT_MILESTONE
                 lines from ray_init.sh / net_baseline.sh: guest uptime when
                 the certificates were ready and when Ray joined.
  --launch-unix  wall-clock time the workers were launched, so
                 launch_to_admit_s covers QEMU start, guest memory
                 preallocation and validation, firmware, kernel boot and
                 enrollment.

Writes one row per worker (--csv) and prints a median / max summary.

Usage:
  enroll_times.py --verifier-log verifier-sev-tls.log \\
                  --worker-logs worker-logs/worker-{1..14}.log \\
                  [--launch-unix 1797889106.98] [--platform sev] [--tls tls] \\
                  [--csv results-scaling/enroll-sev-tls-....csv]
"""

import argparse
import csv
import re
import statistics
import sys

# key=value tokens; values may be "quoted" (the server quotes err=).
_KV = re.compile(r'(\w+)=("(?:[^"\\]|\\.)*"|\S+)')
_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_SERVER = re.compile(r"\b(ENROLL|ENROLL_REJECT) (worker=.*)$")
_CLIENT = re.compile(r"\bFORT_ENROLL (worker=.*)$")
_MILESTONE = re.compile(r"\bFORT_MILESTONE (\w+) uptime_s=([0-9.]+)")

SERVER_PHASES = ("tls", "ea", "verify", "csr", "issue", "send", "total")
CLIENT_PHASES = ("tcp", "tls", "ea", "evidence", "issue", "total")
MILESTONES = ("certs_ready", "ray_joined", "net_baseline_ready")

FIELDS = (
    ["platform", "tls", "worker", "log"]
    + [f"client_{p}_ms" for p in CLIENT_PHASES]
    + ["attempts", "uptime_start_s", "uptime_done_s"]
    + [f"{m}_s" for m in MILESTONES]
    + [f"server_{p}_ms" for p in SERVER_PHASES]
    + ["rejects", "launch_to_admit_s"]
)


def _kv(text):
    out = {}
    for k, v in _KV.findall(text):
        if v.startswith('"'):
            v = v[1:-1]
        out[k] = v
    return out


def _clean(line):
    return _ANSI.sub("", line).replace("\r", "")


def parse_verifier(path):
    """worker IP -> {"ok": last ENROLL fields or None, "rejects": n}."""
    out = {}
    with open(path, errors="replace") as f:
        for line in f:
            m = _SERVER.search(_clean(line))
            if not m:
                continue
            kv = _kv(m.group(2))
            rec = out.setdefault(kv.get("worker", "?"), {"ok": None, "rejects": 0})
            if m.group(1) == "ENROLL":
                rec["ok"] = kv
            else:
                rec["rejects"] += 1
    return out


def parse_worker(path):
    """(FORT_ENROLL fields or None, {milestone: uptime}) for one console log."""
    enroll, milestones = None, {}
    with open(path, errors="replace") as f:
        for line in f:
            line = _clean(line)
            m = _CLIENT.search(line)
            if m:
                enroll = _kv(m.group(1))
                continue
            for name, up in _MILESTONE.findall(line):
                milestones[name] = up
    return enroll, milestones


def build_rows(verifier_log, worker_logs, launch_unix=None, platform="", tls=""):
    server = parse_verifier(verifier_log)
    rows, seen = [], set()
    for path in worker_logs:
        try:
            enroll, milestones = parse_worker(path)
        except OSError as e:
            print(f"warning: {path}: {e}", file=sys.stderr)
            continue
        ip = enroll.get("worker", "") if enroll else ""
        row = {"platform": platform, "tls": tls, "worker": ip, "log": path}
        if enroll:
            for p in CLIENT_PHASES:
                row[f"client_{p}_ms"] = enroll.get(f"{p}_ms", "")
            for k in ("attempts", "uptime_start_s", "uptime_done_s"):
                row[k] = enroll.get(k, "")
        for m in MILESTONES:
            row[f"{m}_s"] = milestones.get(m, "")
        rec = server.get(ip) if ip else None
        if rec:
            seen.add(ip)
            row["rejects"] = rec["rejects"]
            ok = rec["ok"]
            if ok:
                for p in SERVER_PHASES:
                    row[f"server_{p}_ms"] = ok.get(f"{p}_ms", "")
                if launch_unix is not None and ok.get("done_unix"):
                    row["launch_to_admit_s"] = f"{float(ok['done_unix']) - launch_unix:.3f}"
        rows.append(row)
    # Workers the verifier saw but whose console log is missing or lacks a
    # FORT_ENROLL line (e.g. an old client image).
    for ip, rec in sorted(server.items()):
        if ip in seen:
            continue
        row = {"platform": platform, "tls": tls, "worker": ip, "log": "", "rejects": rec["rejects"]}
        if rec["ok"]:
            for p in SERVER_PHASES:
                row[f"server_{p}_ms"] = rec["ok"].get(f"{p}_ms", "")
            if launch_unix is not None and rec["ok"].get("done_unix"):
                row["launch_to_admit_s"] = f"{float(rec['ok']['done_unix']) - launch_unix:.3f}"
        rows.append(row)
    return rows


def summarize(rows, out=sys.stdout):
    cols = ["client_tls_ms", "client_ea_ms", "client_evidence_ms", "client_issue_ms",
            "client_total_ms", "server_verify_ms", "server_total_ms",
            "certs_ready_s", "ray_joined_s", "launch_to_admit_s"]
    admitted = sum(1 for r in rows if r.get("server_total_ms"))
    print(f"Enrollment: {len(rows)} worker(s), {admitted} admitted, "
          f"{sum(int(r.get('rejects') or 0) for r in rows)} rejected attempt(s)", file=out)
    print(f"  {'':22s} {'n':>3s} {'median':>10s} {'max':>10s}", file=out)
    for c in cols:
        vals = [float(r[c]) for r in rows if r.get(c) not in (None, "")]
        if vals:
            print(f"  {c:22s} {len(vals):3d} {statistics.median(vals):10.3f} {max(vals):10.3f}", file=out)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--verifier-log", required=True)
    ap.add_argument("--worker-logs", nargs="+", required=True)
    ap.add_argument("--launch-unix", type=float)
    ap.add_argument("--platform", default="")
    ap.add_argument("--tls", default="")
    ap.add_argument("--csv")
    args = ap.parse_args(argv)

    rows = build_rows(args.verifier_log, args.worker_logs, args.launch_unix, args.platform, args.tls)
    if args.csv:
        with open(args.csv, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=FIELDS)
            w.writeheader()
            w.writerows(rows)
    summarize(rows)
    return 0


if __name__ == "__main__":
    sys.exit(main())
