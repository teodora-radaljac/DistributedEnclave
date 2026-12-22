#!/bin/bash
# run-scaling.sh — one Ray scaling campaign: N=1..WORKERS, RUNS outer runs each.
#
# Platform and Ray channel encryption are independent, so the four
# combinations form the 2x2 ablation:
#
#   plain notls   plain VM, plaintext Ray gRPC          (baseline)
#   plain tls     plain VM, Ray TLS                     (TLS cost alone)
#   sev   notls   SEV-SNP CVM, plaintext Ray gRPC       (SEV-SNP cost alone)
#   sev   tls     SEV-SNP CVM, Ray TLS                  (full protection)
#
# Every configuration runs the same aTLS enrollment before workers join (real
# SEV-SNP evidence on sev, dummy evidence on plain), and enrollment is outside
# all workload timers, so the Ray channel is the only thing TLS changes.
#
# Boots all VMs once, runs all workloads for every N in 1..WORKERS, then tears
# everything down. No VM restarts between scaling points.
#
# Usage: ./run-scaling.sh PLATFORM TLS [WORKERS [RUNS [START_N [cg-only [CG_CLASSES]]]]]
#   PLATFORM   – sev | plain
#   TLS        – tls | notls
#   WORKERS    – total VMs to boot and max N (default: 14)
#   RUNS       – outer runs per scaling point (default: 10)
#   START_N    – first N to run (default: 1; use to resume a partial run)
#   cg-only    – pass literal "cg-only" to run only CG
#   CG_CLASSES – comma-separated classes e.g. "B,C"
#
# Env:
#   WORKLOADS      – optional subset, e.g. WORKLOADS=DGEMM,XFER
#   FORT_OVMF_PATH – required for sev (path to the AMD SEV OVMF binary)
#   FORT_EXPECTED_MEASUREMENT – passed through to the verifier (sev); note the
#                    measurement differs between tls and notls because ray_tls
#                    is on the measured kernel command line
#   FORT_NETEM_DELAY / FORT_NETEM_RATE / FORT_NETEM_JITTER
#                  – emulate a network on the worker taps (vmbuild/launch/netem.sh);
#                    the settings are recorded in the CSV's netem column
#
# Prerequisites:
#   1. Bridge/tap interfaces:  sudo ./vmbuild/launch/setup-bridge.sh WORKERS
#   2. sudo pre-authenticated: sudo -v
#   3. Server binary built:    cd fort/server && go build -o server .
#
# Output:
#   results-scaling/scaling-PLATFORM-TLS-YYYYMMDD-HHMMSS[-netem-TAG].csv
#   results-scaling/enroll-PLATFORM-TLS-YYYYMMDD-HHMMSS[-netem-TAG].csv
#                     per-worker enrollment timing (analysis/enroll_times.py)
#   verifier-PLATFORM-TLS.log

set -euo pipefail

usage() {
    echo "Usage: $0 sev|plain tls|notls [WORKERS [RUNS [START_N [cg-only [CG_CLASSES]]]]]" >&2
    exit 1
}

PLATFORM="${1:-}"
TLS="${2:-}"
case "$PLATFORM" in sev|plain) ;; *) echo "error: PLATFORM must be sev or plain" >&2; usage ;; esac
case "$TLS" in tls|notls) ;; *) echo "error: TLS must be tls or notls" >&2; usage ;; esac
shift 2

WORKERS="${1:-14}"
RUNS="${2:-10}"
START_N="${3:-1}"
CG_ONLY="${4:-}"
CG_CLASSES="${5:-}"
SCALING="$(seq "$START_N" "$WORKERS" | paste -sd,)"
OUTDIR="results-scaling"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
CERT_DIR="$SCRIPT_DIR/fort/server"
SERVER_BIN="$CERT_DIR/server"
CONFIG="${PLATFORM}-${TLS}"
VERIFIER_LOG="$SCRIPT_DIR/verifier-${CONFIG}.log"

NETEM_SH="$SCRIPT_DIR/vmbuild/launch/netem.sh"
NETEM_TAG="$("$NETEM_SH" tag)"   # empty: no shaping; also validates the settings

if [[ "$PLATFORM" == sev ]]; then
    : "${FORT_OVMF_PATH:?FORT_OVMF_PATH must be set for sev (path to AMD SEV OVMF binary)}"
    LAUNCHER="$SCRIPT_DIR/vmbuild/launch/launch-fort-workers-sev.sh"
    WORKER_LOG_PREFIX="worker-logs/worker-"
    # Real SEV-SNP evidence; AMD chain verified.  No measurement pin unless
    # FORT_EXPECTED_MEASUREMENT is set in the environment.
    VERIFIER_ENV=()
    PLATFORM_LABEL="SEV-SNP"
else
    LAUNCHER="$SCRIPT_DIR/vmbuild/launch/launch-fort-workers-nosnp.sh"
    WORKER_LOG_PREFIX="worker-logs/worker-nosnp-"
    # Plain VMs have no SEV-SNP device and send dummy evidence.
    VERIFIER_ENV=(FORT_ALLOW_DUMMY=true FORT_SKIP_SNP_VERIFY=true)
    PLATFORM_LABEL="plain-VM"
fi
if [[ "$TLS" == tls ]]; then
    export FORT_RAY_TLS=1
    TLS_LABEL="Ray TLS"
else
    export FORT_RAY_TLS=0
    TLS_LABEL="plaintext Ray"
fi

mkdir -p "$OUTDIR"

echo "Fort Ray scaling study — $PLATFORM_LABEL, $TLS_LABEL${NETEM_TAG:+, netem $NETEM_TAG}"
echo "  Workers: $WORKERS   Scaling: N=$START_N..$WORKERS   Runs per point: $RUNS"
echo "  Output:  $OUTDIR/"
echo ""

if [[ ! -x "$SERVER_BIN" ]]; then
    echo "ERROR: server binary not found at $SERVER_BIN" >&2
    echo "       Build it:  cd fort/server && go build -o server ." >&2
    exit 1
fi

RAY_HEAD_IP="${RAY_HEAD_IP:-$(hostname -I | awk '{print $1}')}"
SERVER_PID=""
LAUNCHER_PID=""
NETEM_APPLIED=""

cleanup() {
    echo ""
    echo "Shutting down..."
    if [[ -n "$LAUNCHER_PID" ]]; then
        kill "$LAUNCHER_PID" 2>/dev/null || true
        wait "$LAUNCHER_PID" 2>/dev/null || true
    fi
    sudo pkill -f qemu-system-x86_64 2>/dev/null || true
    ray stop --force >/dev/null 2>&1 || true
    if [[ -n "$NETEM_APPLIED" ]]; then
        sudo "$NETEM_SH" clear "$WORKERS" || true
    fi
    if [[ -n "$SERVER_PID" ]] && kill -0 "$SERVER_PID" 2>/dev/null; then
        kill "$SERVER_PID" 2>/dev/null || true
        wait "$SERVER_PID" 2>/dev/null || true
    fi
}
trap cleanup EXIT INT TERM

rm -f "$CERT_DIR/ca.crt" "$CERT_DIR/head.crt" "$CERT_DIR/head.key"

# Shape the taps before anything boots, so enrollment and Ray see the same
# network.  sudo resets the environment, so the settings are passed with env.
if [[ -n "$NETEM_TAG" ]]; then
    NETEM_APPLIED=1
    sudo env FORT_NETEM_DELAY="${FORT_NETEM_DELAY:-}" FORT_NETEM_JITTER="${FORT_NETEM_JITTER:-}" \
        FORT_NETEM_RATE="${FORT_NETEM_RATE:-}" FORT_NETEM_LIMIT="${FORT_NETEM_LIMIT:-100000}" \
        "$NETEM_SH" apply "$WORKERS"
fi

echo "Starting verifier server (log → $(basename "$VERIFIER_LOG"))..."
(cd "$CERT_DIR" && exec env \
    RAY_HEAD_IP="$RAY_HEAD_IP" \
    ${VERIFIER_ENV[@]+"${VERIFIER_ENV[@]}"} \
    ./server) > "$VERIFIER_LOG" 2>&1 &
SERVER_PID=$!

for i in $(seq 1 20); do
    [[ -f "$CERT_DIR/ca.crt" ]] && break
    sleep 0.5
done
if [[ ! -f "$CERT_DIR/ca.crt" ]]; then
    echo "ERROR: verifier did not start within 10 s — check $VERIFIER_LOG" >&2
    exit 1
fi
echo "  Verifier ready ✓"

# The head, the benchmark driver and every worker must agree on RAY_USE_TLS:
# a node whose setting differs cannot join the cluster.
if [[ "$TLS" == tls ]]; then
    export RAY_USE_TLS=1
    export RAY_TLS_SERVER_CERT="$CERT_DIR/head.crt"
    export RAY_TLS_SERVER_KEY="$CERT_DIR/head.key"
    export RAY_TLS_CA_CERT="$CERT_DIR/ca.crt"
else
    export RAY_USE_TLS=0
    unset RAY_TLS_SERVER_CERT RAY_TLS_SERVER_KEY RAY_TLS_CA_CERT
fi

echo "Starting Ray head (--num-cpus=0, RAY_USE_TLS=$RAY_USE_TLS)..."
ray stop --force >/dev/null 2>&1 || true
ray start --head --port=6379 --num-cpus=0 \
    --node-ip-address="$RAY_HEAD_IP" \
    --disable-usage-stats >/dev/null 2>&1
sleep 2
echo "  Ray head ready ✓"
echo ""

echo "Launching $WORKERS $PLATFORM_LABEL worker(s) (ray_tls=$FORT_RAY_TLS)..."
# Old console logs are removed so enroll_times.py reads this campaign's only.
for i in $(seq 1 "$WORKERS"); do rm -f "${WORKER_LOG_PREFIX}${i}.log"; done
LAUNCH_UNIX="$(date +%s.%N)"
"$LAUNCHER" "$WORKERS" &
LAUNCHER_PID=$!
echo "  Monitor: tail -f ${WORKER_LOG_PREFIX}*.log"
echo ""

TIMESTAMP=$(date +%Y%m%d-%H%M%S)
SUFFIX="${TIMESTAMP}${NETEM_TAG:+-netem-${NETEM_TAG}}"
CSV="$OUTDIR/scaling-${CONFIG}-${SUFFIX}.csv"
ENROLL_CSV="$OUTDIR/enroll-${CONFIG}-${SUFFIX}.csv"

echo "Starting scaling benchmark  (N=$START_N..$WORKERS × $RUNS runs)"
echo ""

python "$SCRIPT_DIR/analysis/bench_ray.py" \
    --scaling  "$SCALING" \
    --runs     "$RUNS" \
    --timeout  600 \
    --csv      "$CSV" \
    --platform "$PLATFORM" \
    --tls      "$TLS" \
    ${NETEM_TAG:+--netem "$NETEM_TAG"} \
    ${WORKLOADS:+--workloads "$WORKLOADS"} \
    ${CG_ONLY:+--cg-only} \
    ${CG_CLASSES:+--cg-classes "$CG_CLASSES"}

# Enrollment timing: every worker enrolled once at boot, before the first N.
echo ""
WORKER_LOG_FILES=()
for i in $(seq 1 "$WORKERS"); do WORKER_LOG_FILES+=("${WORKER_LOG_PREFIX}${i}.log"); done
python "$SCRIPT_DIR/analysis/enroll_times.py" \
    --verifier-log "$VERIFIER_LOG" --worker-logs "${WORKER_LOG_FILES[@]}" \
    --launch-unix "$LAUNCH_UNIX" --platform "$PLATFORM" --tls "$TLS" \
    --csv "$ENROLL_CSV" || echo "warning: enrollment timing not extracted" >&2

echo ""
echo "═══ Scaling study complete ══════════════════════════"
echo "  CSV:    $CSV"
printf "  Rows:   %d\n" "$(tail -n +2 "$CSV" | wc -l)"
echo "  Enroll: $ENROLL_CSV"
