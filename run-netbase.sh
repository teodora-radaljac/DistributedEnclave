#!/bin/bash
# run-netbase.sh — raw network baseline under the Ray XFER numbers.
#
# Boots WORKERS VMs that enroll exactly as for Ray, then serve iperf3 and
# netbench instead of starting Ray (net_baseline=1 on the kernel command
# line).  From the host it measures, at N = 1,2,4,8 concurrent workers and in
# both directions (NET_IN = host to workers, NET_OUT = workers to host):
#
#   netbench  plain TCP and TLS 1.3 (with the Ray-issued certificates), at
#             the XFER sizes 8 B / 32 / 128 / 288 MiB over long-lived
#             connections — directly comparable with XFER_IN / XFER_OUT
#   iperf3    plain TCP bulk throughput, the standard reference
#
# Per platform the ablation then reads
#   iperf3 / netbench notls      link + virtio (+ SEV-SNP bounce buffers)
#   netbench tls - notls         channel encryption
#   XFER notls - netbench notls  Ray serialization, copies and RPC
#   XFER tls - XFER notls        TLS inside Ray
#
# Usage: ./run-netbase.sh sev|plain [WORKERS [RUNS]]
#   WORKERS – VMs to boot (default: 8, the largest XFER N)
#   RUNS    – measured netbench rounds per point (default: 10)
#
# Env:
#   FORT_OVMF_PATH    – required for sev
#   NETBASE_NS        – worker counts (default: 1,2,4,8)
#   NETBASE_SIZES     – netbench sizes (default: 8B,32MiB,128MiB,288MiB)
#   IPERF_SECONDS     – length of one iperf3 run (default: 10)
#   IPERF_RUNS        – iperf3 runs per (N, direction) (default: 3)
#   FORT_NETEM_DELAY / FORT_NETEM_RATE / FORT_NETEM_JITTER – as run-scaling.sh
#   FORT_EXTRA_APPEND – extra kernel parameters, e.g. swiotlb=131072 to test
#                       the bounce-buffer hypothesis (changes the measurement)
#
# Prerequisites:
#   sudo ./vmbuild/launch/setup-bridge.sh WORKERS
#   sudo -v
#   cd fort/server   && go build -o server .
#   cd fort/netbench && go build -o netbench .
#   iperf3 on the host (e.g. apt install iperf3)
#   a worker image built with BR2_PACKAGE_IPERF3 and BR2_PACKAGE_FORT_NETBENCH
#
# Output (results-netbase/):
#   netbench-PLATFORM-TS[-netem-TAG].csv   one row per measured round
#   iperf3-PLATFORM-TS[-netem-TAG].csv     one row per iperf3 run
#   swiotlb-PLATFORM-TS[-netem-TAG].txt    each worker's bounce-buffer setup
#   enroll-PLATFORM-TS[-netem-TAG].csv     per-worker enrollment timing

set -euo pipefail

usage() {
    echo "Usage: $0 sev|plain [WORKERS [RUNS]]" >&2
    exit 1
}

PLATFORM="${1:-}"
case "$PLATFORM" in sev|plain) ;; *) usage ;; esac
WORKERS="${2:-8}"
RUNS="${3:-10}"
NS="${NETBASE_NS:-1,2,4,8}"
SIZES="${NETBASE_SIZES:-8B,32MiB,128MiB,288MiB}"
IPERF_SECONDS="${IPERF_SECONDS:-10}"
IPERF_RUNS="${IPERF_RUNS:-3}"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
CERT_DIR="$SCRIPT_DIR/fort/server"
SERVER_BIN="$CERT_DIR/server"
NETBENCH_BIN="$SCRIPT_DIR/fort/netbench/netbench"
NETEM_SH="$SCRIPT_DIR/vmbuild/launch/netem.sh"
NETEM_TAG="$("$NETEM_SH" tag)"
OUTDIR="$SCRIPT_DIR/results-netbase"
VERIFIER_LOG="$SCRIPT_DIR/verifier-netbase-${PLATFORM}.log"

if [[ "$PLATFORM" == sev ]]; then
    : "${FORT_OVMF_PATH:?FORT_OVMF_PATH must be set for sev (path to AMD SEV OVMF binary)}"
    LAUNCHER="$SCRIPT_DIR/vmbuild/launch/launch-fort-workers-sev.sh"
    WORKER_LOG_PREFIX="$SCRIPT_DIR/worker-logs/worker-"
    VERIFIER_ENV=()
else
    LAUNCHER="$SCRIPT_DIR/vmbuild/launch/launch-fort-workers-nosnp.sh"
    WORKER_LOG_PREFIX="$SCRIPT_DIR/worker-logs/worker-nosnp-"
    VERIFIER_ENV=(FORT_ALLOW_DUMMY=true FORT_SKIP_SNP_VERIFY=true)
fi

for bin in "$SERVER_BIN" "$NETBENCH_BIN"; do
    if [[ ! -x "$bin" ]]; then
        echo "ERROR: $bin not found — build it: cd $(dirname "$bin") && go build -o $(basename "$bin") ." >&2
        exit 1
    fi
done
command -v iperf3 >/dev/null || { echo "ERROR: iperf3 not installed on the host" >&2; exit 1; }

# Largest N must not exceed the VMs booted.
MAX_N=0
IFS=',' read -r -a NS_LIST <<< "$NS"
for n in "${NS_LIST[@]}"; do
    if (( n > MAX_N )); then MAX_N=$n; fi
done
if (( MAX_N > WORKERS )); then
    echo "ERROR: NETBASE_NS goes up to $MAX_N but only $WORKERS workers are booted" >&2
    exit 1
fi

worker_ip() { echo "192.168.100.$(( $1 + 1 ))"; }

mkdir -p "$OUTDIR"
TIMESTAMP=$(date +%Y%m%d-%H%M%S)
SUFFIX="${TIMESTAMP}${NETEM_TAG:+-netem-${NETEM_TAG}}"
NETBENCH_CSV="$OUTDIR/netbench-${PLATFORM}-${SUFFIX}.csv"
IPERF_CSV="$OUTDIR/iperf3-${PLATFORM}-${SUFFIX}.csv"
SWIOTLB_TXT="$OUTDIR/swiotlb-${PLATFORM}-${SUFFIX}.txt"
ENROLL_CSV="$OUTDIR/enroll-${PLATFORM}-${SUFFIX}.csv"
IPERF_TMP="$(mktemp -d)"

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
    if [[ -n "$SERVER_PID" ]] && kill -0 "$SERVER_PID" 2>/dev/null; then
        kill "$SERVER_PID" 2>/dev/null || true
        wait "$SERVER_PID" 2>/dev/null || true
    fi
    if [[ -n "$NETEM_APPLIED" ]]; then
        sudo "$NETEM_SH" clear "$WORKERS" || true
    fi
    rm -rf "$IPERF_TMP"
}
trap cleanup EXIT INT TERM

echo "Fort network baseline — $PLATFORM, $WORKERS worker(s), N=$NS${NETEM_TAG:+, netem $NETEM_TAG}"

if [[ -n "$NETEM_TAG" ]]; then
    NETEM_APPLIED=1
    sudo env FORT_NETEM_DELAY="${FORT_NETEM_DELAY:-}" FORT_NETEM_JITTER="${FORT_NETEM_JITTER:-}" \
        FORT_NETEM_RATE="${FORT_NETEM_RATE:-}" FORT_NETEM_LIMIT="${FORT_NETEM_LIMIT:-100000}" \
        "$NETEM_SH" apply "$WORKERS"
fi

rm -f "$CERT_DIR/ca.crt" "$CERT_DIR/head.crt" "$CERT_DIR/head.key"
echo "Starting verifier server (log → $(basename "$VERIFIER_LOG"))..."
(cd "$CERT_DIR" && exec env \
    RAY_HEAD_IP="${RAY_HEAD_IP:-$(hostname -I | awk '{print $1}')}" \
    ${VERIFIER_ENV[@]+"${VERIFIER_ENV[@]}"} \
    ./server) > "$VERIFIER_LOG" 2>&1 &
SERVER_PID=$!
for _ in $(seq 1 20); do
    [[ -f "$CERT_DIR/ca.crt" ]] && break
    sleep 0.5
done
[[ -f "$CERT_DIR/ca.crt" ]] || { echo "ERROR: verifier did not start — check $VERIFIER_LOG" >&2; exit 1; }

echo "Launching $WORKERS worker(s) in net-baseline mode..."
for i in $(seq 1 "$WORKERS"); do rm -f "${WORKER_LOG_PREFIX}${i}.log"; done
LAUNCH_UNIX="$(date +%s.%N)"
FORT_NET_BASELINE=1 "$LAUNCHER" "$WORKERS" &
LAUNCHER_PID=$!

# A worker is ready once its netbench TLS port accepts: it has enrolled
# (the TLS server needs the issued certificate) and iperf3 started before it.
echo -n "Waiting for workers"
deadline=$(( $(date +%s) + 900 ))
for i in $(seq 1 "$WORKERS"); do
    ip="$(worker_ip "$i")"
    until timeout 1 bash -c "exec 3<>/dev/tcp/$ip/5302" 2>/dev/null; do
        if (( $(date +%s) > deadline )); then
            echo ""
            echo "ERROR: worker $i ($ip) not ready after 15 min — see ${WORKER_LOG_PREFIX}${i}.log" >&2
            exit 1
        fi
        kill -0 "$LAUNCHER_PID" 2>/dev/null || { echo ""; echo "ERROR: launcher exited" >&2; exit 1; }
        sleep 2
    done
    echo -n " $i"
done
echo " ✓"
sleep 2   # let the last boots settle before measuring

TARGETS="$(for i in $(seq 1 "$WORKERS"); do worker_ip "$i"; done | paste -sd,)"

echo ""
echo "── netbench (TCP and TLS, $RUNS runs per point) → $(basename "$NETBENCH_CSV")"
"$NETBENCH_BIN" run \
    -targets "$TARGETS" -ns "$NS" -sizes "$SIZES" -runs "$RUNS" -warmup 2 \
    -ca "$CERT_DIR/ca.crt" -cert "$CERT_DIR/head.crt" -key "$CERT_DIR/head.key" \
    -platform "$PLATFORM" -netem "$NETEM_TAG" -csv "$NETBENCH_CSV" >/dev/null

echo "── iperf3 (${IPERF_SECONDS}s x $IPERF_RUNS runs per point) → $(basename "$IPERF_CSV")"
echo "platform,netem,N,run,workload,gbit_s,MiB_s,retransmits" > "$IPERF_CSV"
for n in "${NS_LIST[@]}"; do
    for workload in NET_IN NET_OUT; do
        rflag=""
        if [[ "$workload" == NET_OUT ]]; then rflag="-R"; fi
        for run in $(seq 0 $((IPERF_RUNS - 1))); do
            pids=()
            for i in $(seq 1 "$n"); do
                iperf3 -c "$(worker_ip "$i")" -p 5201 -t "$IPERF_SECONDS" -J $rflag \
                    > "$IPERF_TMP/$i.json" 2>&1 &
                pids+=($!)
            done
            for pid in "${pids[@]}"; do wait "$pid" || true; done
            python3 - "$IPERF_TMP" "$n" "$PLATFORM" "$NETEM_TAG" "$run" "$workload" >> "$IPERF_CSV" <<'PY'
import json, sys
d, n, platform, netem, run, workload = sys.argv[1:]
bps = retr = 0.0
for i in range(1, int(n) + 1):
    with open(f"{d}/{i}.json") as f:
        r = json.load(f)
    if "error" in r:
        sys.exit(f"iperf3 to worker {i}: {r['error']}")
    end = r["end"]
    bps += end["sum_received"]["bits_per_second"]
    retr += end.get("sum_sent", {}).get("retransmits", 0)
print(f"{platform},{netem},{n},{run},{workload},{bps / 1e9:.3f},{bps / 8 / 2**20:.1f},{int(retr)}")
PY
            tail -1 "$IPERF_CSV" | awk -F, '{printf "   N=%s %-7s run %s: %s Gbit/s\n", $3, $5, $4, $6}'
        done
    done
done

echo "── bounce buffers → $(basename "$SWIOTLB_TXT")"
for i in $(seq 1 "$WORKERS"); do
    echo "worker $i:"
    grep -a "FORT_SWIOTLB" "${WORKER_LOG_PREFIX}${i}.log" | tr -d '\r' || echo "  (none reported)"
done > "$SWIOTLB_TXT"

echo "── enrollment → $(basename "$ENROLL_CSV")"
WORKER_LOG_FILES=()
for i in $(seq 1 "$WORKERS"); do WORKER_LOG_FILES+=("${WORKER_LOG_PREFIX}${i}.log"); done
python3 "$SCRIPT_DIR/analysis/enroll_times.py" \
    --verifier-log "$VERIFIER_LOG" --worker-logs "${WORKER_LOG_FILES[@]}" \
    --launch-unix "$LAUNCH_UNIX" --platform "$PLATFORM" --csv "$ENROLL_CSV" \
    || echo "warning: enrollment timing not extracted" >&2

echo ""
echo "═══ Network baseline complete ═══"
echo "  $NETBENCH_CSV"
echo "  $IPERF_CSV"
echo "  $SWIOTLB_TXT"
echo "  $ENROLL_CSV"
