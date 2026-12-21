#!/bin/bash
# run-campaigns.sh — several Ray scaling campaigns back-to-back in one sitting.
#
# By default runs the full 2x2 ablation (platform x Ray channel encryption):
#
#   plain-notls  plain-tls  sev-notls  sev-tls
#
# Back-to-back ordering matters: within a campaign the run-to-run CV is ~0.5%,
# but campaigns started hours apart have drifted by ~10%, which is larger than
# the effects being measured.  Later campaigns also measure slightly slower
# (a ~1-5% bias seen in EP), so run the list once with ORDER=forward and once
# with ORDER=reverse to bracket the order effect.
#
# Usage: ./run-campaigns.sh [WORKERS [RUNS]]
#   WORKERS – VMs to boot and max N (default: 13)
#   RUNS    – runs per scaling point  (default: 10)
#
# Env:
#   CONFIGS        – comma-separated PLATFORM-TLS list, run in this order
#                    (default: plain-notls,plain-tls,sev-notls,sev-tls)
#   ORDER          – forward (default) | reverse
#   FORT_OVMF_PATH – required if any sev configuration is listed
#   WORKLOADS      – optional subset, e.g. WORKLOADS=DGEMM,XFER
#   CG_CLASSES     – NAS CG classes, e.g. CG_CLASSES=C  (default: A)
#   FORT_NETEM_*   – network emulation for every phase (see run-scaling.sh)
#
# Examples:
#   ./run-campaigns.sh 13 10                          # full ablation
#   ORDER=reverse ./run-campaigns.sh 13 10            # same, reversed order
#   WORKLOADS=DGEMM,XFER ./run-campaigns.sh 8 10      # data-path workloads only
#   CONFIGS=sev-tls,plain-tls ./run-campaigns.sh      # the paper's original pair
#
# Prerequisites (same as run-scaling.sh):
#   sudo ./vmbuild/launch/setup-bridge.sh WORKERS
#   sudo -v
#   cd fort/server && go build -o server .

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
WORKERS="${1:-13}"
RUNS="${2:-10}"

IFS=',' read -r -a CONFIG_LIST <<< "${CONFIGS:-plain-notls,plain-tls,sev-notls,sev-tls}"
ORDER="${ORDER:-forward}"
case "$ORDER" in
    forward) ;;
    reverse)
        reversed=()
        for ((i = ${#CONFIG_LIST[@]} - 1; i >= 0; i--)); do reversed+=("${CONFIG_LIST[i]}"); done
        CONFIG_LIST=("${reversed[@]}")
        ;;
    *) echo "error: ORDER must be 'forward' or 'reverse', got '$ORDER'" >&2
       exit 1 ;;
esac

NEEDS_OVMF=""
for c in "${CONFIG_LIST[@]}"; do
    case "$c" in
        sev-tls|sev-notls) NEEDS_OVMF=1 ;;
        plain-tls|plain-notls) ;;
        *) echo "error: unknown configuration '$c' (want PLATFORM-TLS, e.g. sev-notls)" >&2
           exit 1 ;;
    esac
done
if [[ ${#CONFIG_LIST[@]} -eq 0 ]]; then
    echo "error: CONFIGS is empty" >&2
    exit 1
fi
if [[ -n "$NEEDS_OVMF" ]]; then
    : "${FORT_OVMF_PATH:?FORT_OVMF_PATH must be set (path to AMD SEV OVMF binary)}"
    if [[ ! -f "$FORT_OVMF_PATH" ]]; then
        echo "error: FORT_OVMF_PATH does not exist: $FORT_OVMF_PATH" >&2
        exit 1
    fi
fi

# Fail on bad FORT_NETEM_* settings now, not hours in; every phase applies them.
NETEM_TAG="$("$SCRIPT_DIR/vmbuild/launch/netem.sh" tag)"

STARTED_AT="$(date +%s)"
LOG="$SCRIPT_DIR/results-scaling/campaign-$(date +%Y%m%d-%H%M%S).log"
mkdir -p "$(dirname "$LOG")"

# VMs are booted with `sudo taskset ... qemu-system-x86_64` and torn down with
# `sudo pkill`.  sudo's timestamp expires after ~15 min by default, but later
# phases boot their VMs hours after we authenticate here — without a
# keepalive they would block on a password prompt in an unattended run.
# Authenticate once, then refresh in the background until we exit.
echo "Authenticating for VM launch/teardown (sudo)..."
sudo -v
( while true; do
      sleep 60
      kill -0 "$$" 2>/dev/null || exit 0   # parent gone: stop refreshing
      sudo -n true 2>/dev/null || exit 0
  done ) &
SUDO_KEEPALIVE_PID=$!
cleanup() {
    kill "$SUDO_KEEPALIVE_PID" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

banner() {
    echo ""
    echo "═══════════════════════════════════════════════════════════"
    echo "  $*"
    echo "  $(date '+%Y-%m-%d %H:%M:%S')"
    echo "═══════════════════════════════════════════════════════════"
    echo ""
}

# Newest CSV for a configuration, so we can report exactly what each phase wrote.
newest_csv() {
    ls -t "$SCRIPT_DIR/results-scaling/scaling-$1"-[0-9]*.csv 2>/dev/null | head -1
}

# run-scaling.sh takes CG_CLASSES as its 7th positional argument, after
# START_N and the cg-only flag, so those two are passed through as defaults.
PHASE_ARGS=("$WORKERS" "$RUNS")
if [[ -n "${CG_CLASSES:-}" ]]; then
    PHASE_ARGS+=(1 "" "$CG_CLASSES")
fi

TOTAL_PHASES=${#CONFIG_LIST[@]}
STATUS=()
CSVS=()

# Campaigns are long; a failure in one must not silently swallow the rest, so
# each is run with errexit suspended and its status recorded.
for idx in "${!CONFIG_LIST[@]}"; do
    config="${CONFIG_LIST[idx]}"
    platform="${config%-*}"
    tls="${config#*-}"
    banner "Phase $((idx + 1))/$TOTAL_PHASES — $config campaign (N=1..$WORKERS x $RUNS runs)"
    set +e
    "$SCRIPT_DIR/run-scaling.sh" "$platform" "$tls" "${PHASE_ARGS[@]}"
    rc=$?
    set -e
    if [[ $rc -eq 0 ]]; then STATUS[idx]="ok"; else STATUS[idx]="FAILED (exit $rc)"; fi
    CSVS[idx]="$(newest_csv "$config")"
    echo "Phase $((idx + 1)) result: ${STATUS[idx]}"
done

ELAPSED=$(( $(date +%s) - STARTED_AT ))

{
    echo "campaigns finished $(date '+%Y-%m-%d %H:%M:%S')"
    echo "workers=$WORKERS runs=$RUNS workloads=${WORKLOADS:-all} cg_classes=${CG_CLASSES:-A} order=$ORDER netem=${NETEM_TAG:-none}"
    for idx in "${!CONFIG_LIST[@]}"; do
        printf "%-12s: %s  %s\n" "${CONFIG_LIST[idx]}" "${STATUS[idx]}" "${CSVS[idx]:-(none)}"
    done
    echo "elapsed: $((ELAPSED / 3600))h $(((ELAPSED % 3600) / 60))m"
} | tee "$LOG"

banner "All campaigns complete — $((ELAPSED / 3600))h $(((ELAPSED % 3600) / 60))m"
for idx in "${!CONFIG_LIST[@]}"; do
    printf "  %-12s %s\n" "${CONFIG_LIST[idx]}" "${STATUS[idx]}"
    [[ -n "${CSVS[idx]}" ]] && printf "               %s  (%d rows)\n" \
        "${CSVS[idx]}" "$(tail -n +2 "${CSVS[idx]}" | wc -l)"
done
echo "  log: $LOG"
echo ""

# Non-zero exit if any phase failed, so this is safe to chain or cron.
for s in "${STATUS[@]}"; do
    [[ "$s" == ok ]] || exit 1
done
exit 0
