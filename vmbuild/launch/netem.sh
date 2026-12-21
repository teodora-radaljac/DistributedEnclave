#!/bin/bash
# netem.sh — emulate a network between the Ray head (on the host) and the
# worker VMs by shaping each worker's tap device with tc netem.
#
# All of a worker's traffic, to the head and to other workers, crosses its
# tap, so each tap is shaped in both directions:
#
#   bridge -> worker   root netem qdisc on tapK (egress towards the VM)
#   worker -> bridge   tapK ingress redirected to ifbtapK, netem on its egress
#
# Every worker therefore sits behind its own link with one-way delay DELAY:
#   head   <-> worker   one-way DELAY,   RTT 2*DELAY
#   worker <-> worker   one-way 2*DELAY, RTT 4*DELAY  (two links)
# and RATE caps each link in each direction separately.
#
# Usage (as root):
#   netem.sh apply N    shape tap0..tapN-1 (setup-bridge.sh N must have run)
#   netem.sh clear N    remove the shaping
#   netem.sh show  N    print the qdiscs and their counters
#   netem.sh tag        print a label for the configured settings, or nothing
#                       if no shaping is configured (no root needed)
#
# Settings (env; at least one of DELAY and RATE turns shaping on):
#   FORT_NETEM_DELAY   one-way delay per link, e.g. 0.25ms, 50us
#   FORT_NETEM_JITTER  delay variation, e.g. 0.05ms (needs DELAY).  netem
#                      jitter reorders packets, which TCP punishes heavily;
#                      leave it unset unless reordering is the point.
#   FORT_NETEM_RATE    per-link rate, e.g. 10gbit, 25gbit
#   FORT_NETEM_LIMIT   queue length in packets (default 100000, large enough
#                      that the queue itself never drops at these rates)
#
# run-scaling.sh and run-netbase.sh call this themselves when the settings
# are in the environment, and record the tag with every result row.

set -euo pipefail

DELAY="${FORT_NETEM_DELAY:-}"
JITTER="${FORT_NETEM_JITTER:-}"
RATE="${FORT_NETEM_RATE:-}"
LIMIT="${FORT_NETEM_LIMIT:-100000}"

die() { echo "netem.sh: $*" >&2; exit 1; }

[[ -z "$DELAY"  || "$DELAY"  =~ ^[0-9]+(\.[0-9]+)?(us|ms|s)$ ]] || die "bad FORT_NETEM_DELAY '$DELAY' (e.g. 0.25ms)"
[[ -z "$JITTER" || "$JITTER" =~ ^[0-9]+(\.[0-9]+)?(us|ms|s)$ ]] || die "bad FORT_NETEM_JITTER '$JITTER' (e.g. 0.05ms)"
[[ -z "$RATE"   || "$RATE"   =~ ^[0-9]+(\.[0-9]+)?(bit|kbit|mbit|gbit|tbit)$ ]] || die "bad FORT_NETEM_RATE '$RATE' (e.g. 10gbit)"
[[ "$LIMIT" =~ ^[0-9]+$ ]] || die "bad FORT_NETEM_LIMIT '$LIMIT'"
[[ -z "$JITTER" || -n "$DELAY" ]] || die "FORT_NETEM_JITTER needs FORT_NETEM_DELAY"

tag() {
    local parts=()
    [[ -n "$DELAY"  ]] && parts+=("d$DELAY")
    [[ -n "$JITTER" ]] && parts+=("j$JITTER")
    [[ -n "$RATE"   ]] && parts+=("r$RATE")
    local IFS=_
    echo "${parts[*]:-}"
}

netem_args() {
    local args=(limit "$LIMIT")
    if [[ -n "$DELAY" ]]; then
        args+=(delay "$DELAY")
        [[ -n "$JITTER" ]] && args+=("$JITTER" distribution normal)
    fi
    [[ -n "$RATE" ]] && args+=(rate "$RATE")
    echo "${args[@]}"
}

clear_one() {
    local tap="$1" ifb="ifb$1"
    tc qdisc del dev "$tap" root 2>/dev/null || true
    tc qdisc del dev "$tap" ingress 2>/dev/null || true
    ip link del "$ifb" 2>/dev/null || true
}

CMD="${1:-}"
case "$CMD" in
    tag) tag; exit 0 ;;
    apply|clear|show) ;;
    *) die "usage: $0 apply N | clear N | show N | tag" ;;
esac
N="${2:?usage: $0 $CMD N}"
[[ "$N" =~ ^[1-9][0-9]*$ ]] || die "N must be a positive integer"
[[ $EUID -eq 0 ]] || die "run as root: sudo env FORT_NETEM_...=... $0 $*"

case "$CMD" in
    apply)
        [[ -n "$(tag)" ]] || die "nothing to apply: set FORT_NETEM_DELAY and/or FORT_NETEM_RATE"
        modprobe ifb numifbs=0 2>/dev/null || true
        modprobe sch_netem 2>/dev/null || true
        read -r -a ARGS <<< "$(netem_args)"
        echo "netem: ${ARGS[*]} on tap0..tap$((N - 1)), both directions ($(tag))"
        for i in $(seq 0 $((N - 1))); do
            tap="tap$i"; ifb="ifb$tap"
            ip link show "$tap" &>/dev/null || die "$tap does not exist (run setup-bridge.sh $N first)"
            clear_one "$tap"
            tc qdisc add dev "$tap" root netem "${ARGS[@]}"
            ip link add "$ifb" type ifb
            ip link set "$ifb" up
            tc qdisc add dev "$ifb" root netem "${ARGS[@]}"
            tc qdisc add dev "$tap" handle ffff: ingress
            tc filter add dev "$tap" parent ffff: protocol all matchall \
                action mirred egress redirect dev "$ifb"
            # Some tc builds exit 0 even when the kernel refused the qdisc
            # (e.g. sch_netem missing), so read the result back.
            for dev in "$tap" "$ifb"; do
                tc qdisc show dev "$dev" | grep -q "qdisc netem" \
                    || { clear_one "$tap"; die "netem not installed on $dev (is sch_netem available?)"; }
            done
            tc filter show dev "$tap" parent ffff: | grep -q "mirred" \
                || { clear_one "$tap"; die "ingress redirect not installed on $tap (act_mirred / cls_matchall?)"; }
        done
        ;;
    clear)
        for i in $(seq 0 $((N - 1))); do clear_one "tap$i"; done
        echo "netem: cleared tap0..tap$((N - 1))"
        ;;
    show)
        for i in $(seq 0 $((N - 1))); do
            echo "── tap$i"; tc -s qdisc show dev "tap$i" 2>/dev/null || true
            echo "── ifbtap$i"; tc -s qdisc show dev "ifbtap$i" 2>/dev/null || true
        done
        ;;
esac
