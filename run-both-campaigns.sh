#!/bin/bash
# run-both-campaigns.sh — the paper's original Ray pair: sev-tls and plain-tls.
#
# Both configurations use Ray TLS, so this pair measures SEV-SNP with TLS on
# both sides.  For the full platform x TLS ablation use ./run-campaigns.sh.
#
# Kept for existing command lines; a thin wrapper around run-campaigns.sh.
#
# Usage: ./run-both-campaigns.sh [WORKERS [RUNS]]   (defaults: 13, 10)
#
# Env:
#   FORT_OVMF_PATH – REQUIRED unless SKIP_SEV=1
#   WORKLOADS      – optional subset, e.g. WORKLOADS=STREAM,CG
#   CG_CLASSES     – NAS CG classes, e.g. CG_CLASSES=C  (default: A)
#   ORDER          – sev-first (default) | plain-first
#   SKIP_SEV=1     – run only the plain campaign
#   SKIP_PLAIN=1   – run only the SEV campaign

set -euo pipefail

case "${ORDER:-sev-first}" in
    sev-first)   pair=(sev-tls plain-tls) ;;
    plain-first) pair=(plain-tls sev-tls) ;;
    *) echo "error: ORDER must be 'sev-first' or 'plain-first', got '$ORDER'" >&2
       exit 1 ;;
esac

configs=()
for c in "${pair[@]}"; do
    [[ "$c" == sev-*   && -n "${SKIP_SEV:-}"   ]] && continue
    [[ "$c" == plain-* && -n "${SKIP_PLAIN:-}" ]] && continue
    configs+=("$c")
done
if [[ ${#configs[@]} -eq 0 ]]; then
    echo "error: SKIP_SEV and SKIP_PLAIN together leave nothing to run" >&2
    exit 1
fi

CONFIGS="$(IFS=,; echo "${configs[*]}")" ORDER=forward \
    exec "$(cd "$(dirname "$0")" && pwd)/run-campaigns.sh" "$@"
