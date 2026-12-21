#!/bin/bash
# run-scaling-sev.sh — SEV-SNP CVMs with Ray TLS (the paper's "Ray Protected").
#
# Kept for existing command lines; equivalent to ./run-scaling.sh sev tls.
# Same arguments: [WORKERS [RUNS [START_N [cg-only [CG_CLASSES]]]]]
exec "$(cd "$(dirname "$0")" && pwd)/run-scaling.sh" sev tls "$@"
