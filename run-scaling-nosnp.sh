#!/bin/bash
# run-scaling-nosnp.sh — plain VMs WITH Ray TLS.
#
# This is the configuration the paper's "Ray Plain" numbers came from: the
# original script always exported RAY_USE_TLS=1, so its comparison with
# run-scaling-sev.sh isolates SEV-SNP with TLS on both sides.  For a plain VM
# without channel encryption use ./run-scaling.sh plain notls.
#
# Kept for existing command lines; equivalent to ./run-scaling.sh plain tls.
# Same arguments: [WORKERS [RUNS [START_N [cg-only [CG_CLASSES]]]]]
exec "$(cd "$(dirname "$0")" && pwd)/run-scaling.sh" plain tls "$@"
