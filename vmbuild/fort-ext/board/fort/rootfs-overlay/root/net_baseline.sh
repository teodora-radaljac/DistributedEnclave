#!/bin/sh
# Boot mode for the raw network baseline (run-netbase.sh on the host): the
# worker enrolls exactly as for Ray, then serves iperf3 (plain TCP) and
# netbench (TCP and TLS with its Ray-issued certificate) instead of starting
# Ray.  ray_init.sh runs this only when the kernel command line has
# net_baseline=1, so the Ray images never expose these unauthenticated test
# listeners.
#
# Ports: iperf3 5201, netbench plaintext 5301, netbench TLS 5302.
set -eu

echo "=== net baseline mode: serving iperf3 and netbench instead of Ray ==="

# SEV-SNP guests cannot let the device DMA into private memory, so virtio
# I/O goes through swiotlb bounce buffers.  Record their size with the run,
# for the bounce-buffer hypothesis (vary it with FORT_EXTRA_APPEND=swiotlb=...).
dmesg | grep -i -E 'swiotlb|software io tlb|bounce' | sed 's/^/FORT_SWIOTLB /' || true
grep -o 'swiotlb=[^ ]*' /proc/cmdline | sed 's/^/FORT_SWIOTLB cmdline /' || true

iperf3 -s -D -p 5201
netbench serve -tcp :5301 -tls :5302 \
    -cert /root/ray-worker.crt -key /root/ray-worker.key -client-ca /root/ca.crt &

echo "FORT_MILESTONE net_baseline_ready uptime_s=$(cut -d' ' -f1 /proc/uptime)"
