# DistributedEnclave

Performance study of AMD SEV-SNP confidential VMs running distributed workloads.
Two distributed computing frameworks are benchmarked — **OpenMPI** and **Ray** —
each running inside minimal initramfs-based CVMs on an AMD EPYC 7313P host.
The goal is to isolate and quantify the overhead introduced by SEV-SNP (inline
DRAM encryption + attestation) on real distributed HPC workloads.

## Benchmarks

| Workload | Class | Type | What it measures |
|---|---|---|---|
| NAS EP | 2^24 / 2^26 / 2^28 samples | Embarrassingly parallel | Pure compute; minimal inter-node communication |
| NAS CG | S / W / A / B / C | Strong scaling | Sparse matrix–vector multiply; scatter/gather intensive |
| DGEMM | 512 / 1024 / 2048 | Strong scaling | Dense matrix multiply; memory-bandwidth bound |

SEV and plain runs are compared at identical worker counts (N = 1–13) to produce
overhead curves. 100 runs per point; minimum latency / maximum throughput is reported.

## Hardware

- **Host:** AMD EPYC 7313P — 16 physical cores / 32 SMT threads, 1 NUMA node, ~61 GiB RAM
- Each worker VM gets **1 vCPU** pinned to a dedicated physical core (both hyperthreads via `taskset`)
- Maximum workers: 13 (leaves cores 13–15 for the host and Ray head)

## Repository structure

```
src/                    C sources for the OpenMPI master/worker application
analysis/               Python analysis and plotting scripts
  bench_ray.py          Ray benchmark driver (run from the host)
  enroll_times.py       Per-worker enrollment timing from verifier + worker logs
  test_ray.py           Ray cluster smoke test
  make_plots.py / ...   Plot generation for MPI results
fort/                   Go source for the ATLS/attestation layer (Ray stack)
  atls/                 ATLS library — TLS 1.3 + Exported Authenticator
  client/               Fort worker client (cross-compiled into the Ray image)
  server/               Fort ATLS verifier + Ray CA (runs on the host)
  netbench/             Raw TCP / TLS transfer baseline (host client, worker server)
  tools/                compute-measurement utility
vmbuild/
  worker-ext/           Buildroot external tree — OpenMPI worker image
  fort-ext/             Buildroot external tree — Ray worker image
  launch/
    launch_worker_min_pinned.sh    Launch one SEV-SNP MPI worker
    launch_worker_min_plain.sh     Launch one plain MPI worker
    launch_all_pinned.sh / ...     Launch N MPI workers
    launch-fort-sev.sh             Launch one SEV-SNP Ray worker
    launch-fort-nosnp.sh           Launch one plain Ray worker
    launch-fort-workers-sev.sh     Launch N SEV-SNP Ray workers
    launch-fort-workers-nosnp.sh   Launch N plain Ray workers
    setup-bridge.sh / teardown-bridge.sh
    netem.sh                       Emulate a network (delay / rate) on the worker taps
  refresh-server-cert.sh   Regenerate ATLS server cert and rebuild Ray worker image
  assemble_overlay.sh      Pull MPI stack from master VM into the worker overlay
run-campaigns.sh        Ray campaigns back-to-back, default the 2x2 ablation (preferred entry point)
run-scaling.sh          One Ray scaling campaign: PLATFORM (sev|plain) x TLS (tls|notls)
run-both-campaigns.sh   The paper's original Ray pair (sev-tls, plain-tls)
run-scaling-sev.sh      = run-scaling.sh sev tls    (kept for existing command lines)
run-scaling-nosnp.sh    = run-scaling.sh plain tls  (kept for existing command lines)
run-netbase.sh          Raw network baseline (iperf3 + netbench) under the Ray XFER numbers
RUNBOOK.md              Operational runbook — MPI cluster setup and benchmark procedure
```

## The two worker stacks

### OpenMPI workers

The MPI setup follows the PRRTE dynamic-process model. A **master VM** (full Ubuntu
qcow2, 16 vCPUs) runs `prte` and drives work distribution. **Worker VMs** are
minimal Buildroot initramfs images containing only OpenMPI, OpenSSH, and the worker
binaries. The master SSH's into workers to launch `prted`, then submits jobs via
`mpiexec`.

```
Host ──── tap0 ──── master VM  (Ubuntu qcow2, SEV or plain)
          tap1 ──── worker 1   (Buildroot initramfs, SEV or plain)
          tap2 ──── worker 2
          ...
```

Network: each VM gets a static IP via the kernel `ip=` parameter
(`192.168.100.2` for master, `.3`–`.16` for workers 1–14).

### Ray workers (Fort)

There is no master VM. The **Ray head** runs directly on the host. Each worker VM
boots a Buildroot initramfs with Python 3.14, Ray, and the `fort-client` binary.
On boot, `fort-client` performs an ATLS (Attestation-bound TLS) handshake with the
host-side `fort/server`, which verifies the worker's SEV-SNP attestation report and
issues it a Ray TLS certificate. The worker then joins the Ray cluster.

```
Host:  fort/server  ──── ATLS/attestation ──── worker 1 (initramfs)
       Ray head     ──── Ray cluster TLS  ──── worker 2
                                               ...
```

Network: each worker computes its IP (`192.168.100.(ID+1)`) from the kernel
`ray_worker_id` parameter and configures it via `network_up.sh` at boot.

## Building

Both stacks use the same upstream Buildroot tree (cloned at `../buildroot/`
relative to this repo). They are built into separate output directories.

### OpenMPI worker image

```sh
# Pull the pre-built MPI stack from the master VM into the overlay
bash vmbuild/assemble_overlay.sh

cd ../buildroot
make BR2_EXTERNAL=../DistributedEnclave/vmbuild/worker-ext O=output-mpi worker_defconfig
make O=output-mpi -j$(nproc)
# outputs: output-mpi/images/bzImage  output-mpi/images/rootfs.cpio.gz
```

### Ray worker image

First-time setup — generate a stable ATLS server certificate and bake it into
the image (workers pin this cert to authenticate the host server):

```sh
bash vmbuild/refresh-server-cert.sh
# Builds fort/server, generates atls-server.crt, copies it into the overlay,
# then runs make fort-client-rebuild all in ../buildroot/output-ray/
```

On subsequent builds (no cert rotation needed; re-run the `fort_defconfig`
step whenever `fort_defconfig` changes, e.g. for the iperf3 and `fort-netbench`
packages the network baseline needs):

```sh
cd ../buildroot
make BR2_EXTERNAL=../DistributedEnclave/vmbuild/fort-ext O=output-ray fort_defconfig
make O=output-ray -j$(nproc)
# outputs: output-ray/images/bzImage  output-ray/images/rootfs.cpio.gz
```

## Running

### Network setup (both stacks)

```sh
sudo vmbuild/launch/setup-bridge.sh 13   # creates br0 + tap0..tap12
```

### OpenMPI benchmark

See `RUNBOOK.md` for the full procedure. In brief:

```sh
# Launch master and workers
sudo bash vmbuild/launch/launch_master_plain.sh
sudo MEM=1G bash vmbuild/launch/launch_all_plain.sh 1 13

# SSH into master and run the benchmark
ssh -i ~/.ssh/vm_key root@192.168.100.2
bash /root/bench_run_all_v3.sh
```

### Ray benchmark

```sh
# Build the server binary
cd fort/server && go build -o server . && cd -

# Pre-authenticate sudo (workers need it for QEMU + KVM)
sudo -v

# The full 2x2 ablation back-to-back (recommended)
export FORT_OVMF_PATH=/path/to/OVMF.amdsev.fd
./run-campaigns.sh 13 10

# ...or one configuration at a time
./run-scaling.sh sev   tls   13 10   # results-scaling/scaling-sev-tls-YYYYMMDD-HHMMSS.csv
./run-scaling.sh plain notls 13 10   # results-scaling/scaling-plain-notls-YYYYMMDD-HHMMSS.csv
```

`run-scaling.sh` starts the ATLS server, starts the Ray head, launches all
VMs in the background, then runs `analysis/bench_ray.py` across N = 1–13 workers.
Ctrl+C stops everything cleanly.

To run only NAS CG with a larger working set:

```sh
./run-scaling.sh sev tls 13 10 1 cg-only "B,C"
```

### Configurations: platform x Ray channel encryption

Worker platform and Ray TLS are independent switches, so the overhead of
SEV-SNP and of TLS can be measured separately:

| Configuration | Workers | Ray gRPC | Isolates |
|---|---|---|---|
| `plain notls` | plain VM | plaintext | baseline |
| `plain tls` | plain VM | TLS 1.3 | TLS cost alone |
| `sev notls` | SEV-SNP CVM | plaintext | SEV-SNP cost alone |
| `sev tls` | SEV-SNP CVM | TLS 1.3 | full protection |

Every configuration runs the same aTLS enrollment before a worker joins (real
SEV-SNP evidence on `sev`, dummy evidence on `plain`), and enrollment is
outside every workload timer, so TLS changes only the Ray channel. The head
sets `RAY_USE_TLS`; workers get `ray_tls=0|1` on the kernel command line
(`FORT_RAY_TLS` in the launch scripts, default 1). A node whose setting differs
from the head's cannot join. Because the kernel command line is measured, a
`sev notls` worker has a different launch measurement from a `sev tls` worker.

The original `run-scaling-nosnp.sh` always exported `RAY_USE_TLS=1`, so the
published Ray Protected/Plain pair is `sev tls` vs `plain tls`: it isolates
SEV-SNP with TLS on both sides. `run-scaling-sev.sh`, `run-scaling-nosnp.sh`
and `run-both-campaigns.sh` keep exactly that behaviour.

Every CSV row records `platform` and `tls`. DGEMM rows also split the round:
`put_ms` (head-side serialization, on the host) and `copy_max_ms` (the slowest
worker's heap copy of its inputs, part of `scatter_ms`). The `XFER` workload
measures Ray object transfer with no computation: `XFER_IN` broadcasts one
object to every worker (DGEMM's B scatter) and `XFER_OUT` fetches one from every
worker (DGEMM's C gather), at 8 B (round latency) and 32/128/288 MiB.

### Network baseline

`run-netbase.sh` measures the network underneath Ray, so the XFER numbers can
be split into link, channel-encryption and Ray costs. Workers boot with
`net_baseline=1`: they enroll exactly as for Ray, then serve iperf3 and
`netbench` instead of starting Ray. These listeners exist only in that boot
mode, never in a Ray campaign. From the host it measures, at N = 1, 2, 4 and 8
concurrent workers, in both directions (`NET_IN` host to workers, `NET_OUT`
workers to host):

- **netbench**: plain TCP and TLS 1.3 at the XFER sizes (8 B, 32/128/288 MiB)
  over long-lived connections. It uses the Ray-issued certificates with mutual
  authentication, like Ray's gRPC channels. Its rows line up with
  `XFER_IN`/`XFER_OUT` of the same N and size.
- **iperf3**: plain TCP bulk throughput, the standard reference.

```sh
cd fort/netbench && go build -o netbench . && cd -   # host side; iperf3 from the distro
./run-netbase.sh plain 8 10
./run-netbase.sh sev   8 10                           # results-netbase/
```

Per platform, the ablation reads:

| Difference | Cost it isolates |
|---|---|
| iperf3, netbench `notls` | link + virtio (+ SEV-SNP bounce buffers) |
| netbench `tls` − `notls` | channel encryption |
| XFER `notls` − netbench `notls` | Ray serialization, copies and RPC |
| XFER `tls` − XFER `notls` | TLS as Ray uses it |

SEV-SNP guests route virtio DMA through swiotlb bounce buffers. Each run records
the workers' swiotlb setup in `swiotlb-*.txt`. Booting with
`FORT_EXTRA_APPEND=swiotlb=<slabs>` varies the buffer size to test whether they
limit transfer. Note that this changes the launch measurement.

### Network emulation

All workers share one host bridge, so by default there is no real network
between them. `netem.sh` shapes every worker's tap in both directions (egress,
and ingress via an ifb device). Each worker then sits behind its own link:
head↔worker RTT is 2 × delay, and worker↔worker RTT is 4 × delay over two links.
`run-scaling.sh`, `run-campaigns.sh` and `run-netbase.sh` apply it before the
VMs boot and remove it on exit when the settings are in the environment. The
settings are recorded in a `netem` CSV column and the file names
(`...-netem-d0.25ms_r10gbit.csv`).

```sh
# a data-centre-like link under the ablation, validated by the baseline first
FORT_NETEM_DELAY=0.25ms FORT_NETEM_RATE=10gbit ./run-netbase.sh sev 8 10
FORT_NETEM_DELAY=0.25ms FORT_NETEM_RATE=10gbit WORKLOADS=DGEMM,XFER,CG ./run-campaigns.sh 8 10
```

The host kernel needs `sch_netem`, `ifb`, `act_mirred` and `cls_matchall`.
`netem.sh` reads the qdiscs back and fails if any did not install.

### Enrollment timing

Every campaign also writes `enroll-CONFIG-....csv`, with one row per worker. The
verifier logs an `ENROLL` line per connection with the TLS handshake,
authenticator, evidence verification, CSR and signing phases. Each worker's
`fort-client` logs a `FORT_ENROLL` line with TCP, TLS, authenticator (including
the SEV-SNP report fetch) and the issue round trip, plus `attempts`.
`ray_init.sh` adds guest-uptime milestones for certificates ready and Ray
joined. `launch_to_admit_s` runs from VM launch to certificates sent, so it
includes QEMU start-up, guest memory preallocation and validation, and boot.
`analysis/enroll_times.py` joins these and prints medians and maxima. It can
also be run by hand on any verifier log and worker logs.

The verifier now handshakes each connection in its own goroutine. Before, the
aTLS listener ran handshakes inside `Accept`, so workers that booted together
enrolled one at a time.

### Running several campaigns

`run-campaigns.sh` runs a list of configurations one after the other in a
single sitting, by default all four. Prefer it over invoking the scripts by hand:

- **Back-to-back ordering.** Within a campaign the run-to-run CV is ~0.5%, but
  campaigns started hours apart have drifted by ~10% — larger than the effects
  being measured. Running them together keeps host conditions close.
- **Unattended sudo.** VMs are booted with `sudo qemu-system-x86_64` and torn
  down with `sudo pkill`, but sudo's timestamp expires after ~15 min and later
  campaigns start hours in. The script authenticates once and refreshes in the
  background until it exits.
- **Independent phases.** A failure in one campaign does not prevent the
  others from running; each phase's status and CSV path are reported at the end
  and written to `results-scaling/campaign-YYYYMMDD-HHMMSS.log`. The script exits
  non-zero if any phase failed.

```sh
./run-campaigns.sh [WORKERS [RUNS]]      # defaults: 13 workers, 10 runs
```

| Variable | Default | Purpose |
|---|---|---|
| `CONFIGS` | `plain-notls,plain-tls,sev-notls,sev-tls` | Configurations to run, in this order |
| `ORDER` | `forward` | `forward` or `reverse` — run `CONFIGS` in reverse |
| `FORT_OVMF_PATH` | *(required for sev)* | AMD SEV OVMF binary; validated before the sudo prompt |
| `WORKLOADS` | all | Subset to run, e.g. `WORKLOADS=DGEMM,XFER` |
| `CG_CLASSES` | `A` | NAS CG classes, e.g. `CG_CLASSES=C` |

Later campaigns measure slightly slower, which biases the reported penalties.
Running the list once in each order brackets the effect:

```sh
# validate the data-path workloads cheaply before a full ablation
WORKLOADS=DGEMM,XFER ./run-campaigns.sh 8 3

# the same ablation with the campaign order reversed, to quantify order bias
ORDER=reverse ./run-campaigns.sh 13 10
```

`run-both-campaigns.sh` runs the paper's original pair (`sev-tls`,
`plain-tls`) and still accepts `ORDER=sev-first|plain-first`, `SKIP_SEV=1` and
`SKIP_PLAIN=1`.

### Environment overrides (Ray stack)

| Variable | Default | Purpose |
|---|---|---|
| `FORT_BUILDROOT_IMAGES` | `../buildroot/output-ray/images` | Path to kernel + initrd |
| `FORT_OVMF_PATH` | *(required for SEV)* | AMD SEV OVMF binary |
| `FORT_VERIFIER_IP` | `192.168.100.1` | ATLS server IP seen by workers |
| `FORT_VERIFIER_PORT` | `9443` | ATLS server port |
| `RAY_HEAD_IP` | first non-loopback IP | IP advertised to Ray workers |
| `FORT_RAY_OBJECT_STORE_MB` | *(Ray default)* | Ray object store size per worker |
| `FORT_RAY_TLS` | `1` | Worker Ray TLS (`ray_tls` kernel parameter); `run-scaling.sh` sets it from its TLS argument |
| `FORT_NET_BASELINE` | `0` | `1` boots workers for `run-netbase.sh` (iperf3 + netbench instead of Ray) |
| `FORT_EXTRA_APPEND` | *(none)* | Extra kernel parameters, e.g. `swiotlb=131072`; part of the SEV-SNP measurement |
| `FORT_NETEM_DELAY` | *(none)* | One-way delay per worker link, e.g. `0.25ms` (`netem.sh`) |
| `FORT_NETEM_RATE` | *(none)* | Per-link rate cap, e.g. `10gbit` (`netem.sh`) |
| `FORT_NETEM_JITTER` | *(none)* | Delay variation; reorders packets, so leave unset unless intended |
| `FORT_NETEM_LIMIT` | `100000` | netem queue length in packets |

## Analysis

```sh
# Ray results — scaling plots (SEV vs plain)
python analysis/bench_ray.py --help

# MPI results
python analysis/make_plots.py         # fig1-4: scaling, SEV vs plain
python analysis/make_3way_plots.py    # fig5-6: throughput decomposition
python analysis/make_full_vs_none.py  # fig7-8: full protection vs baseline
python analysis/compare_sev_plain.py  # SEV hardware cost (D_sev vs D_plain)
python analysis/analyze_overhead.py   # attestation + encryption overhead (A vs D)
```

MPI analysis scripts read from `bench_results_pin14/` (SEV) and
`bench_results_plain14/` (plain) and write figures to `plots/`.

