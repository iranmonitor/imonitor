# Tagged 2.1.0 and candidate 2.2.0 measurements

The tagged baseline passed all 30 cases. The candidate passed the same
21 kernel plans and two OpenSSH roles plus six of seven TUN carriers in
this run. The four-lane ICMP case passed peer checks, packet capture,
MTU and upload. It failed during the speed stage before reporting a
download. No download rate or change is inferred from that failure.
An earlier [candidate run](transport-validation-2.2.0.md#final-transport-pass)
completed both directions on that carrier. The [paired CSV](transport-comparison-2.2.0.csv)
contains receiver byte counts, actual durations, rates and signed changes
for 59 of 60 paired directions in the full run. The five new daemons have no prior iMonitor
implementation. Their [separate measurements](transport-validation-2.2.0.md#final-transport-pass)
include provisioning, peer identity, restart and cleanup checks. EtherIP is
externally managed and has no built-in transport to compare.

## How to read the results

The table shows decimal Mbit/s. Each rate represents one transfer with four
TCP streams and a nominal 500 ms interval. Positive percentages indicate a
higher observed rate. Some trials took longer to drain. The measurements
use the legacy diagnostic protocol for both directions. Each build used its own implementation and its own test binary.

These trials establish functional coverage and flag areas for follow-up.
They cannot isolate changes in code from host load or emulator scheduling.
Two test guests ran concurrently and other checks shared the host. The
2.1.0 baseline ran first in the main comparison. Short trials and changes in host load make
even large differences uncertain. Use the [alternating TUN trials](transport-validation-2.2.0.md#native-tcp-tun-comparison)
for repeated measurements and the [speed-session comparison](verification-2.2.0.md#accuracy-and-performance)
for the change from v1 to v2. Measure the actual links before choosing
settings or changing defaults.

| Fixture | 2.1 up | 2.2 up | Change | 2.1 down | 2.2 down | Change |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Kernel plan `esp4` | 203.05 | 126.87 | -37.5% | 207.81 | 116.56 | -43.9% |
| Kernel plan `esp6` | 168.76 | 116.68 | -30.9% | 156.17 | 114.22 | -26.9% |
| Kernel plan `geneve4` | 1893.64 | 1424.31 | -24.8% | 1454.33 | 1251.38 | -14.0% |
| Kernel plan `geneve6` | 1224.52 | 1195.93 | -2.3% | 1356.20 | 886.90 | -34.6% |
| Kernel plan `gre4` | 2311.19 | 950.97 | -58.9% | 2225.73 | 1019.67 | -54.2% |
| Kernel plan `gre6` | 1311.87 | 472.31 | -64.0% | 1322.92 | 600.74 | -54.6% |
| Kernel plan `gretap4` | 1604.96 | 1031.23 | -35.7% | 1823.95 | 1239.48 | -32.0% |
| Kernel plan `gretap6` | 845.55 | 1049.29 | +24.1% | 1013.18 | 1159.62 | +14.5% |
| Kernel plan `gue4` | 1672.11 | 354.46 | -78.8% | 1613.22 | 513.52 | -68.2% |
| Kernel plan `ip6ip6` | 1309.61 | 718.45 | -45.1% | 1115.55 | 820.22 | -26.5% |
| Kernel plan `ipip4` | 1840.54 | 997.10 | -45.8% | 1938.38 | 948.21 | -51.1% |
| Kernel plan `ipip6` | 1545.48 | 814.58 | -47.3% | 1448.11 | 1000.68 | -30.9% |
| Kernel plan `l2tpip` | 346.32 | 431.80 | +24.7% | 358.52 | 419.56 | +17.0% |
| Kernel plan `l2tpudp` | 234.78 | 477.51 | +103.4% | 311.62 | 426.36 | +36.8% |
| Kernel plan `sit4` | 1565.76 | 958.16 | -38.8% | 1634.92 | 1066.19 | -34.8% |
| Kernel plan `tuntcp1` | 44.27 | 79.52 | +79.6% | 53.69 | 67.32 | +25.4% |
| Kernel plan `tuntcp4` | 38.96 | 38.91 | -0.1% | 52.35 | 34.59 | -33.9% |
| Kernel plan `vxlan4` | 1333.32 | 1045.73 | -21.6% | 1142.86 | 960.22 | -16.0% |
| Kernel plan `vxlan6` | 1879.77 | 1353.05 | -28.0% | 2119.32 | 1159.49 | -45.3% |
| Kernel plan `wireguard4` | 38.32 | 40.42 | +5.5% | 46.16 | 45.93 | -0.5% |
| Kernel plan `wireguard6` | 43.16 | 45.83 | +6.2% | 54.14 | 45.15 | -16.6% |
| SSH role `reverse_ssh` | 4.75 | 9.44 | +98.8% | 4.50 | 9.19 | +104.2% |
| SSH role `ssh` | 3.99 | 7.43 | +86.4% | 5.37 | 7.43 | +38.4% |
| TUN carrier `tunbip4` | 48.23 | 66.10 | +37.1% | 39.64 | 56.42 | +42.3% |
| TUN carrier `tunicmp1` | 17.03 | 37.81 | +122.0% | 12.86 | 28.47 | +121.3% |
| TUN carrier `tunicmp4` | 3.54 | 5.11 | +44.2% | 2.36 | Failed | — |
| TUN carrier `tuntcp1` | 50.42 | 87.74 | +74.0% | 51.35 | 52.45 | +2.2% |
| TUN carrier `tuntcp4` | 21.47 | 63.98 | +198.0% | 32.74 | 69.66 | +112.7% |
| TUN carrier `tunudp4` | 57.43 | 52.09 | -9.3% | 62.89 | 23.89 | -62.0% |
| TUN carrier `tunudp6` | 71.75 | 43.39 | -39.5% | 77.06 | 31.53 | -59.1% |

The largest decline in these short trials was GUE upload at −78.8%. Other
large changes included GRE over IPv6 upload at −64.0% and four-lane
production TCP TUN upload at +198.0%. The repeated four-lane test observed
a much smaller +24.0% median change. Treat all three large differences as
priorities for longer, isolated retests.

## Four-lane ICMP retest

The main table preserves the failed sample. A separate disposable guest
ran only `tunicmp4` with the candidate first, then the baseline, using the
same binaries and carrier script. The [CSV](transport-comparison-2.2.0.csv)
identifies these rows as `isolated-retest`. A status refers to the entire
case. The comparison never substitutes a retry for an initial failure.

| Build | Result | Upload Mbit/s | Download Mbit/s |
| --- | --- | ---: | ---: |
| 2.2 candidate | PASS | 4.393 | 3.204 |
| 2.1 baseline | PASS | 3.628 | 3.017 |

The full run retained only the stage and completed rate, so the exact cause
of its failure is unresolved. Keep legacy ICMP out of a production rollout
until repeated transfer and recovery trials pass on the target systems.
The legacy helper also exposes its lane credential to local process
inspection. Prefer an encrypted adapter with verified peer identity.

## Reproduction

The test used Linux 6.12.123-0-virt, iproute2 6.15.0, iputils 20240905,
SQLite 3.49.2 and two x86-64 QEMU guests with TCG, two virtual CPUs and
500 MiB RAM each. Each guest was diskless with no external network or host
share. The kernel and SSH fixtures ran consecutively in one guest, all
seven production TUN carriers in the other. See the [package and kernel
requirements](transport-validation-2.2.0.md#environment).

Prepare separate x86_64-unknown-linux-musl debug nodes and test binaries
with the locked dependencies of tag `v2.1.0` at `f5455db` and the candidate.
Use the same compiler, disable incremental builds and debug symbols, and
keep the test harness scripts and packet filters at the candidate revision.
The candidate development helper and test binaries used here are distinct
from the optimized installer payload. The hashes identify the exact inputs.

| Build | SHA-256 |
| --- | --- |
| 2.1 node | `e5743165dd21eea8c53e444420197af4a662a1049645181dfcd33fefa7320f59` |
| 2.1 test binary | `a1bb4f1e640e2685fd49c1487b3ac0c603ebf8c44d2cc316892c652e4a9cf3da` |
| 2.2 development node | `b87596cc574686033879c693c13e6b1aa71454956362df08e748f69e3ddfe583` |
| 2.2 test binary | `e81963af722f67b2029a979beb09cc39de578d25d1de1ee8418a82083a51c16a` |

Copy the two nodes and test binaries into each disposable VM. Run from
the candidate source directory with the four absolute paths set. Choose
`SUITE=kernel` in the first guest and `SUITE=carrier` in the second.
Use guest root. Keep all fixture files private and destroy the guests
and temporary keys after review.

```bash
set -eu
umask 077
export IMONITOR_ACCEPT_DISPOSABLE=1
for version in ref21 candidate; do
  if [ "$version" = ref21 ]; then
    export IMONITOR_PRODUCTION_BINARY="$BEFORE_NODE"
    test_bin=$BEFORE_TESTS
  else
    export IMONITOR_PRODUCTION_BINARY="$AFTER_NODE"
    test_bin=$AFTER_TESTS
  fi
  export IMONITOR_KERNEL_PLAN_DIR=$(mktemp -d)
  root=$IMONITOR_KERNEL_PLAN_DIR
  echo "$version"
  case "$SUITE" in
    kernel)
      cp -R tests/fixtures/kernel-extra/. "$root/"
      "$test_bin" --ignored --exact runner::tests::export_kernel_acceptance_plans
      bash scripts/kernel-acceptance.sh "$root" "$test_bin"
      bash scripts/ssh-acceptance.sh "$root" "$test_bin"
      ;;
    carrier)
      bash scripts/tun-carrier-acceptance.sh "$root" "$test_bin"
      ;;
    *) exit 64 ;;
  esac
  find "$root" -name '*speed-client.log' -exec grep -H '^{"bytes":' {} +
done
```

For the separate ICMP retry, use a fresh guest, set `SUITE=carrier`,
export `IMONITOR_TUN_CARRIER_MODES=tunicmp4` and reverse the loop order.
For each matching fixture and direction, divide eight times the byte
count by elapsed seconds and by one million. Compute the percentage as
`100 × (candidate rate / baseline rate − 1)`. Retain the trial order and
repeat with interleaved runs and longer windows on independent hardware.
