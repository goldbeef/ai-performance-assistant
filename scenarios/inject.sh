#!/usr/bin/env bash
# Fault-injection scenarios for evaluating perfdiag. Run on a disposable Linux
# VM as root. Each scenario runs for DURATION seconds (default 300), then
# cleans up. Run perfdiag in another terminal while it is active.
#
#   sudo scenarios/inject.sh cpu-saturation 300
#   sudo -E bin/perfdiag "the service has become slow" -o report.md
set -euo pipefail

name=${1:-}
dur=${2:-300}
ncpu=$(nproc)

need() { command -v "$1" >/dev/null || { echo "please install $1" >&2; exit 1; }; }

case "$name" in
cpu-saturation)
  # expected diagnosis: CPU saturation, run queue > nproc, runqlat long tail, cpu_profile hot spots in stress-ng
  need stress-ng
  stress-ng --cpu $((ncpu * 2)) --timeout "${dur}s"
  ;;
cgroup-throttle)
  # expected diagnosis: cgroup CPU quota too low, nr_throttled keeps growing, host CPUs not busy
  need stress-ng
  need systemd-run
  systemd-run --scope -p CPUQuota=50% --unit=perfdiag-throttle \
    stress-ng --cpu 2 --timeout "${dur}s"
  ;;
memory-pressure)
  # expected diagnosis: memory pressure, PSI memory some/full rising, possibly swapping or a busy kswapd
  need stress-ng
  stress-ng --vm 2 --vm-bytes 90% --vm-keep --timeout "${dur}s"
  ;;
io-latency)
  # expected diagnosis: disk saturation, high iostat await / aqu-sz, biolatency long tail, rising iowait
  need fio
  dir=$(mktemp -d /var/tmp/perfdiag-io.XXXX)
  trap 'rm -rf "$dir"' EXIT
  fio --name=randwrite --directory="$dir" --rw=randwrite --bs=4k --size=1G \
    --ioengine=libaio --iodepth=64 --direct=1 --numjobs=4 --time_based --runtime="$dur" \
    --group_reporting >/dev/null
  ;;
net-loss)
  # expected diagnosis: packet loss, many retransmits in tcp_retrans, rising sar ETCP retrans/s
  need tc
  iface=${IFACE:-lo}
  tc qdisc add dev "$iface" root netem loss 5% delay 20ms
  trap 'tc qdisc del dev "$iface" root netem 2>/dev/null || true' EXIT
  echo "Injected 5% loss + 20ms delay on $iface. Generate traffic yourself (e.g. iperf3 or a curl loop)."
  sleep "$dur"
  ;;
syscall-storm)
  # expected diagnosis: high %sys, syscall_count shows one process making a huge number of syscalls, context switches surge
  need stress-ng
  stress-ng --switch "$ncpu" --timeout "${dur}s"
  ;;
*)
  echo "usage: $0 {cpu-saturation|cgroup-throttle|memory-pressure|io-latency|net-loss|syscall-storm} [seconds]" >&2
  exit 2
  ;;
esac
