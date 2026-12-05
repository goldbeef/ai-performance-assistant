#!/usr/bin/env bash
# Fault-injection scenarios for evaluating perfdiag. Run on a disposable Linux
# VM as root. Each scenario runs for DURATION seconds (default 300), then
# cleans up. Run perfdiag in another terminal while it is active.
#
#   sudo scenarios/inject.sh cpu-saturation 300
#   sudo -E bin/perfdiag "服务响应变慢" -o report.md
set -euo pipefail

name=${1:-}
dur=${2:-300}
ncpu=$(nproc)

need() { command -v "$1" >/dev/null || { echo "需要安装 $1" >&2; exit 1; }; }

case "$name" in
cpu-saturation)
  # 期望诊断：CPU 饱和，run queue > nproc，runqlat 长尾，cpu_profile 热点在 stress-ng
  need stress-ng
  stress-ng --cpu $((ncpu * 2)) --timeout "${dur}s"
  ;;
cgroup-throttle)
  # 期望诊断：cgroup CPU quota 太低，nr_throttled 持续增长，宿主机 CPU 并不忙
  need stress-ng
  need systemd-run
  systemd-run --scope -p CPUQuota=50% --unit=perfdiag-throttle \
    stress-ng --cpu 2 --timeout "${dur}s"
  ;;
memory-pressure)
  # 期望诊断：内存压力，PSI memory some/full 升高，可能 swap 或 kswapd 繁忙
  need stress-ng
  stress-ng --vm 2 --vm-bytes 90% --vm-keep --timeout "${dur}s"
  ;;
io-latency)
  # 期望诊断：磁盘饱和，iostat await / aqu-sz 高，biolatency 长尾，iowait 升高
  need fio
  dir=$(mktemp -d /var/tmp/perfdiag-io.XXXX)
  trap 'rm -rf "$dir"' EXIT
  fio --name=randwrite --directory="$dir" --rw=randwrite --bs=4k --size=1G \
    --ioengine=libaio --iodepth=64 --direct=1 --numjobs=4 --time_based --runtime="$dur" \
    --group_reporting >/dev/null
  ;;
net-loss)
  # 期望诊断：网络丢包，tcp_retrans 出现大量重传，sar ETCP retrans/s 升高
  need tc
  iface=${IFACE:-lo}
  tc qdisc add dev "$iface" root netem loss 5% delay 20ms
  trap 'tc qdisc del dev "$iface" root netem 2>/dev/null || true' EXIT
  echo "已在 $iface 注入 5% 丢包 + 20ms 延迟。请自行制造流量（例如 iperf3 或 curl 循环）。"
  sleep "$dur"
  ;;
syscall-storm)
  # 期望诊断：%sys 高，syscall_count 显示单个进程海量 syscall，context switch 激增
  need stress-ng
  stress-ng --switch "$ncpu" --timeout "${dur}s"
  ;;
*)
  echo "用法: $0 {cpu-saturation|cgroup-throttle|memory-pressure|io-latency|net-loss|syscall-storm} [秒]" >&2
  exit 2
  ;;
esac
