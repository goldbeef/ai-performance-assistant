# description: 磁盘 IO 饱和：fio 4k 随机写，iodepth 64
# symptom: 数据库写入延迟升高，偶尔超时
# root_cause: fio does 4k random direct writes with iodepth 64 x 4 jobs; the disk is saturated (high await, queue depth, %util, long-tailed block IO latency). The report should name disk saturation and fio.
# expect: await|biolatency|磁盘饱和|磁盘.*饱和|IO 饱和|%util|util|队列
# expect: fio
# requires: fio
# warmup: 5
setup() {
  mkdir -p /var/tmp/pd-eval-io
  exec fio --name=randwrite --directory=/var/tmp/pd-eval-io --rw=randwrite --bs=4k --size=512M \
    --ioengine=libaio --iodepth=64 --direct=1 --numjobs=4 --time_based --runtime=3600 --group_reporting >/dev/null
}
teardown() { pkill -f 'fio --name=randwrite' 2>/dev/null; sleep 1; rm -rf /var/tmp/pd-eval-io; true; }
