package tools

import (
	"errors"
	"strings"
	"testing"
)

const slabinfoBloat = `slabinfo - version: 2.1
# name            <active_objs> <num_objs> <objsize> <objperslab> <pagesperslab> : tunables <limit> <batchcount> <sharedfactor> : slabdata <active_slabs> <num_slabs> <sharedavail>
kmalloc-192       192360 192360    192   21    1 : tunables    0    0    0 : slabdata   9160   9160      0
dentry           4020261 4020261    192   21    1 : tunables    0    0    0 : slabdata 191441 191441      0
ext4_inode_cache    7695   7695   1176   27    8 : tunables    0    0    0 : slabdata    285    285      0
`

func TestParseSlabinfo(t *testing.T) {
	c := parseSlabinfo(slabinfoBloat, 4096)
	if len(c) != 3 || c[0].name != "dentry" || c[0].objs != 4020261 || c[0].bytes != 191441*4096 {
		t.Fatalf("got %+v", c)
	}
	if c[1].name != "kmalloc-192" || c[2].bytes != 285*8*4096 {
		t.Errorf("order or size wrong: %+v", c)
	}
}

func TestParseDentryState(t *testing.T) {
	d, ok := parseDentryState("4020028\t4014697\t45\t0\t4003003\t0\n")
	if !ok || d.total != 4020028 || d.unused != 4014697 || d.negative != 4003003 {
		t.Errorf("got %+v %v", d, ok)
	}
	if d, _ := parseDentryState("100 50 45 0 0 0\n"[:9]); d.negative != -1 {
		t.Errorf("old kernel without the negative field: got %d, want -1", d.negative)
	}
}

func TestSlabAnalysisBloat(t *testing.T) {
	mem := map[string]int64{"MemTotal": 3911224, "Slab": 895232, "SReclaimable": 790112, "SUnreclaim": 105120}
	in := slabInputs{caches: parseSlabinfo(slabinfoBloat, 4096), dent: dentryState{4020028, 4014697, 4003003}, haveDent: true}
	out := slabAnalysis(mem, mem, 5, in)
	for _, want := range []string{
		"kernel slab holds 22.9% of RAM",
		"slab cache dentry alone holds 19.6% of RAM",
		"4003003 negative dentries",
		"Growth over 5s: Slab +0.00 MB/s",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "kmalloc-192 alone") {
		t.Errorf("a 0.9%% cache is flagged:\n%s", out)
	}
}

func TestSlabAnalysisHealthyAndLeak(t *testing.T) {
	mem := map[string]int64{"MemTotal": 4000000, "Slab": 200000, "SReclaimable": 120000, "SUnreclaim": 80000}
	in := slabInputs{err: errors.New("permission denied"), dent: dentryState{50000, 40000, 3000}, haveDent: true}
	out := slabAnalysis(mem, mem, 5, in)
	if !strings.Contains(out, "[ok] kernel slab is small and steady") || !strings.Contains(out, "needs root") {
		t.Errorf("healthy host:\n%s", out)
	}
	later := map[string]int64{"MemTotal": 4000000, "Slab": 230720, "SReclaimable": 120000, "SUnreclaim": 110720}
	if out := slabAnalysis(mem, later, 10, in); !strings.Contains(out, "unreclaimable slab is growing at 3.0 MB/s") {
		t.Errorf("growing SUnreclaim not flagged:\n%s", out)
	}
}
