package router

import (
	"hash/fnv"
	"sort"
	"strconv"
)

// lbRing 是 load-balance 的一致性哈希环（ketama 风格）。
//
// 为什么要环而不是 hash(key)%len(members)：后者在成员增减时会几乎重排全部映射，
// 已经粘住的连接会被大范围打散。环上每个成员放 64 个虚拟节点，成员变化只影响
// 相邻的那一小段，实测 4 → 5 个成员时只有约 20% 的 key 换节点。
type lbRing struct {
	fp   string   // 成员指纹，用来判断缓存是否失效
	keys []uint32 // 已排序的虚拟节点哈希
	vals []string // 与 keys 一一对应的成员名
}

const lbReplicas = 64

func newLBRing(list []string, fp string) *lbRing {
	r := &lbRing{fp: fp, keys: make([]uint32, 0, len(list)*lbReplicas), vals: make([]string, 0, len(list)*lbReplicas)}
	for _, m := range list {
		for i := 0; i < lbReplicas; i++ {
			r.keys = append(r.keys, lbHash(m+"#"+strconv.Itoa(i)))
			r.vals = append(r.vals, m)
		}
	}
	sort.Sort(r)
	return r
}

func (r *lbRing) Len() int           { return len(r.keys) }
func (r *lbRing) Less(i, j int) bool { return r.keys[i] < r.keys[j] }
func (r *lbRing) Swap(i, j int) {
	r.keys[i], r.keys[j] = r.keys[j], r.keys[i]
	r.vals[i], r.vals[j] = r.vals[j], r.vals[i]
}

func (r *lbRing) pick(key string) string {
	if r == nil || len(r.keys) == 0 {
		return ""
	}
	h := lbHash(key)
	i := sort.Search(len(r.keys), func(i int) bool { return r.keys[i] >= h })
	if i == len(r.keys) {
		i = 0
	}
	return r.vals[i]
}

// lbHash 是 FNV-1a 32 位。选择它是因为稳定、无依赖、分布够均匀；
// 换实现会让已有配置的落点整体变化，所以不要随手改。
func lbHash(s string) uint32 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(s))
	return h.Sum32()
}
