package rule

import (
	"sort"
	"strings"
)

// ---- 域名后缀 trie（按标签反转，从右向左匹配）----

// domNode 有两种形态：
//
//	编译期用 children（map），插入方便；
//	编译结束后 freeze 转成 kids（按标签字典序的切片），只读、省掉每个节点一个
//	map 头+bucket 的开销——十万级域名下这部分是 7MB 级别的差别。
type domNode struct {
	children map[string]*domNode
	kids     []domKid
	rule     int // -1 表示该节点不是规则终点
}

type domKid struct {
	label string
	node  *domNode
}

type domTrie struct {
	root *domNode
}

func newDomTrie() *domTrie {
	return &domTrie{root: &domNode{rule: -1}}
}

func (t *domTrie) insert(domain string, idx int) {
	domain = strings.TrimPrefix(domain, ".")
	if domain == "" {
		return
	}
	n := t.root
	end := len(domain)
	for end > 0 {
		start := strings.LastIndexByte(domain[:end], '.') + 1
		label := domain[start:end]
		if n.children == nil {
			n.children = make(map[string]*domNode, 2)
		}
		child, ok := n.children[label]
		if !ok {
			child = &domNode{rule: -1}
			n.children[label] = child
		}
		n = child
		if start == 0 {
			break
		}
		end = start - 1
	}
	if n.rule < 0 || idx < n.rule {
		n.rule = idx
	}
}

// freeze 把整棵树转成只读形态。只能在所有 insert 结束之后调用一次。
func (t *domTrie) freeze() {
	if t == nil || t.root == nil {
		return
	}
	t.root.freeze()
}

func (n *domNode) freeze() {
	if n.children != nil {
		kids := make([]domKid, 0, len(n.children))
		for k, v := range n.children {
			kids = append(kids, domKid{label: k, node: v})
		}
		if len(kids) > 1 {
			sort.Slice(kids, func(i, j int) bool { return kids[i].label < kids[j].label })
		}
		n.kids = kids
		n.children = nil
	}
	for i := range n.kids {
		n.kids[i].node.freeze()
	}
}

// find 找子节点：冻结后走二分，冻结前走 map。
func (n *domNode) find(label string) *domNode {
	if n.kids != nil {
		lo, hi := 0, len(n.kids)
		for lo < hi {
			mid := int(uint(lo+hi) >> 1)
			switch {
			case n.kids[mid].label < label:
				lo = mid + 1
			case n.kids[mid].label > label:
				hi = mid
			default:
				return n.kids[mid].node
			}
		}
		return nil
	}
	return n.children[label]
}

// lookup 返回路径上所有终结点中的最小下标，-1 表示未命中。
// 调用方需保证 domain 已小写。
func (t *domTrie) lookup(domain string) int {
	if domain == "" {
		return -1
	}
	best := -1
	n := t.root
	end := len(domain)
	for end > 0 {
		start := strings.LastIndexByte(domain[:end], '.') + 1
		label := domain[start:end]
		child := n.find(label)
		if child == nil {
			return best
		}
		n = child
		if n.rule >= 0 && (best < 0 || n.rule < best) {
			best = n.rule
		}
		if start == 0 {
			break
		}
		end = start - 1
	}
	return best
}

// ---- IP 前缀树（按位）----

type radixNode struct {
	child [2]*radixNode
	rule  int
}

type radixTrie struct {
	root *radixNode
}

func newRadixTrie() *radixTrie {
	return &radixTrie{root: &radixNode{rule: -1}}
}

func bitAt(b []byte, i int) int {
	return int(b[i>>3]>>(7-uint(i&7))) & 1
}

func (t *radixTrie) insert(ip []byte, prefix, idx int) {
	n := t.root
	maxBits := len(ip) * 8
	if prefix > maxBits {
		prefix = maxBits
	}
	for i := 0; i < prefix; i++ {
		b := bitAt(ip, i)
		if n.child[b] == nil {
			n.child[b] = &radixNode{rule: -1}
		}
		n = n.child[b]
	}
	if n.rule < 0 || idx < n.rule {
		n.rule = idx
	}
}

// lookup 返回所有匹配前缀中的最小下标。
func (t *radixTrie) lookup(ip []byte) int {
	n := t.root
	best := -1
	if n.rule >= 0 {
		best = n.rule
	}
	for i := 0; i < len(ip)*8; i++ {
		n = n.child[bitAt(ip, i)]
		if n == nil {
			return best
		}
		if n.rule >= 0 && (best < 0 || n.rule < best) {
			best = n.rule
		}
	}
	return best
}
