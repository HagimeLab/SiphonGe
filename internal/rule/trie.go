package rule

import "strings"

// ---- 域名后缀 trie（按标签反转，从右向左匹配）----

type domNode struct {
	children map[string]*domNode
	rule     int // -1 表示该节点不是规则终点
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
		child, ok := n.children[label]
		if !ok {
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
