//go:build !windows

package platform

// 非 Windows：没有事件订阅能力，调用方据此回退到定时探测。
func SubscribeEvents() (*Subscription, error) { return nil, ErrUnsupported }

// Subscription 是桩类型，保证签名一致。
type Subscription struct{}

func (s *Subscription) Events() <-chan Event { return nil }

func (s *Subscription) Dropped() uint64 { return 0 }

func (s *Subscription) Close() {}
