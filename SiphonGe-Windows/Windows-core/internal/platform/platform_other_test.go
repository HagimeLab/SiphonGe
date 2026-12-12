//go:build !windows

package platform

import (
	"errors"
	"net/netip"
	"testing"
)

func TestStubsReturnUnsupported(t *testing.T) {
	if _, err := Interfaces(); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("Interfaces: %v", err)
	}
	if _, err := DefaultRoutes(); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("DefaultRoutes: %v", err)
	}
	if err := AddRoute(1, netip.MustParsePrefix("0.0.0.0/1"), netip.IPv4Unspecified(), 1); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("AddRoute: %v", err)
	}
	if _, err := DelRoutes(1, netip.MustParsePrefix("0.0.0.0/1")); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("DelRoutes: %v", err)
	}
	if _, err := LUIDFromIndex(1); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("LUIDFromIndex: %v", err)
	}
}
