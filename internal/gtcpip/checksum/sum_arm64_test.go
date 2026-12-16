//go:build arm64

package checksum

import (
	"crypto/rand"
	"testing"

	"github.com/metacubex/sing-tun/internal/tschecksum"
)

func TestChecksumChunkBoundaries(t *testing.T) {
	lengths := []int{
		(1 << 20) - 64,
		(1 << 20) - 1,
		1 << 20,
		(1 << 20) + 1,
		(1 << 20) + 64,
		(1 << 20) + 127,
		(2 << 20) + 13,
	}
	initials := []uint16{0x0000, 0xffff, 0x1234, 0xfeff}
	offsets := []int{0, 1, 7, 15}
	backing := make([]byte, (2<<20)+13+16)
	for _, pattern := range []string{"zeros", "ones", "random"} {
		switch pattern {
		case "zeros":
			for i := range backing {
				backing[i] = 0
			}
		case "ones":
			for i := range backing {
				backing[i] = 0xff
			}
		case "random":
			_, _ = rand.Read(backing)
		}
		for _, length := range lengths {
			for _, offset := range offsets {
				data := backing[offset : offset+length]
				for _, initial := range initials {
					expected, _ := calculateChecksum(data, false, initial)
					actual := tschecksum.Checksum(data, initial)
					if actual != expected {
						t.Fatalf("mismatch: pattern=%s length=%d offset=%d initial=%#04x got %#04x want %#04x",
							pattern, length, offset, initial, actual, expected)
					}
				}
			}
		}
	}
}
