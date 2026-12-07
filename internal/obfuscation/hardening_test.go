package obfuscation

import (
	"testing"
	"time"
)

func TestPaddingRandomModeBadConfigNoPanic(t *testing.T) {
	// MaxPadding < MinPadding must not panic rng.Intn.
	p := NewPadder(&PaddingConfig{Enabled: true, Mode: "random", MinPadding: 100, MaxPadding: 10})
	_ = p.Pad([]byte("hello")) // would panic before the guard
}

func TestDecoyIntervalEqualBoundsNoPanic(t *testing.T) {
	// MinInterval == MaxInterval must not panic rng.Int63n.
	d := NewDecoyGenerator(&DecoyConfig{
		Enabled:     true,
		MinInterval: time.Second,
		MaxInterval: time.Second,
		MinSize:     64,
		MaxSize:     64,
	}, nil)
	_ = d.nextInterval() // would panic before the guard
}
