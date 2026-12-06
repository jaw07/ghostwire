package token

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
)

func TestGenerateRejectsValuesThatWouldTruncate(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	g := NewGenerator(priv, [32]byte{1})
	long := strings.Repeat("x", 256)
	bad := []*GeneratorOptions{
		{Roles: []string{"operator"}, MaxUses: 65536}, // would wrap to 0
		{Roles: []string{"operator"}, MaxUses: 70000},
		{Roles: []string{"operator"}, MaxUses: -1},
		{Roles: []string{long}},
		{Roles: []string{"operator"}, SuggestedName: long},
		{Roles: []string{"operator"}, Compartment: long},
		{Roles: make([]string, 256)},
	}
	for i, opts := range bad {
		if _, _, err := g.Generate(opts); err == nil {
			t.Errorf("case %d: expected an error", i)
		}
	}
	if _, tok, err := g.Generate(&GeneratorOptions{Roles: []string{"operator"}, MaxUses: 65535}); err != nil || tok.MaxUses != 65535 {
		t.Errorf("65535 uses: tok=%+v err=%v", tok, err)
	}
}
