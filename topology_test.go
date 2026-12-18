package waysplice

import (
	"math/rand/v2"
	"testing"

	"github.com/stretchr/testify/require"
)

func BenchmarkValidateTopology(b *testing.B) {
	for _, c := range []struct {
		name          string
		members, hubs int
		shuffle       bool
	}{
		{"unlinked256", 256, 0, false},
		{"star32", 32, 1, false},
		{"star256", 256, 1, false},
		{"full128", 128, 128, false},
		{"full256", 256, 256, false},
		{"shuffled256", 256, 256, true},
	} {
		b.Run(c.name, func(b *testing.B) {
			f := newFixture(b, make([]string, c.members)...)
			for i := range c.hubs {
				for j := i + 1; j < c.members; j++ {
					f.link(i, j)
				}
			}
			if c.shuffle {
				rng := rand.New(rand.NewPCG(7, 23))
				for _, m := range f.cfg.Members {
					rng.Shuffle(len(m.Links), func(i, j int) { m.Links[i], m.Links[j] = m.Links[j], m.Links[i] })
				}
			}
			for b.Loop() {
				if err := f.cfg.Validate(f.cluster, PeerID{}); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestReciprocalNeighbors(t *testing.T) {
	f := newFixture(t, "", "", "")
	f.link(0, 2)
	f.link(0, 1)
	a, b, c := f.cfg.Members[0].ID, f.cfg.Members[1].ID, f.cfg.Members[2].ID
	view, err := f.cfg.compile(f.cluster, a)
	require.NoError(t, err)
	// Link order drives routing. Neither validation nor later host edits may reorder the compiled view.
	require.Equal(t, []PeerID{c, b}, f.cfg.Members[0].Links)
	f.cfg.Members[0].Links[0] = a
	require.Equal(t, []PeerID{c, b}, view.members[a].Links)
	for _, invalid := range [][]PeerID{{a, b, c}, {c, b, c}, {b}, {b, c, {1}}} {
		f.cfg.Members[0].Links = invalid
		require.ErrorContains(t, f.cfg.Validate(f.cluster, a), "invalid adjacency")
	}
}
