//go:build fuzz

package portshare

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"

	"github.com/stretchr/testify/require"
)

func FuzzMeshDatagramQueue(f *testing.F) {
	f.Add([]byte{0, 1, 2, 3, 0x80, 0xff, 0, 0x81})
	f.Add(bytes.Repeat([]byte{1}, branchQueueSize+1))
	f.Fuzz(func(t *testing.T, ops []byte) {
		mesh := newMeshSocket(&UDP{})
		src := &net.UDPAddr{Port: 1234}
		buf := make([]byte, meshBufferSize+1)
		dst := make([]byte, 2048)
		sizes := [...]int{32, 1200, meshBufferSize, meshBufferSize + 1}
		var pending [][]byte
		for i, op := range ops[:min(len(ops), 4*branchQueueSize)] {
			if op&0x80 == 0 {
				binary.BigEndian.PutUint32(buf, uint32(i))
				packet := buf[:sizes[op&3]]
				mesh.deliverShort(packet, src)
				if len(pending) < branchQueueSize {
					pending = append(pending, bytes.Clone(packet))
				}
			} else if len(pending) != 0 {
				size := int(op&0x7f) * 16
				n, _, err := mesh.ReadFrom(dst[:size])
				require.NoError(t, err)
				want := pending[0]
				require.Equal(t, want[:min(len(want), size)], dst[:n])
				pending = pending[1:]
			}
			require.Len(t, mesh.in, len(pending))
		}
		require.NoError(t, mesh.Close())
		require.Empty(t, mesh.in)
	})
}
