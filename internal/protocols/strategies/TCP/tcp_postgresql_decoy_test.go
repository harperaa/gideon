package TCP

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestPostgreSQLDecoy_CapturesPassword drives a client login against the static
// PostgreSQL decoy: SSLRequest, StartupMessage, PasswordMessage.
func TestPostgreSQLDecoy_CapturesPassword(t *testing.T) {
	addr, tr := vncStartService(t, "../../../../configurations/services/decoys/tcp-5432-postgresql.yaml")
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(4*time.Second)))

	// message prefixes payload with an optional type byte and its length.
	message := func(kind string, payload string) []byte {
		out := binary.BigEndian.AppendUint32([]byte(kind), uint32(len(payload)+4))
		return append(out, payload...)
	}
	exchange := func(request []byte, size int) string {
		_, err := conn.Write(request)
		require.NoError(t, err)
		reply := make([]byte, size)
		_, err = io.ReadFull(conn, reply)
		require.NoError(t, err)
		return string(reply)
	}

	assert.Equal(t, "N", exchange(message("", "\x04\xd2\x16\x2f"), 1))
	startup := message("", "\x00\x03\x00\x00user\x00admin\x00database\x00orders\x00\x00")
	assert.Equal(t, "R\x00\x00\x00\x08\x00\x00\x00\x03", exchange(startup, 9))

	_, err = conn.Write(message("p", "letmein\x00"))
	require.NoError(t, err)
	reply, err := io.ReadAll(conn) // the decoy closes after the error
	require.NoError(t, err)
	require.Greater(t, len(reply), 5)
	assert.Equal(t, byte('E'), reply[0])
	assert.Equal(t, len(reply)-1, int(binary.BigEndian.Uint32(reply[1:5])), "length field must match the message")
	assert.Contains(t, string(reply), "C28P01\x00")

	require.Eventually(t, func() bool {
		tr.mu.Lock()
		defer tr.mu.Unlock()
		for _, event := range tr.events {
			if event.Handler == "password_attempt" {
				return assert.Contains(t, event.Command, "letmein")
			}
		}
		return false
	}, 2*time.Second, 10*time.Millisecond)
}
