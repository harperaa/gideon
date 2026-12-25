package TCP

import (
	"bufio"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The Redis decoy reports an uptime that grows, in a reply that a Redis client
// can read: the length in its first line is right.
func TestRedisDecoy_Info(t *testing.T) {
	addr, _ := vncStartService(t, "../../../../configurations/services/tcp-6379-redis.yaml")
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(4*time.Second)))
	reader := bufio.NewReader(conn)
	uptime := func() int {
		_, err := conn.Write([]byte("INFO\r\n"))
		require.NoError(t, err)
		header, err := reader.ReadString('\n')
		require.NoError(t, err)
		length, err := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(header, "$"), "\r\n"))
		require.NoError(t, err)
		payload := make([]byte, length+2)
		_, err = io.ReadFull(reader, payload)
		require.NoError(t, err)
		text := string(payload)
		assert.True(t, strings.HasSuffix(text, "\r\n\r\n"))
		assert.Zero(t, reader.Buffered(), "nothing follows")
		assert.NotContains(t, text, "{{")
		assert.Regexp(t, `redis_version:[0-9]+\.[0-9]+\.[0-9]+\r\n`, text)
		match := regexp.MustCompile(`uptime_in_seconds:([0-9]+)\r\n`).FindStringSubmatch(text)
		require.NotNil(t, match)
		seconds, err := strconv.Atoi(match[1])
		require.NoError(t, err)
		return seconds
	}
	first := uptime()
	assert.Greater(t, first, 600, "the server does not look like it has just started")
	time.Sleep(1100 * time.Millisecond)
	assert.Greater(t, uptime(), first)
}
