package SSH

import (
	"io"
	"testing"

	"github.com/gliderlabs/ssh"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type terminalSession struct{ *mockSession }

func (terminalSession) Pty() (ssh.Pty, <-chan ssh.Window, bool) { return ssh.Pty{}, nil, true }

func TestTypedInput(t *testing.T) {
	const input = "ixx\x7f\bd\n"
	typed := newTypedInput(terminalSession{&mockSession{readBuf: []byte(input)}})
	buffer := make([]byte, 64)
	n, err := typed.Read(buffer)
	require.NoError(t, err)
	assert.Equal(t, input, string(buffer[:n]), "the input stays as it is")
	assert.Equal(t, &tracer.Keystrokes{Backspaces: 2}, typed.take())
	assert.Equal(t, &tracer.Keystrokes{}, typed.take(), "each line has its own count")
	_, err = io.WriteString(typed, "reply")
	assert.NoError(t, err)

	typed = newTypedInput(&mockSession{readBuf: []byte(input)})
	_, err = typed.Read(buffer)
	require.NoError(t, err)
	assert.Nil(t, typed.take(), "a client without a terminal edits lines itself")
}
