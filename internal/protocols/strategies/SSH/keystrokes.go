package SSH

import (
	"io"

	"github.com/gliderlabs/ssh"
	"github.com/harperaa/gideon/v3/internal/tracer"
)

// typedInput counts what the terminal removes from a line while the client
// edits it. It changes nothing in either direction.
type typedInput struct {
	io.ReadWriter
	// interactive is set when the client asked for a terminal. It then sends
	// every key at once instead of editing the line itself.
	interactive bool
	backspaces  int
}

func newTypedInput(sess ssh.Session) *typedInput {
	_, _, interactive := sess.Pty()
	return &typedInput{ReadWriter: sess, interactive: interactive}
}

func (t *typedInput) Read(p []byte) (int, error) {
	n, err := t.ReadWriter.Read(p)
	for _, key := range p[:n] {
		if key == '\b' || key == 0x7f {
			t.backspaces++
		}
	}
	return n, err
}

// take returns the count since the last call, or nil when the client does not
// send single keys.
func (t *typedInput) take() *tracer.Keystrokes {
	keystrokes := &tracer.Keystrokes{Backspaces: t.backspaces}
	t.backspaces = 0
	if !t.interactive {
		return nil
	}
	return keystrokes
}
