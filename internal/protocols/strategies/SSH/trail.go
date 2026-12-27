package SSH

import (
	"slices"

	"github.com/harperaa/gideon/v3/internal/bait"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/harperaa/gideon/v3/internal/trail"

	"github.com/gliderlabs/ssh"
)

// trailLogin is the key in the context of a connection that logged in with the
// derived password of the credential trail.
type trailLogin struct{}

// SetTrail makes services started from now on accept the login of the credential
// trail, in addition to their own.
func (sshStrategy *SSHStrategy) SetTrail(credentialTrail *trail.Trail) {
	sshStrategy.trail = credentialTrail
}

// keepsHistory reports whether the answer of a rule goes into the history that a
// language model of the decoy gets. The note of the trail never does.
func keepsHistory(command parser.Command) bool { return command.Name != trail.NoteHandler }

// withTrailNote returns the files and the tracer for a session. Only one with the
// login of the trail has the note.
func withTrailNote(ctx ssh.Context, credentialTrail *trail.Trail, files []bait.AgentFile, tr tracer.Tracer) ([]bait.AgentFile, tracer.Tracer) {
	if credentialTrail == nil || ctx.Value(trailLogin{}) == nil {
		return files, tr
	}
	return append(slices.Clone(files), credentialTrail.Note()), credentialTrail.Watch(tr)
}
