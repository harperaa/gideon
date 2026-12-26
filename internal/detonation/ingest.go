package detonation

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/harperaa/gideon/v3/internal/artifacts"
	"github.com/harperaa/gideon/v3/internal/detonation/agentreport"
	"github.com/harperaa/gideon/v3/internal/detonation/trace"
	"github.com/harperaa/gideon/v3/internal/safefile"
	"github.com/harperaa/gideon/v3/internal/tracer"
)

// captureTimeout limits the wait for one dropped file to be stored.
const captureTimeout = 30 * time.Second

// drop is a collected file whose content matched its name.
type drop struct {
	sha256 string
	size   int64
	path   string // as the agent reported it
}

// readOutput checks everything a runner left in its output directory. It
// returns nothing of an output that breaks one rule. Its errors never contain
// text from the output.
func readOutput(root *os.Root, sample, traceMode string) (*agentreport.Report, []drop, error) {
	names, err := listLimited(root, 3)
	if err != nil {
		return nil, nil, err
	}
	hasFiles := false
	for _, name := range names {
		switch name {
		case agentreport.FileName:
		case agentreport.FilesDir:
			hasFiles = true
		case trace.FileName:
			if traceMode == TraceOff {
				return nil, nil, errors.New("output has a trace, but core.detonation.trace is off")
			}
		default:
			return nil, nil, errors.New("output has an unexpected entry")
		}
	}

	data, err := safefile.ReadRegular(root, agentreport.FileName, agentreport.MaxReportBytes)
	if err != nil {
		return nil, nil, outputError("report", err)
	}
	report, err := agentreport.Decode(data)
	if err != nil {
		return nil, nil, err
	}
	if report.SHA256 != sample {
		return nil, nil, errors.New("report describes another sample")
	}

	collected := make(map[string]string)
	for _, file := range report.Files {
		if file.Collected {
			collected[file.SHA256] = file.Path
		}
	}
	if !hasFiles {
		if len(collected) > 0 {
			return nil, nil, errors.New("output lacks the collected files")
		}
		return report, nil, nil
	}

	info, err := root.Lstat(agentreport.FilesDir)
	if err != nil || !info.IsDir() {
		return nil, nil, errors.New("collected files are not in a directory")
	}
	files, err := root.OpenRoot(agentreport.FilesDir)
	if err != nil {
		return nil, nil, errors.New("collected files cannot be read")
	}
	defer files.Close()
	names, err = listLimited(files, agentreport.MaxDrops)
	if err != nil {
		return nil, nil, err
	}
	if len(names) != len(collected) {
		return nil, nil, errors.New("collected files do not match the report")
	}
	var drops []drop
	var total int64
	for _, name := range names {
		path, ok := collected[name]
		if !ok {
			return nil, nil, errors.New("collected files do not match the report")
		}
		size, err := verifyDrop(files, name)
		if err != nil {
			return nil, nil, err
		}
		if total += size; total > agentreport.MaxDropTotalBytes {
			return nil, nil, errors.New("collected files are too large")
		}
		drops = append(drops, drop{sha256: name, size: size, path: path})
	}
	return report, drops, nil
}

// readTrace analyzes the trace of a run and returns it together with the bytes
// that were read. Unless a trace is required, a problem is only added to the
// report, and the result is nil when there is nothing to use.
func readTrace(root *os.Root, config TraceConfig, report *Report) (*trace.Result, []byte, error) {
	if config.Mode == TraceOff {
		return nil, nil, nil
	}
	required := config.Mode == TraceRequired
	data, cutOff, err := readStart(root, trace.FileName, config.MaxBytes)
	switch {
	case err != nil && required:
		return nil, nil, outputError("required trace", err)
	case errors.Is(err, safefile.ErrNotRegular):
		// No runner leaves a link or directory here by accident.
		return nil, nil, outputError("trace", err)
	case errors.Is(err, fs.ErrNotExist):
		report.addError("the run has no trace")
		return nil, nil, nil
	case err != nil:
		report.addError(outputError("trace", err).Error())
		return nil, nil, nil
	case cutOff && required:
		return nil, nil, outputError("required trace", safefile.ErrTooLarge)
	}
	result := trace.Analyze(data, cutOff, trace.Options{
		MaxEvents:       config.MaxEvents,
		MassFileChanges: config.MassFileChanges,
		MassFileWindow:  config.MassFileWindow,
	})
	if required {
		switch summary := result.Summary; {
		case summary.MalformedLines > 0:
			return nil, nil, errors.New("required trace has malformed lines")
		case summary.Events == 0:
			return nil, nil, errors.New("required trace has no events")
		case result.Incomplete:
			return nil, nil, errors.New("required trace is not complete or has too many events")
		}
	}
	return result, data, nil
}

// readStart returns up to maxBytes of a regular file, and whether it has more.
func readStart(root *os.Root, name string, maxBytes int64) ([]byte, bool, error) {
	file, _, err := safefile.OpenRegular(root, name)
	if err != nil {
		return nil, false, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(data)) > maxBytes {
		return data[:maxBytes], true, nil
	}
	return data, false, nil
}

// listLimited returns the names in root and fails when there are more than
// limit, without reading them all.
func listLimited(root *os.Root, limit int) ([]string, error) {
	dir, err := root.Open(".")
	if err != nil {
		return nil, errors.New("output cannot be read")
	}
	defer dir.Close()
	names, err := dir.Readdirnames(limit + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, errors.New("output cannot be read")
	}
	if len(names) > limit {
		return nil, errors.New("output has too many entries")
	}
	return names, nil
}

func verifyDrop(files *os.Root, name string) (int64, error) {
	file, _, err := safefile.OpenRegular(files, name)
	if err != nil {
		return 0, outputError("collected file", err)
	}
	defer file.Close()
	sum := sha256.New()
	size, err := io.Copy(sum, io.LimitReader(file, agentreport.MaxDropBytes+1))
	switch {
	case err != nil:
		return 0, outputError("collected file", err)
	case size > agentreport.MaxDropBytes:
		return 0, outputError("collected file", safefile.ErrTooLarge)
	case hex.EncodeToString(sum.Sum(nil)) != name:
		return 0, errors.New("collected file does not match its name")
	}
	return size, nil
}

func outputError(what string, err error) error {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return errors.New(what + " is missing")
	case errors.Is(err, safefile.ErrNotRegular):
		return errors.New(what + " is not a regular file")
	case errors.Is(err, safefile.ErrTooLarge):
		return errors.New(what + " is too large")
	default:
		return errors.New(what + " cannot be read")
	}
}

// collector passes events on and keeps them, so that storing a file can be
// waited for.
type collector struct {
	next   tracer.Tracer
	events chan tracer.Event
}

func (c *collector) TraceEvent(event tracer.Event) {
	c.next.TraceEvent(event)
	c.events <- event
}

// captureDrops puts the dropped files in the quarantine through artifact
// capture, the only way anything gets in there. They are not used in any other
// way.
func (c *Controller) captureDrops(root *os.Root, drops []drop, job *job, report *Report) {
	if len(drops) == 0 {
		return
	}
	// Room for one event per file, so that the worker never waits.
	stored := &collector{next: c.tracer, events: make(chan tracer.Event, len(drops))}
	config := c.config.Artifacts
	config.RateLimitRequests, config.RateLimitWindowSeconds = len(drops), 60
	config.QueueSize = len(drops)
	capturer, err := artifacts.New(config, stored)
	if err != nil {
		report.addError("dropped files were not stored: " + err.Error())
		return
	}
	defer capturer.Close(captureTimeout)

	for _, file := range drops {
		dropped := DroppedFile{SHA256: file.sha256, Size: file.size}
		if file.size > config.MaxArtifactBytes {
			report.addError("a dropped file is larger than maxArtifactBytes and was not stored")
		} else if event, err := captureDrop(root, capturer, stored, file, job.id); err != nil {
			report.addError(err.Error())
		} else {
			dropped.MimeType, dropped.Stored = event.MimeType, event.Stored
			if !event.Stored {
				report.addError("a dropped file was not stored: see the log")
			}
		}
		report.DroppedFiles = append(report.DroppedFiles, dropped)
	}
}

func captureDrop(root *os.Root, capturer *artifacts.Capturer, stored *collector, file drop, jobID string) (*tracer.Artifact, error) {
	data, err := safefile.ReadRegular(root, filepath.Join(agentreport.FilesDir, file.sha256), agentreport.MaxDropBytes)
	if err != nil {
		return nil, outputError("dropped file", err)
	}
	// The file was checked before, but a sandbox that is still alive could have
	// changed it.
	if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) != file.sha256 {
		return nil, errors.New("a dropped file changed while it was read")
	}
	if !capturer.Capture(artifacts.Sample{
		Origin: artifacts.Origin{Service: "gideon detonate", SessionID: jobID},
		Source: artifacts.SourceDetonationDrop,
		Data:   data,
		Name:   file.path,
	}) {
		return nil, errors.New("a dropped file was not accepted by artifact capture")
	}
	timer := time.NewTimer(captureTimeout)
	defer timer.Stop()
	select {
	case event := <-stored.events:
		return event.Artifact, nil
	case <-timer.C:
		return nil, errors.New("storing a dropped file took too long")
	}
}
