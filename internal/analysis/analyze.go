package analysis

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"

	"github.com/harperaa/gideon/v3/internal/textscan"
)

// Limits of one report. They bound its size and the work behind it.
const (
	minStringBytes = 6
	// maxTextBytes is how much text is searched for indicators and layers.
	maxTextBytes = 4 << 20

	maxReportedStrings     = 200
	maxReportedStringBytes = 256
	maxReportedIOCs        = 100
	maxReportedLayers      = 16
	maxLayerExcerptBytes   = 512
	maxExcerptBytes        = 2048
)

// analyze runs every check on data and fills in the content part of report. A
// check that fails or a deadline that passes leaves the rest of the report
// usable: the status becomes partial.
func analyze(ctx context.Context, data []byte, rules *Rules, report *Report) {
	report.Status = StatusComplete
	fail := func(err error) {
		report.Status = StatusPartial
		report.Errors = append(report.Errors, err.Error())
	}

	var text string
	collected := newCollector()
	for _, check := range []struct {
		name string
		run  func() error
	}{
		{"file type", func() error {
			report.FileType = detectType(data)
			return nil
		}},
		{"entropy", func() error {
			report.Entropy = entropy(data)
			return nil
		}},
		{"headers", func() error {
			var err error
			report.Binary, err = parseBinary(report.FileType.Type, data)
			return err
		}},
		{"strings", func() error {
			found, truncated := textscan.Strings(data, minStringBytes, maxTextBytes)
			collected.addStrings(found)
			report.StringsTruncated = truncated || len(found) > maxReportedStrings
			for _, s := range found[:min(len(found), maxReportedStrings)] {
				if len(s) > maxReportedStringBytes {
					report.StringsTruncated = true
				}
				report.Strings = append(report.Strings, display(s, maxReportedStringBytes))
			}
			if textscan.IsText(data) {
				text = string(data[:min(len(data), maxTextBytes)])
				report.Excerpt = display(text, maxExcerptBytes)
			} else {
				text = strings.Join(found, "\n")
			}
			return nil
		}},
		{"rules", func() error {
			var err error
			report.Rules, err = rules.scan(ctx, data)
			return err
		}},
		{"indicators", func() error {
			report.IOCs = textscan.Extract(text, maxReportedIOCs)
			collected.addText(text)
			return nil
		}},
		{"layers", func() error {
			return analyzeLayers(ctx, text, rules, report, collected)
		}},
	} {
		if ctx.Err() != nil {
			fail(errors.New(check.name + ": skipped, out of time"))
			continue
		}
		if err := check.run(); err != nil {
			fail(errors.New(check.name + ": " + err.Error()))
		}
	}
	report.Static = newStatic(report, collected)
}

// analyzeLayers decodes content hidden in text and checks it like the artifact.
func analyzeLayers(ctx context.Context, text string, rules *Rules, report *Report, collected *collector) error {
	known := make(map[textscan.IOC]bool)
	for _, ioc := range report.IOCs {
		known[ioc] = true
	}
	for i, layer := range textscan.Decode(text, maxReportedLayers) {
		hash := sha256.Sum256(layer.Data)
		result := Layer{
			Depth:    layer.Depth,
			Encoding: layer.Encoding,
			Size:     len(layer.Data),
			SHA256:   hex.EncodeToString(hash[:]),
			Type:     detectType(layer.Data).Type,
		}
		if textscan.IsText(layer.Data) {
			result.Excerpt = display(string(layer.Data), maxLayerExcerptBytes)
		}
		report.Layers = append(report.Layers, result)
		collected.addText(string(layer.Data))

		for _, ioc := range textscan.Extract(string(layer.Data), maxReportedIOCs) {
			if !known[ioc] && len(report.IOCs) < maxReportedIOCs {
				known[ioc] = true
				report.IOCs = append(report.IOCs, ioc)
			}
		}
		matches, err := rules.scan(ctx, layer.Data)
		if err != nil {
			return err
		}
		for _, match := range matches {
			match.Layer = i + 1
			report.Rules = append(report.Rules, match)
		}
	}
	return nil
}

// display returns the start of text, defanged and safe to show. It cuts before
// defanging, because only the start is needed, and again after it, because
// defanging makes text longer.
func display(text string, maxBytes int) string {
	text = text[:min(len(text), maxBytes)]
	return textscan.Clean(textscan.Defang(strings.ToValidUTF8(text, "")), maxBytes)
}
