// Package staticreport defines the structured result of the static analysis of
// one artifact, which the analysis worker stores and events carry.
//
// It is a package of its own because the worker must not depend on the tracer,
// which opens network connections.
package staticreport

import (
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/harperaa/gideon/v3/internal/textscan"
)

// Limits of the lists in a Report, and of the characters in their entries.
const (
	MaxStrings     = 500
	MaxStringChars = 200
	// MaxIOCs applies to each list of indicators.
	MaxIOCs        = 100
	MaxIOCChars    = 1200
	MaxRiskFactors = 40
	MaxRiskScore   = 100

	maxLabelChars = 200
)

// Report is the structured result of a static analysis. Its strings and
// indicators come from the artifact, so they are untrusted even after Clean.
// URLs, addresses and domains are defanged.
type Report struct {
	// FileType describes the format found in the content.
	FileType string `json:"fileType"`
	MimeType string `json:"mimeType"`
	// Size is the number of bytes captured, which the hashes cover.
	Size int64 `json:"size"`
	// Truncated is set when only the first Size bytes of the file were captured.
	// The hashes are then not those of the complete file.
	Truncated bool   `json:"truncated"`
	SHA256    string `json:"sha256"`
	SHA1      string `json:"sha1"`
	MD5       string `json:"md5"`
	SSDeep    string `json:"ssdeep"`
	// Entropy is the Shannon entropy in bits per byte, from 0 to 8.
	Entropy float64 `json:"entropy"`
	// Strings holds the first printable strings, and StringsTotal counts all.
	Strings      []string `json:"strings"`
	StringsTotal int      `json:"stringsTotal"`
	IOCs         IOCs     `json:"iocs"`
	// RiskScore is the sum of the points of RiskFactors, at most MaxRiskScore.
	RiskScore int `json:"riskScore"`
	// RiskReasons explains each entry of RiskFactors in words.
	RiskReasons     []string     `json:"riskReasons"`
	RiskFactors     []RiskFactor `json:"riskFactors"`
	AnalyzedAt      time.Time    `json:"analyzedAt"`
	AnalyzerVersion string       `json:"analyzerVersion"`
}

// IOCs holds distinct indicators.
type IOCs struct {
	URLs    []string `json:"urls"`
	IPs     []string `json:"ips"`
	Domains []string `json:"domains"`
	Emails  []string `json:"emails"`
	// Keywords has the form "category:keyword".
	Keywords []string `json:"keywords"`
}

// RiskFactor is one part of the risk score.
type RiskFactor struct {
	Factor string `json:"factor"`
	Points int    `json:"points"`
}

// Clean returns a copy that is safe to encode and display: valid UTF-8 without
// control characters, defanged, with every limit applied and no nil list.
// Cleaning a report twice changes nothing.
func (r Report) Clean() Report {
	r.FileType = printable(r.FileType, maxLabelChars)
	r.MimeType = printable(r.MimeType, maxLabelChars)
	r.SHA256 = printable(r.SHA256, maxLabelChars)
	r.SHA1 = printable(r.SHA1, maxLabelChars)
	r.MD5 = printable(r.MD5, maxLabelChars)
	r.SSDeep = printable(r.SSDeep, maxLabelChars)
	r.AnalyzerVersion = printable(r.AnalyzerVersion, maxLabelChars)

	r.Strings = cleanList(r.Strings, MaxStrings, MaxStringChars)
	r.StringsTotal = max(r.StringsTotal, len(r.Strings))
	r.IOCs = IOCs{
		URLs:     distinct(r.IOCs.URLs),
		IPs:      distinct(r.IOCs.IPs),
		Domains:  distinct(r.IOCs.Domains),
		Emails:   distinct(r.IOCs.Emails),
		Keywords: distinct(r.IOCs.Keywords),
	}

	r.RiskScore = min(max(r.RiskScore, 0), MaxRiskScore)
	r.RiskReasons = cleanList(r.RiskReasons, MaxRiskFactors, maxLabelChars)
	factors := make([]RiskFactor, 0, min(len(r.RiskFactors), MaxRiskFactors))
	for _, factor := range r.RiskFactors[:min(len(r.RiskFactors), MaxRiskFactors)] {
		factors = append(factors, RiskFactor{Factor: printable(factor.Factor, maxLabelChars), Points: factor.Points})
	}
	r.RiskFactors = factors
	return r
}

func distinct(values []string) []string {
	seen := make(map[string]bool)
	out := make([]string, 0, min(len(values), MaxIOCs))
	for _, value := range values {
		value = cleanText(value, MaxIOCChars)
		if value == "" || seen[value] {
			continue
		}
		if len(out) == MaxIOCs {
			break
		}
		seen[value] = true
		out = append(out, value)
	}
	return out
}

func cleanList(values []string, limit, maxChars int) []string {
	out := make([]string, 0, min(len(values), limit))
	for _, value := range values {
		if len(out) == limit {
			break
		}
		if value = cleanText(value, maxChars); value != "" {
			out = append(out, value)
		}
	}
	return out
}

// cleanText removes unsafe characters before it defangs, because they could
// hide a URL. Defanging makes text longer, so the limit is applied again.
func cleanText(text string, maxChars int) string {
	return printable(textscan.Defang(printable(text, maxChars)), maxChars)
}

// printable drops invalid UTF-8 and every character that is not printable, such
// as control and formatting characters. White space becomes a space. The result
// has at most maxChars characters.
func printable(text string, maxChars int) string {
	var out strings.Builder
	chars := 0
	for _, r := range text {
		if chars == maxChars {
			break
		}
		if r == '\t' || r == '\n' {
			r = ' '
		}
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			continue
		}
		out.WriteRune(r)
		chars++
	}
	return strings.TrimSpace(out.String())
}
