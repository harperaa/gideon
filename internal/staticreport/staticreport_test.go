package staticreport

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The names are a contract with the consumers of the events.
func TestReport_JSONNames(t *testing.T) {
	encoded, err := json.Marshal(Report{}.Clean())
	require.NoError(t, err)
	assert.JSONEq(t, `{
		"fileType": "", "mimeType": "", "size": 0, "truncated": false,
		"sha256": "", "sha1": "", "md5": "", "ssdeep": "", "entropy": 0,
		"strings": [], "stringsTotal": 0,
		"iocs": {"urls": [], "ips": [], "domains": [], "emails": [], "keywords": []},
		"riskScore": 0, "riskReasons": [], "riskFactors": [],
		"analyzedAt": "0001-01-01T00:00:00Z", "analyzerVersion": ""
	}`, string(encoded))
}

func TestClean_BadBytes(t *testing.T) {
	bad := "a\x00b\x1b[31m\xff\xfe c\u202ed\r\ne\u200b\x7f"
	url := "ht\x01tp://evil.exam\xffple/\x00x"
	got := Report{
		FileType: bad, MimeType: bad, SSDeep: bad, AnalyzerVersion: bad,
		Strings:     []string{bad, "\x00\x01", url},
		IOCs:        IOCs{URLs: []string{url, url}, Domains: []string{"evil.example", "evil.example\x00"}, Keywords: []string{bad}},
		RiskReasons: []string{bad},
		RiskFactors: []RiskFactor{{Factor: bad, Points: 1}},
	}.Clean()

	const want = "ab[31m cd e"
	assert.Equal(t, want, got.FileType)
	assert.Equal(t, want, got.RiskFactors[0].Factor)
	assert.Equal(t, []string{want, "hxxp://evil[.]example/x"}, got.Strings, "a string without printable characters is left out")
	assert.Equal(t, []string{"hxxp://evil[.]example/x"}, got.IOCs.URLs, "duplicates are found after cleaning")
	assert.Equal(t, []string{"evil[.]example"}, got.IOCs.Domains)

	encoded, err := json.Marshal(got)
	require.NoError(t, err)
	assert.True(t, utf8.Valid(encoded))
	assert.NotContains(t, string(encoded), "\ufffd")
	assert.NotContains(t, string(encoded), `\u00`)
	assert.Equal(t, -1, strings.IndexFunc(string(encoded), unicode.IsControl))
	assert.Equal(t, got, got.Clean(), "cleaning twice changes nothing")
}

func TestClean_Limits(t *testing.T) {
	report := Report{RiskScore: 900}
	for i := range 2000 {
		report.Strings = append(report.Strings, strings.Repeat("é", 300))
		report.IOCs.URLs = append(report.IOCs.URLs, fmt.Sprintf("http://h%d.example/%s", i, strings.Repeat("x", 3000)))
		report.IOCs.IPs = append(report.IOCs.IPs, fmt.Sprintf("198.51.100.%d", i%256))
		report.RiskReasons = append(report.RiskReasons, "reason")
		report.RiskFactors = append(report.RiskFactors, RiskFactor{"factor", 1})
	}
	got := report.Clean()
	assert.Len(t, got.Strings, MaxStrings)
	assert.Equal(t, MaxStringChars, utf8.RuneCountInString(got.Strings[0]))
	assert.Equal(t, MaxStrings, got.StringsTotal)
	assert.Len(t, got.IOCs.URLs, MaxIOCs)
	assert.Equal(t, MaxIOCChars, utf8.RuneCountInString(got.IOCs.URLs[0]))
	assert.Len(t, got.IOCs.IPs, MaxIOCs)
	assert.Len(t, got.RiskReasons, MaxRiskFactors)
	assert.Len(t, got.RiskFactors, MaxRiskFactors)
	assert.Equal(t, MaxRiskScore, got.RiskScore)
	assert.Zero(t, Report{RiskScore: -1}.Clean().RiskScore)
	assert.Len(t, report.Strings, 2000, "the original is not changed")
}
