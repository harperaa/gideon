package artifacts

import (
	"bytes"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"

	"github.com/glaslos/ssdeep"
)

func init() {
	// Without it the library refuses inputs up to 4 KiB, the size of most
	// scripts. Set once here because the library reads it without a lock.
	ssdeep.Force = true
}

// digest describes content by what it is, not by what the client claimed.
type digest struct {
	SHA256   string
	MD5      string
	SSDeep   string
	Size     int64
	MimeType string
}

func computeDigest(data []byte) digest {
	sha := sha256.Sum256(data)
	// MD5 is an identifier for looking samples up elsewhere, not a protection.
	md := md5.Sum(data)
	d := digest{
		SHA256:   hex.EncodeToString(sha[:]),
		MD5:      hex.EncodeToString(md[:]),
		Size:     int64(len(data)),
		MimeType: sniffMimeType(data),
	}
	if fuzzy, err := ssdeep.FuzzyBytes(data); err == nil {
		d.SSDeep = fuzzy
	}
	return d
}

// magicTypes covers formats that are common in captures and that
// http.DetectContentType reports as application/octet-stream or text/plain.
var magicTypes = []struct {
	magic    string
	mimeType string
}{
	{"\x7fELF", "application/x-elf"},
	{"MZ", "application/vnd.microsoft.portable-executable"},
	{"\xcf\xfa\xed\xfe", "application/x-mach-binary"},
	{"\xce\xfa\xed\xfe", "application/x-mach-binary"},
	{"\xfd7zXZ\x00", "application/x-xz"},
	{"BZh", "application/x-bzip2"},
	{"7z\xbc\xaf\x27\x1c", "application/x-7z-compressed"},
	{"\xca\xfe\xba\xbe", "application/java-vm"},
	{"<?php", "text/x-php"},
}

func sniffMimeType(data []byte) string {
	for _, candidate := range magicTypes {
		if bytes.HasPrefix(data, []byte(candidate.magic)) {
			return candidate.mimeType
		}
	}
	if bytes.HasPrefix(data, []byte("#!")) {
		return scriptMimeType(data)
	}
	mimeType, _, _ := strings.Cut(http.DetectContentType(data), ";")
	return mimeType
}

func scriptMimeType(data []byte) string {
	line, _, _ := bytes.Cut(data[:min(len(data), 128)], []byte("\n"))
	switch {
	case bytes.Contains(line, []byte("python")):
		return "text/x-python"
	case bytes.Contains(line, []byte("perl")):
		return "text/x-perl"
	case bytes.Contains(line, []byte("php")):
		return "text/x-php"
	case bytes.Contains(line, []byte("sh")):
		return "text/x-shellscript"
	default:
		return "text/plain"
	}
}
