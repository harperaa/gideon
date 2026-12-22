package textscan

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Bounds of Decode. They cap the work whatever the input looks like.
const (
	maxDecodeDepth      = 3
	maxDecodeCandidates = 256
	maxDecodedBytes     = 1 << 20
	minDecodedBytes     = 6
)

// Encodings of a Layer.
const (
	EncodingBase64 = "base64"
	EncodingHex    = "hex"
)

// Layer is content that was encoded inside other content.
type Layer struct {
	// Depth is 1 for content encoded once.
	Depth    int
	Encoding string
	Data     []byte
}

var (
	base64Pattern    = regexp.MustCompile(`[A-Za-z0-9+/_-]{16,}={0,2}`)
	hexPattern       = regexp.MustCompile(`\b(?:0x)?(?:[0-9a-fA-F]{2}){12,}\b`)
	hexEscapePattern = regexp.MustCompile(`(?:\\x[0-9a-fA-F]{2}){6,}`)
)

// Decode finds base64 and hex encoded content in text, and in what it decodes,
// up to three levels deep. It returns at most limit layers and only those that
// decode to text or to a known binary format.
func Decode(text string, limit int) []Layer {
	var layers []Layer
	seen := make(map[string]bool)
	candidates, total := 0, 0

	type input struct {
		text  string
		depth int
	}
	queue := []input{{text, 1}}
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]

		try := func(encoding, match string) bool {
			candidates++
			if candidates > maxDecodeCandidates || len(layers) >= limit || total >= maxDecodedBytes {
				return false
			}
			if len(match) > maxDecodedBytes {
				match = match[:maxDecodedBytes]
			}
			var data []byte
			if encoding == EncodingHex {
				data = decodeHex(match)
			} else {
				data = decodeBase64(match)
			}
			data = decodeUTF16(data)
			if len(data) < minDecodedBytes || !meaningful(data) || seen[string(data)] {
				return true
			}
			seen[string(data)] = true
			total += len(data)
			layers = append(layers, Layer{Depth: current.depth, Encoding: encoding, Data: data})
			if current.depth < maxDecodeDepth {
				queue = append(queue, input{string(data), current.depth + 1})
			}
			return true
		}
		// Hex digits are also valid base64, so hex goes first.
		scan(current.text, hexEscapePattern, func(m string) bool { return try(EncodingHex, m) })
		scan(current.text, hexPattern, func(m string) bool { return try(EncodingHex, m) })
		scan(current.text, base64Pattern, func(m string) bool { return try(EncodingBase64, m) })
	}
	return layers
}

func decodeHex(match string) []byte {
	match = strings.ReplaceAll(match, `\x`, "")
	match = strings.TrimPrefix(match, "0x")
	data, err := hex.DecodeString(match[:len(match)/2*2])
	if err != nil {
		return nil
	}
	return data
}

func decodeBase64(match string) []byte {
	match = strings.TrimRight(match, "=")
	encoding := base64.RawStdEncoding
	if strings.ContainsAny(match, "-_") {
		encoding = base64.RawURLEncoding
	}
	// A cut-off last group still leaves the complete ones.
	if len(match)%4 == 1 {
		match = match[:len(match)-1]
	}
	data, err := encoding.DecodeString(match)
	if err != nil {
		return nil
	}
	return data
}

// decodeUTF16 converts little-endian UTF-16 ASCII, which encoded PowerShell
// commands use, to plain ASCII. Anything else is returned unchanged.
func decodeUTF16(data []byte) []byte {
	if len(data) < 4 || len(data)%2 != 0 {
		return data
	}
	out := make([]byte, 0, len(data)/2)
	for i := 0; i < len(data); i += 2 {
		if data[i+1] != 0 || !printable(data[i]) {
			return data
		}
		out = append(out, data[i])
	}
	return out
}

var binaryMagics = [][]byte{
	[]byte("\x7fELF"), []byte("MZ"), []byte("\x1f\x8b\x08"), []byte("PK\x03\x04"),
}

// meaningful tells decoded content from random text that happens to be valid
// base64 or hex.
func meaningful(data []byte) bool {
	for _, magic := range binaryMagics {
		if len(data) >= 32 && bytes.HasPrefix(data, magic) {
			return true
		}
	}
	return IsText(data)
}

// IsText reports whether data is valid UTF-8 made up almost only of printable
// characters. Empty data is not text.
func IsText(data []byte) bool {
	if len(data) == 0 || !utf8.Valid(data) {
		return false
	}
	control := 0
	for _, b := range data {
		if b < 0x80 && !printable(b) {
			control++
		}
	}
	return control*50 <= len(data)
}

func printable(b byte) bool {
	return b == '\t' || b == '\n' || b == '\r' || (b >= 0x20 && b < 0x7f)
}

// Strings returns the runs of printable ASCII of at least minLength bytes, also
// those stored as little-endian UTF-16. It stops after maxBytes of output.
func Strings(data []byte, minLength, maxBytes int) (found []string, truncated bool) {
	total := 0
	add := func(run []byte) bool {
		if len(run) < minLength {
			return true
		}
		if total+len(run) > maxBytes {
			return false
		}
		total += len(run)
		found = append(found, string(run))
		return true
	}
	visible := func(b byte) bool { return b == '\t' || (b >= 0x20 && b < 0x7f) }

	start := 0
	for i := 0; i <= len(data); i++ {
		if i < len(data) && visible(data[i]) {
			continue
		}
		if !add(data[start:i]) {
			return found, true
		}
		start = i + 1
	}

	var wide []byte
	for i := 0; i+1 < len(data); {
		if visible(data[i]) && data[i+1] == 0 {
			wide = append(wide, data[i])
			i += 2
			continue
		}
		if !add(wide) {
			return found, true
		}
		wide = wide[:0]
		i++
	}
	return found, !add(wide)
}
