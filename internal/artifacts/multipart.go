package artifacts

import (
	"bytes"
	"io"
	"mime"
	"mime/multipart"
)

// multipartBoundary returns the boundary of a multipart/form-data content type,
// or "" for anything else.
func multipartBoundary(contentType string) string {
	mediaType, params, err := mime.ParseMediaType(contentType)
	if err != nil || mediaType != "multipart/form-data" {
		return ""
	}
	return params["boundary"]
}

// splitMultipart returns one sample per uploaded file, plus one per form field
// of at least minField bytes. Small fields are left out because they are form
// values, such as credentials, that the request event already carries. A body
// that is not multipart, or that cannot be parsed, stays one sample.
func splitMultipart(sample Sample, minField int64) []Sample {
	if sample.Source != SourceHTTPBody {
		return []Sample{sample}
	}
	boundary := multipartBoundary(sample.ContentType)
	if boundary == "" {
		return []Sample{sample}
	}

	var parts []Sample
	reader := multipart.NewReader(bytes.NewReader(sample.Data), boundary)
	for len(parts) < maxPartsPerBody {
		part, err := reader.NextRawPart()
		// Only the final boundary gives a bare io.EOF; a body that stops early
		// gives an error that wraps it.
		if err == io.EOF {
			return parts
		}
		if err != nil {
			break
		}
		data, err := io.ReadAll(part)
		name, isFile := uploadName(part)
		if len(data) > 0 && (isFile || int64(len(data)) >= minField) {
			artifact := sample
			artifact.Data = data
			artifact.Truncated = err != nil
			artifact.Name = name
			artifact.ContentType = part.Header.Get("Content-Type")
			if isFile {
				artifact.Source = SourceHTTPUpload
			}
			parts = append(parts, artifact)
		}
		if err != nil {
			break
		}
	}
	if len(parts) == 0 && int64(len(sample.Data)) >= minField {
		return []Sample{sample}
	}
	return parts
}

// uploadName returns the file name exactly as the client sent it, including any
// path, and whether the part is a file at all.
func uploadName(part *multipart.Part) (string, bool) {
	_, params, err := mime.ParseMediaType(part.Header.Get("Content-Disposition"))
	if err != nil {
		return "", false
	}
	name, ok := params["filename"]
	return name, ok
}
