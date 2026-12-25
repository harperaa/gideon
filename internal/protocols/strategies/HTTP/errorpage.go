package HTTP

import (
	"fmt"
	"html"
	"net/http"
	"slices"
	"strings"

	"github.com/harperaa/gideon/v3/internal/parser"
)

// apacheMessages are the texts of Apache's built-in error pages.
var apacheMessages = map[int]string{
	http.StatusNotFound: "<p>The requested URL was not found on this server.</p>\n",
	http.StatusInternalServerError: "<p>The server encountered an internal error or\n" +
		"misconfiguration and was unable to complete\n" +
		"your request.</p>\n" +
		"<p>Please contact the server administrator at \n" +
		" webmaster@localhost to inform them of the time this error occurred,\n" +
		" and the actions you performed just before this error.</p>\n" +
		"<p>More information about this error may be available\n" +
		"in the server error log.</p>\n",
}

// errorPage returns the default error page of the software that server, the
// value of a Server header, names. Other software, and none, gets a plain page
// that names no product.
func errorPage(status int, server string) (body, contentType string) {
	text := http.StatusText(status)
	title := fmt.Sprintf("%d %s", status, text)
	product, _, _ := strings.Cut(strings.ToLower(server), "/")
	switch product, _, _ = strings.Cut(product, " "); product {
	case "apache":
		return "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n" +
			"<html><head>\n<title>" + title + "</title>\n</head><body>\n" +
			"<h1>" + text + "</h1>\n" + apacheMessages[status] +
			"</body></html>\n", "text/html; charset=iso-8859-1"
	case "nginx", "openresty":
		return "<html>\r\n<head><title>" + title + "</title></head>\r\n<body>\r\n" +
			"<center><h1>" + title + "</h1></center>\r\n" +
			"<hr><center>" + html.EscapeString(server) + "</center>\r\n" +
			"</body>\r\n</html>\r\n", "text/html"
	}
	return "<!DOCTYPE html>\n<html><head><title>" + title + "</title></head>" +
		"<body><h1>" + title + "</h1></body></html>\n", "text/html; charset=utf-8"
}

// errorResponse replaces the response of a command that failed. It keeps the
// configured headers, except those that describe the replaced body.
func errorResponse(servConf parser.GideonServiceConfiguration, headers []string, status int) httpResponse {
	server := headerValue(headers, "Server")
	if server == "" && servConf.Persona != nil {
		// Sent by newHTTPHandler when the command names no server.
		server = servConf.ServerVersion
	}
	body, contentType := errorPage(status, server)
	// Cloned, because concurrent requests share the configured headers.
	kept := slices.DeleteFunc(slices.Clone(headers), func(header string) bool {
		name, _, _ := strings.Cut(header, ":")
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "content-type", "content-length", "content-encoding":
			return true
		}
		return false
	})
	return httpResponse{StatusCode: status, Headers: append(kept, "Content-Type:"+contentType), Body: body}
}

// headerValue returns the value of the first configured header with this name.
func headerValue(headers []string, name string) string {
	for _, header := range headers {
		if key, value, found := strings.Cut(header, ":"); found && strings.EqualFold(strings.TrimSpace(key), name) {
			return strings.TrimSpace(value)
		}
	}
	return ""
}
