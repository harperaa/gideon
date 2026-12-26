package trace

import "strings"

const (
	dnsPort        = 53
	dnsHeaderBytes = 12
	maxDNSName     = 253
)

// questionName returns the name that a DNS query asks for, or "" when the
// payload is not a query. It handles only what a client sends: one question
// without compression.
func questionName(payload []byte) string {
	if len(payload) < dnsHeaderBytes {
		return ""
	}
	isResponse := payload[2]&0x80 != 0
	opcode := payload[2] >> 3 & 0x0f
	questions := int(payload[4])<<8 | int(payload[5])
	if isResponse || opcode != 0 || questions != 1 {
		return ""
	}
	var labels []string
	total := 0
	for rest := payload[dnsHeaderBytes:]; len(rest) > 0; {
		length := int(rest[0])
		if length == 0 {
			// The type and class of the question follow the name.
			if len(rest) < 5 {
				return ""
			}
			return strings.Join(labels, ".")
		}
		if total += length + 1; length > 63 || total > maxDNSName+1 || len(rest) <= length {
			return ""
		}
		label := rest[1 : 1+length]
		for _, c := range label {
			if c <= ' ' || c > '~' || c == '.' {
				return ""
			}
		}
		labels = append(labels, string(label))
		rest = rest[1+length:]
	}
	return ""
}

// asDNSQuery turns a transfer to port 53 whose payload is a DNS query into a
// dns_query. It returns nil for everything else.
func (e *Event) asDNSQuery() *Event {
	if (e.Class != ClassNetSendto && e.Class != ClassNetConnect) || e.Port != dnsPort {
		return nil
	}
	payload := e.Payload
	name := questionName(payload)
	if name == "" && len(payload) > 2 {
		// Over TCP, the length comes first.
		name = questionName(payload[2:])
	}
	if name == "" {
		return nil
	}
	query := *e
	query.Class, query.Name, query.Payload = ClassDNSQuery, name, nil
	return &query
}
