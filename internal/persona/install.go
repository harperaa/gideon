package persona

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
)

// The "{{.Install.X}}" variables. They depend only on the installation and on
// their label, so a value is the same in every file and after every restart,
// and different on every installation.

// digest returns bytes that depend on the installation and the label.
func digest(install, kind, label string) [32]byte {
	return sha256.Sum256(fmt.Appendf(nil, "%q %q %q", install, kind, label))
}

func randomFor(install, kind, label string) *rand.Rand {
	return rand.New(rand.NewChaCha8(digest(install, kind, label)))
}

// number returns a number from 0 to n-1.
func (p *Persona) number(label string, n int) int {
	return randomFor(p.Install, "number", label).IntN(n)
}

// addressRoles are the labels of {{.Install.IP.X}}. A fixed list makes sure
// that two of them never get the same address.
var addressRoles = []string{"self", "admin", "db", "backup", "app", "node", "pod"}

// installValues maps the kind of a variable to its generator. The label is the
// part after the kind.
var installValues = map[string]func(p *Persona, label string) (string, error){
	"UUID": func(p *Persona, label string) (string, error) {
		id := digest(p.Install, "uuid", label)
		// The version and variant of a random UUID.
		id[6], id[8] = id[6]&0x0f|0x40, id[8]&0x3f|0x80
		text := hex.EncodeToString(id[:16])
		return strings.Join([]string{text[:8], text[8:12], text[12:16], text[16:20], text[20:]}, "-"), nil
	},
	"Hex12": hexValue(12),
	"Hex32": hexValue(32),
	"Hex40": hexValue(40),
	"Hex64": hexValue(64),
	"PID": func(p *Persona, label string) (string, error) {
		return fmt.Sprint(400 + p.number("pid/"+label, 3200)), nil
	},
	// Always four digits, so that it also fits into columns and longer numbers.
	"Digits4": func(p *Persona, label string) (string, error) {
		return fmt.Sprint(1000 + p.number("digits/"+label, 9000)), nil
	},
	// What Kubernetes adds to the name of a deployment.
	"PodSuffix": func(p *Persona, label string) (string, error) {
		const alphabet = "bcdfghjklmnpqrstvwxz2456789"
		random := randomFor(p.Install, "pod", label)
		var suffix [15]byte
		for i := range suffix {
			suffix[i] = alphabet[random.IntN(len(alphabet))]
		}
		suffix[9] = '-'
		return string(suffix[:]), nil
	},
	"IP": (*Persona).address,
	"Host": func(p *Persona, label string) (string, error) {
		return p.host(label), nil
	},
	"NetBIOS": func(p *Persona, label string) (string, error) {
		return netBIOSName(p.host(label)), nil
	},
	"Password": func(p *Persona, label string) (string, error) {
		return InventPassword(randomFor(p.Install, "password", label).IntN), nil
	},
	// The label is the list: {{.Install.Pick.backup_archive}}.
	"Pick": func(p *Persona, label string) (string, error) {
		items := strings.Split(label, "_")
		return items[p.number("pick/"+label, len(items))], nil
	},
}

func hexValue(n int) func(p *Persona, label string) (string, error) {
	return func(p *Persona, label string) (string, error) {
		id := digest(p.Install, "hex", label)
		return hex.EncodeToString(id[:])[:n], nil
	}
}

// installValue returns the value of {{.Install.<path>}}.
func (p *Persona) installValue(path string) (string, error) {
	kind, label, _ := strings.Cut(path, ".")
	generate, known := installValues[kind]
	if !known {
		return "", fmt.Errorf("unknown variable {{.Install.%s}}, available: %s", path, strings.Join(slices.Sorted(maps.Keys(installValues)), ", "))
	}
	if label == "" || strings.Contains(label, ".") {
		return "", fmt.Errorf("variable {{.Install.%s}} needs one label, such as {{.Install.%s.db}}", path, kind)
	}
	return generate(p, label)
}

// host returns the name of the host with a role. A role that the persona does
// not have gets a name of the same pattern.
func (p *Persona) host(role string) string {
	if name, found := p.Hosts[role]; found {
		return name
	}
	return strings.ReplaceAll(p.HostnamePattern, rolePlaceholder, strings.ToLower(role))
}

// OnRole is OnHost for the host with a role.
func (p *Persona) OnRole(role string) *Persona {
	return p.OnHost(p.host(role))
}

// OnHost returns the same organization as seen from another of its hosts: the
// host name, what uname prints and {{.Install.IP.self}} belong to that host.
// name can include the domain. For the decoy host itself it returns p.
func (p *Persona) OnHost(name string) *Persona {
	if name == p.Hostname || name == p.FQDN {
		return p
	}
	host := *p
	host.otherHost = true
	host.Hostname = strings.TrimSuffix(name, "."+p.Domain)
	host.FQDN = name
	// A name in another domain stays as it is.
	if !strings.Contains(host.Hostname, ".") {
		host.FQDN = host.Hostname + "." + p.Domain
	}
	return &host
}

// addressCount is how many addresses of the network hosts can have.
const addressCount = 240

// selfIndex returns the place of the host itself in the shuffled addresses.
func (p *Persona) selfIndex() int {
	if !p.otherHost {
		return 0
	}
	for i, role := range addressRoles[1:] {
		if p.host(role) == p.Hostname {
			return i + 1
		}
	}
	return len(addressRoles) + p.number("address/"+p.Hostname, addressCount-len(addressRoles))
}

// address returns the address of a host in the internal network.
func (p *Persona) address(role string) (string, error) {
	if role == "gateway" {
		return p.networkAddress(1), nil
	}
	if role == "broadcast" {
		return p.networkAddress(255), nil
	}
	index := slices.Index(addressRoles, role)
	if index < 0 {
		return "", fmt.Errorf("unknown variable {{.Install.IP.%s}}, available: gateway, broadcast, %s", role, strings.Join(addressRoles, ", "))
	}
	if index == 0 {
		index = p.selfIndex()
	}
	return p.networkAddress(byte(10 + randomFor(p.Install, "addresses", "").Perm(addressCount)[index])), nil
}

// networkAddress returns an address of the internal network, a /24.
func (p *Persona) networkAddress(host byte) string {
	network, err := netip.ParsePrefix(p.Network)
	if err != nil || !network.Addr().Is4() {
		// Only a persona that was not made by LoadFor has no network.
		network = netip.MustParsePrefix("192.0.2.0/24")
	}
	address := network.Addr().As4()
	address[3] = host
	return netip.AddrFrom4(address).String()
}

// MarkerPassword ends every generated password. It makes the value fake by
// construction, see package bait.
const MarkerPassword = "-example"

const passwordAlphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// InventPassword returns a password that looks chosen by a person, and that
// carries a marker.
func InventPassword(pick Pick) string {
	var secret [16]byte
	for i := range secret {
		secret[i] = passwordAlphabet[pick(len(passwordAlphabet))]
	}
	return InventUnsuspicious(pick) + "-" + string(secret[:]) + MarkerPassword
}

// between returns a number from low to high.
func between(install, label string, low, high int64) int64 {
	if high <= low {
		return low
	}
	id := digest(install, "between", label)
	return low + int64(binary.BigEndian.Uint64(id[:8])%uint64(high-low+1))
}
