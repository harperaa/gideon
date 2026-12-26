package bait

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/rand/v2"
	"strings"
	"time"

	"github.com/harperaa/gideon/v3/internal/persona"
)

// Markers of generated secrets. They make the values fake by construction, and
// let an operator recognize them:
//
//   - fakeAWSKey: "0EXAMPLE" at the end. Real key IDs use base32, which has no
//     digit 0. fakeAWSSecret ends in "EXAMPLEKEY" and only belongs to such IDs.
//   - fakeGitHubToken: "EXAMPLE" at the end, where real tokens have a checksum.
//     No checksum can start with a letter.
//   - fakeToken, fakePasswordHash and fakeJWT: "EXAMPLE" at the end.
//   - fakePassword and fakeUser: "-example" at the end.
//   - fakePrivateKey and fakeCertificate: MarkerKey at the start of the decoded
//     data, where it is read as a length that exceeds the data.
const (
	Marker         = "EXAMPLE"
	MarkerPassword = "-example"
	MarkerKey      = "EXAMPLE NOT A KEY"
)

const (
	digits  = "0123456789"
	lower   = "abcdefghijklmnopqrstuvwxyz"
	upper   = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	base62  = digits + upper + lower
	base32  = upper + "234567"
	base64s = base62 + "+/"
	bcrypt  = base62 + "./"

	maxPeople = 100
	maxHex    = 128
)

// source returns the random numbers for a value. They depend only on the seed,
// the kind of the value and its label, so the same label gives the same value in
// every file, and adding a value to a template does not change the others.
func (e *Engine) source(kind, label string) *rand.ChaCha8 {
	return rand.NewChaCha8(sha256.Sum256(fmt.Appendf(nil, "%q %q %q", e.seed, kind, label)))
}

func (e *Engine) rand(kind, label string) *rand.Rand {
	return rand.New(e.source(kind, label))
}

func randomBytes(source *rand.ChaCha8, n int) []byte {
	data := make([]byte, n)
	// Never fails, by the documentation of ChaCha8.
	_, _ = source.Read(data)
	return data
}

// secretRand is rand for a secret, see secretSource.
func (e *Engine) secretRand(kind, label string) *rand.Rand {
	return rand.New(e.secretSource(kind, label))
}

func (e *Engine) secretText(kind, label, alphabet string, n int) string {
	return randomText(e.secretRand(kind, label), alphabet, n)
}

func (e *Engine) secretShape(shape Shape, label string) string {
	r := e.secretRand(string(shape), label)
	return shape.Encode(func(alphabet string, n int) string { return randomText(r, alphabet, n) })
}

func randomText(r *rand.Rand, alphabet string, n int) string {
	out := make([]byte, n)
	for i := range out {
		out[i] = alphabet[r.IntN(len(alphabet))]
	}
	return string(out)
}

func (e *Engine) fakeAWSKey(label string) string {
	return e.secretShape(ShapeAWSKey, label)
}

func (e *Engine) fakeAWSSecret(label string) string {
	return e.secretText("aws-secret", label, base64s, 30) + Marker + "KEY"
}

func (e *Engine) fakeGitHubToken(label string) string {
	return e.secretShape(ShapeGitHubToken, label)
}

func (e *Engine) fakeToken(label string) string {
	return e.secretShape(ShapeToken, label)
}

func (e *Engine) fakePasswordHash(label string) string {
	return "$2y$10$" + e.secretText("password-hash", label, bcrypt, 46) + Marker
}

// The words of fakePassword and fakeUser are invented like the names, because a
// short list in the repository would tell which secrets are not real.
func (e *Engine) fakePassword(label string) string {
	return persona.InventUnsuspicious(e.secretRand("password-word", label).IntN) + "-" + e.secretText("password", label, base62, 5) + MarkerPassword
}

// fakeUser is no secret: a name alone tells nothing about who uses it.
func (e *Engine) fakeUser(label string) string {
	return "svc-" + strings.ToLower(persona.InventUnsuspicious(e.rand("user", label).IntN)) + MarkerPassword
}

// regions are the regions of a cloud provider that templates can name.
var regions = []string{
	"us-east-1", "us-east-2", "us-west-1", "us-west-2", "ca-central-1", "sa-east-1", "eu-west-1", "eu-west-2", "eu-west-3",
	"eu-central-1", "eu-north-1", "ap-south-1", "ap-southeast-1", "ap-southeast-2", "ap-northeast-1", "ap-northeast-2",
}

// region returns the region of the organization. With a label, it is another
// one, for something that is kept elsewhere.
func (e *Engine) region(label string) string {
	main := e.rand("region", "").IntN(len(regions))
	if label == "" {
		return regions[main]
	}
	return regions[(main+1+e.rand("region", label).IntN(len(regions)-1))%len(regions)]
}

func (e *Engine) fakeJWT(label string) string {
	part := func(text string) string { return base64.RawURLEncoding.EncodeToString([]byte(text)) }
	return part(`{"alg":"RS256","kid":"`+Marker+`","typ":"JWT"}`) + "." +
		part(fmt.Sprintf(`{"iss":"https://auth.%s","sub":%q}`, e.persona.Domain, "system:serviceaccount:default:"+label)) + "." +
		e.secretText("jwt", label, base62+"-_", 335) + Marker
}

// fakePrivateKey has the shape of a PEM file. Its data starts like the format,
// and then has the marker where the length of the next field belongs.
func (e *Engine) fakePrivateKey(kind string, label ...string) (string, error) {
	var start string
	switch kind {
	case "OPENSSH":
		start = "openssh-key-v1\x00"
	case "RSA":
		start = "\x30\x82"
	default:
		return "", fmt.Errorf(`fakePrivateKey: unknown kind %q, use "OPENSSH" or "RSA"`, kind)
	}
	return fakePEM(kind+" PRIVATE KEY", start, randomBytes(e.secretSource("private-key", kind+"/"+strings.Join(label, "/")), 1700)), nil
}

func (e *Engine) fakeCertificate(label string) string {
	return fakePEM("CERTIFICATE", "\x30\x82", randomBytes(e.secretSource("certificate", label), 760))
}

func fakePEM(blockType, start string, data []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: append([]byte(start+MarkerKey), data...)}))
}

func (e *Engine) hex(label string, n int) (string, error) {
	if n < 1 || n > maxHex {
		return "", fmt.Errorf("hex: %d is not a length from 1 to %d", n, maxHex)
	}
	return hex.EncodeToString(randomBytes(e.source("hex", label), (n+1)/2))[:n], nil
}

// docIP returns an address of the ranges reserved for documentation.
func (e *Engine) docIP(label string) string {
	r := e.rand("ip", label)
	return fmt.Sprintf("%s.%d", choose(r, []string{"192.0.2", "198.51.100", "203.0.113"}), 1+r.IntN(254))
}

// phone returns a number of the range reserved for fiction.
func (e *Engine) phone(label string) string {
	return fmt.Sprintf("+1-202-555-01%02d", e.rand("phone", label).IntN(100))
}

func (e *Engine) number(label string, low, high int) (int, error) {
	if low < 0 || low > high || high > 1_000_000_000 {
		return 0, fmt.Errorf("number: %d to %d is not an ascending range within 0-1000000000", low, high)
	}
	return low + e.rand("number", label).IntN(high-low+1), nil
}

// money is number with thousands separators.
func (e *Engine) money(label string, low, high int) (string, error) {
	n, err := e.number(label, low, high)
	if err != nil {
		return "", err
	}
	text := fmt.Sprint(n)
	for i := len(text) - 3; i > 0; i -= 3 {
		text = text[:i] + "," + text[i:]
	}
	return text, nil
}

func (e *Engine) pick(label string, items ...string) (string, error) {
	if len(items) == 0 {
		return "", fmt.Errorf("pick %q: nothing to pick from", label)
	}
	return choose(e.rand("pick", label), items), nil
}

func choose(r *rand.Rand, items []string) string {
	return items[r.IntN(len(items))]
}

// newestDate is the latest day that generated content is dated.
var newestDate = time.Date(2026, time.November, 30, 6, 25, 0, 0, time.UTC)

// date formats a time relative to a day that the seed selects. It does not
// depend on the clock, so that files stay the same across restarts.
func (e *Engine) date(layout string, days int, minutes ...int) (string, error) {
	const maxDays, maxMinutes = 36_500, 36_500 * 24 * 60
	if days < -maxDays || days > maxDays {
		return "", fmt.Errorf("date: %d days are out of range", days)
	}
	day := newestDate.AddDate(0, 0, days-e.rand("date", "").IntN(28))
	for _, n := range minutes {
		if n < -maxMinutes || n > maxMinutes {
			return "", fmt.Errorf("date: %d minutes are out of range", n)
		}
		day = day.Add(time.Duration(n) * time.Minute)
	}
	return day.Format(layout), nil
}

// host returns the name of the persona's host with a role. A role that the
// persona does not define gets a name of the same pattern.
func (e *Engine) host(role string) string {
	if name, ok := e.persona.Hosts[role]; ok {
		return name
	}
	return strings.ReplaceAll(e.persona.HostnamePattern, "{role}", role)
}

// slug is the first label of the persona's domain.
func (e *Engine) slug() string {
	label, _, _ := strings.Cut(e.persona.Domain, ".")
	return strings.ToLower(label)
}

func (e *Engine) departments() []string {
	if len(e.persona.Departments) > 0 {
		return append([]string(nil), e.persona.Departments...)
	}
	return []string{"Operations", "Finance", "Sales", "Engineering"}
}

// people returns n employees: those of the persona, then invented ones. The
// invented names come from the seed: a list of them in the repository would tell
// every visitor which names are not real.
func (e *Engine) people(n int) []persona.Employee {
	people := make([]persona.Employee, 0, n)
	taken := make(map[string]bool)
	for _, employee := range e.persona.Employees {
		if len(people) < n {
			people = append(people, employee)
			taken[employee.Username] = true
		}
	}
	departments := e.departments()
	random := e.rand("names", "people")
	for len(people) < n {
		name := persona.InventPerson(random.IntN)
		username := persona.UsernameLike(name, e.persona.Employees)
		if taken[username] {
			continue
		}
		taken[username] = true
		people = append(people, persona.Employee{
			Name:       name,
			Username:   username,
			Department: choose(e.rand("department", username), departments),
			Email:      username + "@" + e.persona.Domain,
		})
	}
	return people
}

// admin is the first employee, who administers the systems.
func (e *Engine) admin() persona.Employee {
	return e.people(1)[0]
}

// Contact is an invented customer.
type Contact struct {
	Name, Email, Phone, City string
}

func (e *Engine) contacts(n int) []Contact {
	contacts := make([]Contact, 0, n)
	names, cities := e.rand("names", "contacts"), e.rand("names", "cities")
	places := make([]string, 6)
	for i := range places {
		places[i] = persona.InventWord(cities.IntN)
	}
	for len(contacts) < n {
		name := persona.InventPerson(names.IntN)
		id := persona.UsernameLike(name, nil)
		contacts = append(contacts, Contact{
			Name:  name,
			Email: id + "@" + choose(e.rand("contact-domain", id), []string{"example.com", "example.net", "example.org"}),
			Phone: e.phone("contact/" + id),
			City:  choose(e.rand("contact-city", id), places),
		})
	}
	return contacts
}
