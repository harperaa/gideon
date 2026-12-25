package bait

// Shape is the form of a canary value. A placeholder uses the same one, so that
// a file does not show whether its canary is active.
type Shape string

const (
	// ShapeToken is a token of no particular provider.
	ShapeToken       Shape = "token"
	ShapeAWSKey      Shape = "aws-key"
	ShapeGitHubToken Shape = "github-token"
	// ShapeSecretKey looks like the secret key of a payment provider. Real ones
	// start with "sk_live_" or "sk_test_", never with "sk_prod_".
	ShapeSecretKey Shape = "secret-key"
	ShapePassword  Shape = "password"
	// ShapePath is the path of a URL.
	ShapePath Shape = "path"
)

// PathPrefix starts every value of ShapePath.
const PathPrefix = "/share/"

// Fill returns n characters of an alphabet.
type Fill func(alphabet string, n int) string

// Encode builds a value from the characters that fill provides. Everything that
// looks like a secret carries a marker, see the Marker constants.
func (s Shape) Encode(fill Fill) string {
	switch s {
	case ShapeAWSKey:
		return "AKIA" + fill(base32, 8) + "0" + Marker
	case ShapeGitHubToken:
		return "ghp_" + fill(base62, 29) + Marker
	case ShapeSecretKey:
		return "sk_prod_" + fill(base62, 24) + Marker
	case ShapePassword:
		return pickWord(fill, passwordWords) + "-" + fill(base62, 16) + MarkerPassword
	case ShapePath:
		return PathPrefix + fill(digits+lower, 24)
	}
	return fill(base62, 25) + Marker
}

// The words of canary passwords and users. The value of a canary is not stored:
// it is derived again from its key, so another list would change every canary
// that is already placed. They stay as they are.
var (
	passwordWords = []string{"Autumn", "Bramble", "Copper", "Dragon", "Ember", "Falcon", "Granite", "Harbor", "Indigo", "Juniper", "Kestrel", "Lantern", "Monsoon", "Nimbus", "Orchid", "Pepper"}
	userWords     = []string{"backup", "deploy", "monitor", "report", "sync"}
)

// EncodeUser builds the name of a service account, in the form of fakeUser.
func EncodeUser(fill Fill) string {
	return "svc-" + pickWord(fill, userWords) + MarkerPassword
}

// pickWord takes one of at most 26 words.
func pickWord(fill Fill, words []string) string {
	return words[fill(lower[:len(words)], 1)[0]-lower[0]]
}

// placeholder returns the value of a shape that the seed and the label select.
func (e *Engine) placeholder(shape Shape, label string) string {
	r := e.rand(string(shape), label)
	return shape.Encode(func(alphabet string, n int) string { return randomText(r, alphabet, n) })
}
