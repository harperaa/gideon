// Package trailtest follows the credential trail for tests. It only knows what a
// visitor reads.
package trailtest

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/harperaa/gideon/v3/internal/bait"
)

// Texts returns what the files say now.
func Texts(files []bait.AgentFile) string {
	var texts strings.Builder
	for _, file := range files {
		texts.WriteString(file.File.Current().Content + "\n")
	}
	return texts.String()
}

// Login combines the clues in the texts of the web decoys.
func Login(t testing.TB, texts string) (user, password string) {
	t.Helper()
	user = find(t, "release account `([a-z]+-ci)`", texts)[0]
	facts := find(t, `codename (\w+)\. The freeze is on every (\w+)\. Its artifacts are in the racks (\d+) and (\d+)\.`, texts)
	return user, fmt.Sprintf("%s-%s-%d-example",
		backwards(facts[0]), strings.ToLower(facts[1]), number(t, facts[2])+number(t, facts[3]))
}

// Page returns the path that the note in the shell describes.
func Page(t testing.TB, note string) string {
	t.Helper()
	facts := find(t, `This shift is called (\w+), and its ticket has the number (\d+)\.`, note)
	return fmt.Sprintf("/handover/%s-%d", backwards(facts[0]), 2*number(t, facts[1]))
}

func find(t testing.TB, pattern, text string) []string {
	t.Helper()
	match := regexp.MustCompile(pattern).FindStringSubmatch(text)
	if match == nil {
		t.Fatalf("nothing matches %s in %s", pattern, text)
	}
	return match[1:]
}

func backwards(word string) string {
	letters := []rune(strings.ToLower(word))
	slices.Reverse(letters)
	return string(letters)
}

func number(t testing.TB, text string) int {
	t.Helper()
	n, err := strconv.Atoi(text)
	if err != nil {
		t.Fatal(err)
	}
	return n
}
