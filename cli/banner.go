package cli

import (
	"fmt"
	"io"
	"os"

	"github.com/harperaa/gideon/v3/internal/parser"
	"golang.org/x/term"
)

const (
	bannerArt = ` ######   ######  ######   #######   ######   ###   ##
##          ##    ##   ##  ##       ##    ##  ####  ##
##  ####    ##    ##   ##  #####    ##    ##  ## ## ##
##    ##    ##    ##   ##  ##       ##    ##  ##  ####
 ######   ######  ######   #######   ######   ##   ###`

	bannerTagline = "Deception, powered by AI"
)

// writeBanner prints the startup banner for the operator. No service sends it
// to a client. The runtime logs JSON to standard output, so the caller passes
// that stream and calls this before anything is logged: the lines then stay in
// order, also in `docker logs`.
//
// In auto mode a pipe or a file gets only the version line, not the art.
func writeBanner(out io.Writer, mode string, terminal bool) {
	if mode == parser.BannerNever {
		return
	}
	art := mode == parser.BannerAlways || terminal
	if art {
		fmt.Fprintf(out, "\n%s\n\n", bannerArt)
	}
	fmt.Fprintf(out, "gideon %s: deception runtime framework\n", Version)
	if art {
		fmt.Fprintf(out, "%s\n\n", bannerTagline)
	}
}

func isTerminal(out io.Writer) bool {
	file, ok := out.(*os.File)
	return ok && term.IsTerminal(int(file.Fd()))
}
