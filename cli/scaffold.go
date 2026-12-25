package cli

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/persona"
	"github.com/harperaa/gideon/v3/internal/scaffold"
	"github.com/spf13/cobra"
)

func newScaffoldCmd() *cobra.Command {
	var (
		list    bool
		profile string
		out     string
		force   bool

		personaName string
		personaDir  string
	)
	cmd := &cobra.Command{
		Use:   "scaffold",
		Short: "Write a ready-made set of decoy service configurations",
		Long: "Write a named profile of decoy service configurations into a directory.\n" +
			"The files come from the binary: nothing is downloaded, started or executed.\n\n" +
			"With --persona, they get the names of this installation: run `gideon init` first, and do not\n" +
			"publish them.",
		Example: "  gideon scaffold --list\n" +
			"  gideon scaffold --profile web-stack --out ./my-decoys\n" +
			"  gideon scaffold --profile enterprise --persona healthcare --out ./my-decoys\n" +
			"  gideon run --conf-services ./my-decoys",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if list {
				listProfiles(cmd.OutOrStdout())
				fmt.Fprintf(cmd.OutOrStdout(), "\nPersonas for --persona: %s\n", strings.Join(persona.Names(), ", "))
				return nil
			}
			if profile == "" || out == "" {
				return errors.New("--profile and --out are required (use --list to see the profiles)")
			}
			if personaName == "" {
				if personaDir != "" {
					return errors.New("--persona-dir needs --persona")
				}
				return writeProfile(cmd.OutOrStdout(), profile, nil, out, force)
			}
			install, err := readInstall()
			if err != nil {
				return err
			}
			defer install.Close()
			selected, err := parser.LoadPersona(personaName, personaDir, nil, install)
			if err != nil {
				return err
			}
			if err := writeProfile(cmd.OutOrStdout(), profile, selected, out, force); err != nil {
				return err
			}
			printPersonaSnippet(cmd.OutOrStdout(), personaName, personaDir)
			return nil
		},
	}
	cmd.Flags().BoolVar(&list, "list", false, "List the available profiles and their files")
	cmd.Flags().StringVar(&profile, "profile", "", "Profile to write")
	cmd.Flags().StringVar(&out, "out", "", "Directory to write the service files to (created when missing)")
	cmd.Flags().BoolVar(&force, "force", false, "Replace files that already exist")
	cmd.Flags().StringVar(&personaName, "persona", "", "Persona whose host names and software versions the files get")
	cmd.Flags().StringVar(&personaDir, "persona-dir", "", "Directory with your own persona files")
	return cmd
}

// printPersonaSnippet shows the core settings that select the same persona.
func printPersonaSnippet(w io.Writer, name, directory string) {
	fmt.Fprint(w, "\nThe files contain the host names and versions of the persona. To give it to all\n"+
		"services and to what the files leave open, add this to the core configuration:\n\n")
	fmt.Fprintf(w, "core:\n  persona:\n    name: %q\n", name)
	if directory != "" {
		fmt.Fprintf(w, "    directory: %q\n", directory)
	}
}

func listProfiles(w io.Writer) {
	for _, profile := range scaffold.Profiles() {
		fmt.Fprintf(w, "%s: %s\n", profile.Name, profile.Description)
		for _, file := range profile.Files() {
			fmt.Fprintf(w, "  %s\n", file)
		}
	}
}

func writeProfile(w io.Writer, name string, identity *persona.Persona, out string, force bool) error {
	profile, err := scaffold.Find(name)
	if err != nil {
		return err
	}
	files, err := profile.WriteFor(identity, out, force)
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "Wrote %d service(s) to %s:\n  %s\n\n", len(files), out, strings.Join(files, "\n  "))
	fmt.Fprintf(w, "Review them, then run:\n  gideon validate --conf-services %q\n  gideon run --conf-services %q\n", out, out)
	return nil
}
