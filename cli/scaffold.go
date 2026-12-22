package cli

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/harperaa/gideon/v3/internal/scaffold"
	"github.com/spf13/cobra"
)

func newScaffoldCmd() *cobra.Command {
	var (
		list    bool
		profile string
		out     string
		force   bool
	)
	cmd := &cobra.Command{
		Use:   "scaffold",
		Short: "Write a ready-made set of decoy service configurations",
		Long: "Write a named profile of decoy service configurations into a directory.\n" +
			"The files come from the binary: nothing is downloaded, started or executed.",
		Example: "  gideon scaffold --list\n" +
			"  gideon scaffold --profile web-stack --out ./my-decoys\n" +
			"  gideon run --conf-services ./my-decoys",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if list {
				listProfiles(cmd.OutOrStdout())
				return nil
			}
			if profile == "" || out == "" {
				return errors.New("--profile and --out are required (use --list to see the profiles)")
			}
			return writeProfile(cmd.OutOrStdout(), profile, out, force)
		},
	}
	cmd.Flags().BoolVar(&list, "list", false, "List the available profiles and their files")
	cmd.Flags().StringVar(&profile, "profile", "", "Profile to write")
	cmd.Flags().StringVar(&out, "out", "", "Directory to write the service files to (created when missing)")
	cmd.Flags().BoolVar(&force, "force", false, "Replace files that already exist")
	return cmd
}

func listProfiles(w io.Writer) {
	for _, profile := range scaffold.Profiles() {
		fmt.Fprintf(w, "%s: %s\n", profile.Name, profile.Description)
		for _, file := range profile.Files() {
			fmt.Fprintf(w, "  %s\n", file)
		}
	}
}

func writeProfile(w io.Writer, name, out string, force bool) error {
	profile, err := scaffold.Find(name)
	if err != nil {
		return err
	}
	files, err := profile.Write(out, force)
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "Wrote %d service(s) to %s:\n  %s\n\n", len(files), out, strings.Join(files, "\n  "))
	fmt.Fprintf(w, "Review them, then run:\n  gideon validate --conf-services %q\n  gideon run --conf-services %q\n", out, out)
	return nil
}
