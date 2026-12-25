package cli

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"os"
	"text/tabwriter"

	"github.com/harperaa/gideon/v3/internal/bait"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/spf13/cobra"
)

func newBaitCmd() *cobra.Command {
	var (
		list         bool
		render       string
		seed         string
		templatesDir string

		personaName string
		personaDir  string
	)
	cmd := &cobra.Command{
		Use:   "bait",
		Short: "List the bait templates, or show the file that one gives",
		Long: "List the templates that FTP files and HTTP commands can use as \"bait\", or print a rendered one.\n" +
			"The output goes to stdout: no file is written. The settings come from the flags, not from the\n" +
			"core configuration, which only says where the identity of this installation is. Without --seed,\n" +
			"GIDEON_BAIT_SEED is used, then the install seed, and before `gideon init` a random seed.",
		Example: "  gideon bait --list\n" +
			"  gideon bait --render env\n" +
			"  gideon bait --render database-dump --persona healthcare --seed preview",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if list == (render != "") {
				return errors.New("use either --list or --render <template>")
			}
			install, err := readInstall()
			if err != nil {
				return err
			}
			defer install.Close()
			options := bait.Options{
				Seed:               cmp.Or(seed, os.Getenv("GIDEON_BAIT_SEED"), install.BaitSeed()),
				Profile:            install.Profile(),
				TemplatesDirectory: templatesDir,
			}
			if personaName != "" {
				if options.Persona, err = parser.LoadPersona(personaName, personaDir, nil, install); err != nil {
					return err
				}
			} else if personaDir != "" {
				return errors.New("--persona-dir needs --persona")
			}
			engine, err := bait.New(options)
			if err != nil {
				return err
			}
			if list {
				return listBait(cmd.OutOrStdout(), engine)
			}
			file, err := engine.Render(render)
			if err != nil {
				return err
			}
			_, err = io.WriteString(cmd.OutOrStdout(), file.Content)
			return err
		},
	}
	cmd.Flags().BoolVar(&list, "list", false, "List the available templates")
	cmd.Flags().StringVar(&render, "render", "", "Template to render")
	cmd.Flags().StringVar(&seed, "seed", "", "Seed of the generated values")
	cmd.Flags().StringVar(&personaName, "persona", "", "Persona that the file belongs to")
	cmd.Flags().StringVar(&personaDir, "persona-dir", "", "Directory with your own persona files")
	cmd.Flags().StringVar(&templatesDir, "templates-dir", "", "Directory with your own templates")
	return cmd
}

func listBait(w io.Writer, engine *bait.Engine) error {
	table := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(table, "NAME\tCATEGORY\tTYPICAL FILE\tDESCRIPTION")
	for _, t := range engine.Templates() {
		fmt.Fprintf(table, "%s\t%s\t%s\t%s\n", t.Name, t.Category, t.File, t.Description)
	}
	return table.Flush()
}
