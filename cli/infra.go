package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"github.com/harperaa/gideon/v3/internal/infra"
	"github.com/harperaa/gideon/v3/internal/persona"
	"github.com/spf13/cobra"
)

func newInfraCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "infra",
		Short: "Build a synthetic environment of decoys from a spec",
		Long: "Compose decoys, a persona, bait files and references to canaries into one environment.\n" +
			"The commands only write configuration files: nothing is downloaded, started or executed.",
		Example: "  gideon infra modules --list\n" +
			"  gideon infra example --persona healthcare > env.yaml\n" +
			"  gideon infra build --spec env.yaml --out ./my-environment --dry-run\n" +
			"  gideon infra build --spec env.yaml --out ./my-environment",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	}
	cmd.AddCommand(newInfraBuildCmd(), newInfraModulesCmd(), newInfraExampleCmd())
	return cmd
}

func newInfraBuildCmd() *cobra.Command {
	var (
		specPath string
		out      string
		force    bool
		dryRun   bool
	)
	cmd := &cobra.Command{
		Use:   "build",
		Short: "Validate a spec and write its environment to a directory",
		Long: "Generate the service files, bait templates and core configuration of a spec. Everything is\n" +
			"validated first, and then either all files are written or none.\n\n" +
			"The names of a persona come from the identity of this installation: run `gideon init` first, and\n" +
			"do not publish the generated files.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if specPath == "" || out == "" {
				return errors.New("--spec and --out are required (use `gideon infra example` for a starter spec)")
			}
			env, err := renderSpec(specPath)
			if err != nil {
				return err
			}
			files, err := env.Files(out)
			if err != nil {
				return err
			}
			if dryRun {
				err = infra.Check(out, files, force)
			} else {
				err = infra.Write(out, files, force)
			}
			if err != nil {
				return err
			}
			return printEnvironment(cmd.OutOrStdout(), env, files, out, dryRun)
		},
	}
	cmd.Flags().StringVar(&specPath, "spec", "", "Spec file (YAML)")
	cmd.Flags().StringVar(&out, "out", "", "Directory to write the environment to (created when missing)")
	cmd.Flags().BoolVar(&force, "force", false, "Replace files that already exist")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Validate and show the result without writing anything")
	return cmd
}

func renderSpec(specPath string) (*infra.Environment, error) {
	file, err := os.Open(specPath)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, infra.MaxSpecBytes+1))
	if err != nil {
		return nil, err
	}
	spec, err := infra.ParseSpec(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", specPath, err)
	}
	install, err := readInstall()
	if err != nil {
		return nil, err
	}
	defer install.Close()
	selected, err := spec.LoadPersona(install)
	if err != nil {
		return nil, err
	}
	env, err := infra.Render(spec, selected)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", specPath, err)
	}
	return env, nil
}

func printEnvironment(w io.Writer, env *infra.Environment, files []infra.File, out string, dryRun bool) error {
	table := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(table, "SERVICE\tMODULE\tPROTOCOL\tPORT\tBAIT FILES")
	for _, svc := range env.Services {
		paths := make([]string, len(svc.Bait))
		for i, file := range svc.Bait {
			paths[i] = file.Path
		}
		fmt.Fprintf(table, "%s\t%s\t%s\t%d\t%s\n", svc.Name, svc.Module.Name, svc.Module.Protocol, svc.Port, strings.Join(paths, " "))
	}
	if err := table.Flush(); err != nil {
		return err
	}

	verb := "Wrote"
	if dryRun {
		verb = "Dry run, nothing was written. Would write"
	}
	fmt.Fprintf(w, "\n%s %d file(s) to %s:\n", verb, len(files), out)
	for _, file := range files {
		fmt.Fprintf(w, "  %s\n", file.Name)
	}
	for _, warning := range env.Warnings {
		fmt.Fprintf(w, "\nWarning: %s\n", warning)
	}
	if others := infra.Others(out, files); len(others) > 0 {
		fmt.Fprintf(w, "\nNot part of this spec, but in the directory, so Gideon would load them too:\n  %s\n", strings.Join(others, "\n  "))
	}
	if len(env.Canaries) > 0 {
		fmt.Fprint(w, "\nThe bait files refer to these canaries. Create them separately; until then, the\nfiles show placeholders:\n")
		for _, canary := range env.Canaries {
			fmt.Fprintf(w, "  %s (%s)\n", canary.ID, canary.Type)
		}
	}
	if !dryRun {
		flags := fmt.Sprintf("--conf-core %q --conf-services %q", filepath.Join(out, infra.CoreFile), filepath.Join(out, infra.ServicesDir))
		fmt.Fprintf(w, "\nReview the files, then run:\n  gideon validate %s\n  gideon run %s\n", flags, flags)
	}
	return nil
}

func newInfraModulesCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "modules",
		Short: "List the modules that a spec can use",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			table := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
			fmt.Fprintln(table, "MODULE\tPROTOCOL\tPORT\tBAIT\tBANNER\tDESCRIPTION")
			for _, module := range infra.Modules() {
				fmt.Fprintf(table, "%s\t%s\t%d\t%s\t%s\t%s\n", module.Name, module.Protocol, module.Port,
					yesNo(module.SupportsBait()), yesNo(module.SupportsBanner()), module.Description)
			}
			return table.Flush()
		},
	}
	cmd.Flags().Bool("list", true, "List the modules (this is also what the command does without the flag)")
	return cmd
}

func yesNo(value bool) string {
	if value {
		return "yes"
	}
	return "no"
}

func newInfraExampleCmd() *cobra.Command {
	var personaName string
	cmd := &cobra.Command{
		Use:   "example",
		Short: "Print a starter spec",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			example, err := infra.Example(personaName)
			if err != nil {
				return err
			}
			_, err = cmd.OutOrStdout().Write(example)
			return err
		},
	}
	cmd.Flags().StringVar(&personaName, "persona", "startup", "Built-in persona: "+strings.Join(persona.Names(), ", "))
	return cmd
}
