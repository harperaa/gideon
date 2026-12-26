package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/harperaa/gideon/v3/internal/analyst"
	"github.com/harperaa/gideon/v3/internal/identity"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/persona"
	"github.com/harperaa/gideon/v3/internal/plugins"
	"github.com/spf13/cobra"
)

// readInstall returns the identity of this installation, or nil when there is
// none. It creates nothing.
func readInstall() (*identity.Install, error) {
	return parser.Init(rootConfCore, rootConfServices).ReadInstall()
}

// createOptions are the options of the commands that may create an identity.
func createOptions(core *parser.GideonCoreConfigurations) identity.Options {
	options := core.IdentityOptions()
	options.Create = true
	options.Model = identityModel(core.Core.Analyst)
	return options
}

// identityModel returns the language model that the operator configured for the
// analyst, or nil when there is none. The model of the decoys is never used.
func identityModel(settings parser.Analyst) identity.Model {
	settings = settings.WithDefaults()
	if !settings.Enabled || settings.Provider == parser.AnalystProviderNone {
		return nil
	}
	client, err := analyst.NewModel(analyst.Config{
		Provider:          settings.Provider,
		Host:              settings.Host,
		Model:             settings.Model,
		APIKey:            settings.APIKey,
		MaxResponseTokens: identity.MaxModelTokens,
	})
	return func(ctx context.Context, system, user string) (string, error) {
		if err != nil {
			return "", err
		}
		return client.Complete(ctx, []plugins.Message{
			{Role: plugins.SYSTEM.String(), Content: system},
			{Role: plugins.USER.String(), Content: user},
		})
	}
}

func newInitCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "init",
		Short: "Create the seed, names and keys of this installation",
		Long: "Create what makes this installation different from all others: a random seed, the names of the\n" +
			"organization that the decoys belong to, and the SSH host key. Existing files are never replaced.\n\n" +
			"The language model of core.analyst invents the names when it is enabled. Otherwise they are derived\n" +
			"from the seed. `gideon run` does the same with its first start.",
		Example: "  gideon init\n" +
			"  GIDEON_ANALYST_ENABLED=true gideon init",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			core, err := parser.Init(rootConfCore, rootConfServices).ReadSettings()
			if err != nil {
				return fmt.Errorf("reading core config: %w", err)
			}
			before, err := identity.Open(context.Background(), core.IdentityOptions())
			if err != nil {
				return err
			}
			existed := before.Stored()
			if err := before.Close(); err != nil {
				return err
			}

			options := createOptions(core)
			options.Strict = true
			install, err := identity.Open(context.Background(), options)
			if err != nil {
				return err
			}
			defer install.Close()
			out := cmd.OutOrStdout()
			if existed {
				fmt.Fprintf(out, "This installation already has an identity in %s: nothing was replaced.\n", options.Directory)
				return nil
			}
			fmt.Fprintf(out, "Created the identity of this installation in %s.\n", options.Directory)
			printOrigin(out, install.Summary())
			return nil
		},
	}
}

func newIdentityCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "identity",
		Short: "Show or replace the identity of this installation",
		Args:  cobra.NoArgs,
		RunE:  func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	}
	cmd.AddCommand(newIdentityShowCmd(), newIdentityRegenerateCmd(), newIdentityReseedCmd())
	return cmd
}

func newIdentityShowCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "show",
		Short: "Print the names of this installation",
		Long: "Print the names that the decoys of this installation use, but never the seed or a key.\n" +
			"Do not publish them: they tell everybody which systems are decoys.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			core, err := parser.Init(rootConfCore, rootConfServices).ReadConfigurationsCore()
			if err != nil {
				return fmt.Errorf("reading core config: %w", err)
			}
			install := core.Core.Identity.Install
			if install == nil {
				return identity.ErrNotInitialized
			}
			defer install.Close()
			return printIdentity(cmd.OutOrStdout(), install.Summary(), core.Core.Persona.Resolved)
		},
	}
}

func newIdentityRegenerateCmd() *cobra.Command {
	var useModel bool
	cmd := &cobra.Command{
		Use:   "regenerate",
		Short: "Replace only the names of this installation",
		Long: "Replace the names with new ones from the language model of core.analyst. The seed and the keys stay.\n" +
			"It refuses while gideon runs, and changes nothing when the model gives no usable names.\n\n" +
			"Canaries and generated files that are already placed keep the old names.",
		Example: "  GIDEON_ANALYST_ENABLED=true gideon identity regenerate --llm",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !useModel {
				return errors.New("this replaces the names of all decoys with those of the language model: repeat it with --llm")
			}
			core, err := parser.Init(rootConfCore, rootConfServices).ReadSettings()
			if err != nil {
				return fmt.Errorf("reading core config: %w", err)
			}
			options := createOptions(core)
			if options.OwnNames {
				return errors.New("the persona in your configuration has all names itself, so generated ones would not be used")
			}
			install, err := identity.Regenerate(context.Background(), options)
			if err != nil {
				return err
			}
			defer install.Close()
			out := cmd.OutOrStdout()
			fmt.Fprint(out, "Replaced the names of this installation. The seed and the keys are the same.\n\n")
			if err := printIdentity(out, install.Summary(), nil); err != nil {
				return err
			}
			fmt.Fprintln(out, "\nWarning: canaries that are already placed, and files from `gideon scaffold` and `gideon infra build`,\n"+
				"carry the old names. Create them again where that matters.")
			return nil
		},
	}
	cmd.Flags().BoolVar(&useModel, "llm", false, "Take the names from the language model of core.analyst")
	return cmd
}

func newIdentityReseedCmd() *cobra.Command {
	var confirm bool
	cmd := &cobra.Command{
		Use:   "reseed",
		Short: "Replace the seed, names and keys of this installation",
		Long: "Replace the seed, and with it the names, the SSH host key, the self-signed certificates and the\n" +
			"generated content of bait files. The old ones are lost. It refuses while gideon runs.\n\n" +
			"Canaries keep their key and their registry, but those that are already placed refer to the old names.",
		Example: "  gideon identity reseed --confirm",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !confirm {
				return errors.New("this replaces the names and keys of all decoys for good: repeat it with --confirm")
			}
			core, err := parser.Init(rootConfCore, rootConfServices).ReadSettings()
			if err != nil {
				return fmt.Errorf("reading core config: %w", err)
			}
			install, err := identity.Reseed(context.Background(), createOptions(core))
			if err != nil {
				return err
			}
			defer install.Close()
			out := cmd.OutOrStdout()
			fmt.Fprintln(out, "Replaced the identity of this installation.")
			printOrigin(out, install.Summary())
			fmt.Fprintln(out, "\nWarning: canaries and generated files that are already placed refer to the old identity.\n"+
				"Create them again where that matters.")
			return nil
		},
	}
	cmd.Flags().BoolVar(&confirm, "confirm", false, "Replace the identity")
	return cmd
}

// printOrigin says how an identity was made, without its names.
func printOrigin(w io.Writer, summary identity.Summary) {
	fmt.Fprintf(w, "Names: %s, for the industry template %q. `gideon identity show` prints them.\n",
		summary.NamesFrom, summary.Profile.Template)
	if summary.FallbackReason != "" {
		fmt.Fprintf(w, "The language model gave no usable names: %s\n", summary.FallbackReason)
	}
}

// printIdentity prints everything that is not a secret. p is the persona in
// use, or nil.
func printIdentity(w io.Writer, summary identity.Summary, p *persona.Persona) error {
	profile := summary.Profile
	table := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	row := func(name, value string) { fmt.Fprintf(table, "%s:\t%s\n", name, value) }
	row("Company", profile.Company)
	row("Domain", profile.Domain())
	row("Host names", profile.HostnamePattern)
	if len(profile.HostRoles) > 0 {
		row("Additional host roles", strings.Join(profile.HostRoles, ", "))
	}
	row("Departments", strings.Join(profile.Departments, ", "))
	for _, employee := range profile.Employees {
		row("Employee", fmt.Sprintf("%s (%s, %s)", employee.Name, employee.Username, employee.Department))
	}
	row("Internal network", profile.Network)
	row("Systems look older by", fmt.Sprintf("%d days", summary.Age/(24*time.Hour)))
	row("Industry template", profile.Template)
	row("Names from", summary.NamesFrom)
	if summary.FallbackReason != "" {
		row("Fallback reason", summary.FallbackReason)
	}
	row("Seed from", summary.SeedFrom)
	if p != nil {
		fmt.Fprintf(table, "\nPersona in use, with your own files and overrides:\t\n")
		row("Persona", p.Name)
		row("Company", p.Company)
		row("Domain", p.Domain)
		row("Host", p.FQDN)
	}
	return table.Flush()
}
