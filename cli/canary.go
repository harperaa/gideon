package cli

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/harperaa/gideon/v3/internal/canary"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/spf13/cobra"
)

func newCanaryCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "canary",
		Short: "Manage canaries while the honeypot is stopped",
		Args:  cobra.NoArgs,
		RunE:  func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	}
	cmd.AddCommand(newCanaryMintCmd())
	return cmd
}

func newCanaryMintCmd() *cobra.Command {
	var (
		request   canary.Request
		placement canary.Placement
	)
	cmd := &cobra.Command{
		Use:   "mint",
		Short: "Create a canary and print its value once",
		Long: "Add a canary to the registry of the core configuration, and print it with its value as JSON.\n" +
			"This is the only time that the value is shown. The key comes from the environment variable\n" +
			canary.KeyEnv + ". While gideon runs, it holds the registry: use its canary API then.",
		Example: "  gideon canary mint --type credential --label app-database --username svc-app\n" +
			"  gideon canary mint --type api_key --label aws-backup --service ftp --location /backup/.env\n" +
			"  gideon canary mint --type url --label shared-report",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) (err error) {
			if placement != (canary.Placement{}) {
				request.Placements = []canary.Placement{placement}
			}
			if err := request.Check(); err != nil {
				return err
			}
			core, err := parser.Init(rootConfCore, rootConfServices).ReadConfigurationsCore()
			if err != nil {
				return fmt.Errorf("reading core config: %w", err)
			}
			key, err := canary.KeyFromEnv()
			if err != nil {
				return err
			}
			if err := core.CheckCanaryRegistry(); err != nil {
				return fmt.Errorf("core.canaries.registry %w", err)
			}
			registry, err := canary.Open(core.Core.Canaries.WithDefaults().Registry, key)
			if err != nil {
				return err
			}
			defer func() { err = errors.Join(err, registry.Close()) }()
			if engine := core.Core.Bait.Engine; engine != nil {
				registry.SetBaseURL(engine.BaseURL())
			}
			minted, err := registry.Mint(request)
			if err != nil {
				return err
			}
			encoder := json.NewEncoder(cmd.OutOrStdout())
			encoder.SetIndent("", "  ")
			return encoder.Encode(minted)
		},
	}
	cmd.Flags().StringVar(&request.Type, "type", "", "Type of the canary: credential, api_key or url")
	cmd.Flags().StringVar(&request.Label, "label", "", "Name of the canary, which also gives its ID")
	cmd.Flags().StringVar(&request.Username, "username", "", "Username of a credential (default: a generated one)")
	cmd.Flags().StringVar(&placement.Service, "service", "", "Service where you place the canary, needs --location")
	cmd.Flags().StringVar(&placement.Location, "location", "", "Place in that service, such as a file path")
	return cmd
}
