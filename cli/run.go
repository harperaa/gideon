package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"

	"github.com/harperaa/gideon/v3/internal/builder"
	"github.com/harperaa/gideon/v3/internal/identity"
	"github.com/harperaa/gideon/v3/internal/parser"
	log "github.com/sirupsen/logrus"
	"github.com/spf13/cobra"
)

var (
	runMemLimitMiB int
	runNoBanner    bool
	// testShutdownCh overrides the signal channel for testing. Never set in production.
	testShutdownCh <-chan os.Signal
)

var runCmd = &cobra.Command{
	Use:   "run",
	Short: "Start the honeypot services",
	Long: "Start all honeypot services defined in the configuration directory.\n\n" +
		"The first start creates the identity of this installation, like `gideon init`.",
	RunE: runGideon,
}

func init() {
	runCmd.Flags().IntVarP(&runMemLimitMiB, "mem-limit-mib", "m", 100, "Memory limit in MiB (-1 to disable)")
	runCmd.Flags().BoolVar(&runNoBanner, "no-banner", false, "Print no banner at startup (or set GIDEON_NO_BANNER=1)")
}

func runGideon(cmd *cobra.Command, _ []string) error {
	if runMemLimitMiB > 0 {
		debug.SetMemoryLimit(int64(runMemLimitMiB) * 1024 * 1024)
	}

	p := parser.Init(rootConfCore, rootConfServices)
	p.UseInstall(func(core *parser.GideonCoreConfigurations) (*identity.Install, error) {
		// Here the settings are known, and creating the identity has not logged yet.
		if !runNoBanner {
			writeBanner(cmd.OutOrStdout(), core.Core.Banner, isTerminal(cmd.OutOrStdout()))
		}
		return identity.Open(context.Background(), createOptions(core))
	})

	coreConfigurations, err := p.ReadConfigurationsCore()
	if err != nil {
		return fmt.Errorf("reading core config: %w", err)
	}
	// Until then, nobody can replace the identity.
	defer coreConfigurations.Core.Identity.Install.Close()

	p.UsePersona(coreConfigurations.Core.Persona.ForServices())
	p.UseBait(coreConfigurations.Core.Bait.Engine)
	gideonServicesConfiguration, err := p.ReadConfigurationsServices()
	if err != nil {
		return fmt.Errorf("reading services config: %w", err)
	}

	if len(gideonServicesConfiguration) == 0 && !coreConfigurations.Core.GideonCloud.Enabled {
		return errors.New("no services configured: provide a services directory, set GIDEON_SERVICES_CONFIG, or enable gideon-cloud")
	}

	if validationErr := validateRuntimeConfiguration(coreConfigurations, gideonServicesConfiguration); validationErr != nil {
		return validationErr
	}

	gideonBuilder := builder.NewBuilder()
	director := builder.NewDirector(gideonBuilder)

	gideonBuilder, err = director.BuildGideon(coreConfigurations, gideonServicesConfiguration)
	if err != nil {
		return fmt.Errorf("building gideon: %w", err)
	}
	for _, warning := range coreConfigurations.NameWarnings() {
		log.Warn(warning)
	}

	if err = gideonBuilder.Run(); err != nil {
		return fmt.Errorf("starting services: %w", err)
	}
	defer gideonBuilder.Close()

	sig := func() os.Signal {
		if testShutdownCh != nil {
			return <-testShutdownCh
		}
		quit := make(chan os.Signal, 1)
		signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
		return <-quit
	}()
	fmt.Fprintf(cmd.OutOrStdout(), "\nReceived signal %s, shutting down...\n", sig)

	return nil
}

func validateRuntimeConfiguration(core *parser.GideonCoreConfigurations, services []parser.GideonServiceConfiguration) error {
	serviceResult := parser.Validate(services, nil)
	coreResult := parser.ValidateCore(core, rootConfCore)
	if serviceResult.TotalErrors == 0 && coreResult.TotalErrors == 0 {
		return nil
	}
	for _, result := range serviceResult.Results {
		for _, issue := range result.Issues {
			if issue.Level == parser.LevelError {
				log.Errorf("service configuration %s: %s", result.Filename, issue.Message)
			}
		}
	}
	return fmt.Errorf("runtime configuration validation failed: %d service error(s), %d core error(s)", serviceResult.TotalErrors, coreResult.TotalErrors)
}
