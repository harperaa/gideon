package cli

import (
	"context"
	"errors"
	"fmt"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/harperaa/gideon/v3/internal/artifacts"
	"github.com/harperaa/gideon/v3/internal/builder"
	"github.com/harperaa/gideon/v3/internal/detonation"
	"github.com/harperaa/gideon/v3/internal/parser"
	log "github.com/sirupsen/logrus"
	"github.com/spf13/cobra"
)

func newDetonateCmd() *cobra.Command {
	var (
		sha256 string
		force  bool
	)
	cmd := &cobra.Command{
		Use:   "detonate",
		Short: "Run quarantined artifacts in a sandbox that you provide",
		Long: "Hand captured artifacts to the runner in core.detonation, and write one JSON report\n" +
			"for each of them. Gideon contains no sandbox: isolation is up to the runner.\n\n" +
			"With --sha256, one artifact is detonated and the command exits. Without it, the\n" +
			"command serves the operator API and the auto mode, whichever is enabled.\n\n" +
			"This is off by default. Never run it in the process, container or machine of a decoy.",
		Example: "  gideon detonate --sha256 <hash>\n" +
			"  gideon detonate --conf-core ./detonation.yaml",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			parent := cmd.Context()
			if parent == nil {
				parent = context.Background()
			}
			ctx, stop := signal.NotifyContext(parent, syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			if cmd.Flags().Changed("sha256") {
				return detonateOne(ctx, cmd, sha256, force)
			}
			if force {
				return errors.New("--force requires --sha256")
			}
			return detonateForever(ctx)
		},
	}
	flags := cmd.Flags()
	flags.StringVar(&sha256, "sha256", "", "Detonate this artifact and exit")
	flags.BoolVar(&force, "force", false, "Detonate it again when it already has a report")
	return cmd
}

func detonateOne(ctx context.Context, cmd *cobra.Command, sha256 string, force bool) error {
	core, err := detonationConfiguration()
	if err != nil {
		return err
	}
	// One request does not start anything else.
	core.Core.Detonation.Auto.Enabled = false
	controller, closeAll, err := startDetonation(core)
	if err != nil {
		return err
	}
	defer closeAll()

	report, err := controller.RunOne(ctx, sha256, force)
	if err != nil {
		return err
	}
	path := filepath.Join(core.Core.Detonation.ReportsDirectory, report.SHA256+".json")
	fmt.Fprintf(cmd.OutOrStdout(), "Detonation %s, verdict %s: %s\n", report.Status, report.Verdict, path)
	switch report.Status {
	case detonation.StatusFailed, detonation.StatusInvalidOutput:
		return fmt.Errorf("detonation %s: see the errors in the report", report.Status)
	default:
		return nil
	}
}

func detonateForever(ctx context.Context) error {
	core, err := detonationConfiguration()
	if err != nil {
		return err
	}
	config := core.Core.Detonation
	if !config.API.Enabled && !config.Auto.Enabled {
		return errors.New("nothing to do: use --sha256, or enable core.detonation.api or core.detonation.auto")
	}
	if config.API.Enabled {
		p := parser.Init(rootConfCore, rootConfServices)
		p.UsePersona(core.Core.Persona.ForServices())
		p.UseBait(core.Core.Bait.Engine)
		services, err := p.ReadConfigurationsServices()
		if err != nil {
			return fmt.Errorf("reading services config: %w", err)
		}
		if err := builder.CheckDetonationAPI(core, services); err != nil {
			return err
		}
	}
	controller, closeAll, err := startDetonation(core)
	if err != nil {
		return err
	}
	defer closeAll()

	if config.API.Enabled {
		api, err := detonation.StartAPI(detonation.APIConfig{
			ListenAddress:     config.API.ListenAddress,
			BearerToken:       config.API.BearerToken,
			RequestsPerMinute: config.API.RequestsPerMinute,
		}, controller)
		if err != nil {
			return err
		}
		defer api.Close()
		log.Infof("Detonation API listening on %s", api.Addr())
	}
	<-ctx.Done()
	return nil
}

// detonationConfiguration returns the validated core configuration with the
// defaults filled in. It fails unless detonation is enabled.
func detonationConfiguration() (*parser.GideonCoreConfigurations, error) {
	core, err := parser.Init(rootConfCore, rootConfServices).ReadConfigurationsCore()
	if err != nil {
		return nil, fmt.Errorf("reading core config: %w", err)
	}
	if !core.Core.Detonation.Enabled {
		return nil, errors.New("detonation is disabled: read the documentation about isolation before you set core.detonation.enabled")
	}
	var problems []error
	for _, result := range parser.ValidateCore(core, rootConfCore).Results {
		for _, issue := range result.Issues {
			if issue.Level == parser.LevelError {
				problems = append(problems, errors.New(issue.Message))
			} else {
				log.Warn(issue.Message)
			}
		}
	}
	if len(problems) > 0 {
		return nil, fmt.Errorf("invalid core config: %w", errors.Join(problems...))
	}
	core.Core.Detonation = core.Core.Detonation.WithDefaults()
	core.Core.Artifacts = core.Core.Artifacts.WithDefaults()
	return core, nil
}

func startDetonation(core *parser.GideonCoreConfigurations) (*detonation.Controller, func(), error) {
	config, capture := core.Core.Detonation, core.Core.Artifacts
	var runner detonation.Runner = detonation.FakeRunner{}
	if config.Runner == parser.DetonationRunnerWrapper {
		wrapper, err := detonation.NewWrapperRunner(config.WrapperPath)
		if err != nil {
			return nil, nil, err
		}
		runner = wrapper
	}
	output, err := builder.NewEventOutput(core)
	if err != nil {
		return nil, nil, err
	}
	closeOutput := func() {
		if err := output.Close(); err != nil {
			log.Errorf("closing event output: %s", err.Error())
		}
	}
	controller, err := detonation.Start(detonation.Config{
		Artifacts: artifacts.Config{
			Directory:              capture.Directory,
			MinBodyBytes:           capture.MinBodyBytes,
			MaxArtifactBytes:       capture.MaxArtifactBytes,
			MaxTotalBytes:          capture.MaxTotalBytes,
			RateLimitRequests:      capture.RateLimitRequests,
			RateLimitWindowSeconds: capture.RateLimitWindowSeconds,
			QueueSize:              capture.QueueSize,
		},
		Reports:         config.ReportsDirectory,
		Output:          config.OutputDirectory,
		Timeout:         time.Duration(config.TimeoutSeconds) * time.Second,
		MaxConcurrent:   config.MaxConcurrent,
		MaxPerHour:      config.MaxPerHour,
		MaxOutputBytes:  config.MaxOutputBytes,
		MaxReportsBytes: config.MaxReportsBytes,
		NetworkMode:     config.NetworkMode,
		Trace: detonation.TraceConfig{
			Mode:            config.Trace,
			MaxBytes:        config.TraceMaxBytes,
			MaxEvents:       config.TraceMaxEvents,
			MassFileChanges: config.Alerts.MassFileChanges,
			MassFileWindow:  time.Duration(config.Alerts.MassFileWindowSeconds) * time.Second,
		},
		Auto: detonation.AutoConfig{
			Enabled:    config.Auto.Enabled,
			MimeTypes:  config.Auto.MimeTypes,
			MaxPerHour: config.Auto.MaxPerHour,
		},
	}, runner, output)
	if err != nil {
		closeOutput()
		return nil, nil, err
	}
	log.Infof("Detonation started with the %s runner", runner.Name())
	return controller, func() {
		controller.Close()
		closeOutput()
	}, nil
}
