package cli

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/harperaa/gideon/v3/internal/analysis"
	log "github.com/sirupsen/logrus"
	"github.com/spf13/cobra"
)

func newAnalyzeCmd() *cobra.Command {
	var (
		quarantine string
		reports    string
		rulesDir   string
		once       bool
		interval   time.Duration
		timeout    time.Duration
		maxBytes   int64
	)
	cmd := &cobra.Command{
		Use:   "analyze",
		Short: "Write static analysis reports for quarantined artifacts",
		Long: "Examine captured artifacts and write one JSON report for each of them.\n" +
			"Artifacts are only read, never executed or changed. The command uses no network,\n" +
			"so run it separately from the honeypot, without network access.",
		Example: "  gideon analyze --once\n" +
			"  gideon analyze --quarantine /quarantine --reports /reports --rules ./rules",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			rules, err := analysis.LoadRules(rulesDir)
			if err != nil {
				return err
			}
			worker, err := analysis.NewWorker(analysis.Config{
				// Read here, not as flag defaults, so that --help does not
				// depend on the environment.
				Quarantine: cmp.Or(quarantine, os.Getenv("GIDEON_ARTIFACTS_DIRECTORY"), "./quarantine"),
				Reports:    cmp.Or(reports, os.Getenv("GIDEON_ANALYSIS_REPORTS_DIRECTORY"), "./reports"),
				Interval:   interval,
				Timeout:    timeout,
				MaxBytes:   maxBytes,
				Rules:      rules,
			})
			if err != nil {
				return err
			}
			defer worker.Close()

			parent := cmd.Context()
			if parent == nil {
				parent = context.Background()
			}
			ctx, stop := signal.NotifyContext(parent, syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			if once {
				written, err := worker.RunOnce(ctx)
				if err != nil {
					return err
				}
				fmt.Fprintf(cmd.OutOrStdout(), "Wrote %d report(s)\n", written)
				return nil
			}
			log.Infof("Static analysis started with %d rule(s)", rules.Len())
			return worker.Run(ctx)
		},
	}
	flags := cmd.Flags()
	flags.StringVar(&quarantine, "quarantine", "", "Quarantine directory, only read (default $GIDEON_ARTIFACTS_DIRECTORY or ./quarantine)")
	flags.StringVar(&reports, "reports", "", "Report directory, outside the quarantine (default $GIDEON_ANALYSIS_REPORTS_DIRECTORY or ./reports)")
	flags.StringVar(&rulesDir, "rules", "", "Directory with more YARA rules (.yar, .yara)")
	flags.BoolVar(&once, "once", false, "Analyze what is there now and exit")
	flags.DurationVar(&interval, "interval", analysis.DefaultInterval, "Time between looks at the quarantine")
	flags.DurationVar(&timeout, "timeout", analysis.DefaultTimeout, "Time limit for one artifact")
	flags.Int64Var(&maxBytes, "max-bytes", analysis.DefaultMaxBytes, "How much of one artifact is read")
	return cmd
}
