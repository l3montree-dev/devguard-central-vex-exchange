package cmd

import (
	"fmt"
	"log/slog"
	"time"

	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/exchange"
	"github.com/spf13/cobra"
)

var recommendationsCmd = &cobra.Command{
	Use:   "recommendations",
	Short: "Delete expired statements and update the recommendations once",
	RunE: func(cmd *cobra.Command, args []string) error {
		server, db, err := newServer()
		if err != nil {
			return err
		}
		if err := database.DeleteStatementsOlderThan(db, time.Now().Add(-exchange.VEXStatementExpirationDuration)); err != nil {
			return fmt.Errorf("could not delete expired vex statements: %w", err)
		}
		start := time.Now()
		if err := server.UpdateRecommendations(); err != nil {
			return fmt.Errorf("could not update recommendations: %w", err)
		}
		slog.Info("updated recommendations", "duration", time.Since(start))
		return nil
	},
}

func init() {
	rootCmd.AddCommand(recommendationsCmd)
}
