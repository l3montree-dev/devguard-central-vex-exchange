package cmd

import (
	"fmt"
	"log/slog"

	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database"
	"github.com/spf13/cobra"
)

var migrateCmd = &cobra.Command{
	Use:   "migrate",
	Short: "Migrate the database schema",
	RunE: func(cmd *cobra.Command, args []string) error {
		db, err := database.Init()
		if err != nil {
			return fmt.Errorf("failed to initialize database: %w", err)
		}
		if err := database.Migrate(db); err != nil {
			return fmt.Errorf("could not migrate database: %w", err)
		}
		slog.Info("migrated database")
		return nil
	},
}

func init() {
	rootCmd.AddCommand(migrateCmd)
}
