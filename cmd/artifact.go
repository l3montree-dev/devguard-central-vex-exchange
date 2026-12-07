package cmd

import (
	"fmt"
	"log/slog"
	"time"

	"github.com/spf13/cobra"
)

var artifactCmd = &cobra.Command{
	Use:   "artifact",
	Short: "Publish the dataset archives once",
	RunE: func(cmd *cobra.Command, args []string) error {
		server, _, err := newServer()
		if err != nil {
			return err
		}
		start := time.Now()
		if err := server.PublishArtifacts(); err != nil {
			return fmt.Errorf("could not publish artifacts: %w", err)
		}
		slog.Info("published artifacts", "duration", time.Since(start))
		return nil
	},
}

func init() {
	rootCmd.AddCommand(artifactCmd)
}
