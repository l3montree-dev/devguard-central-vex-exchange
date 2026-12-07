package cmd

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/labstack/echo/v4"
	"github.com/labstack/echo/v4/middleware"
	"github.com/spf13/cobra"
)

var serveCmd = &cobra.Command{
	Use:   "serve",
	Short: "Start the HTTP server together with the recommendation and artifact daemons",
	RunE: func(cmd *cobra.Command, args []string) error {
		server, _, err := newServer()
		if err != nil {
			return err
		}
		go server.RunRecommendationDaemon()
		go server.RunArtifactDaemon()

		e := echo.New()
		e.HideBanner = true
		e.Use(middleware.Recover())

		e.GET("/health", func(ctx echo.Context) error {
			return ctx.JSON(http.StatusOK, map[string]string{"status": "ok"})
		})
		server.RegisterRoutes(e)

		slog.Info("starting server on :9090")
		if err := e.Start(":9090"); err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("server failed: %w", err)
		}
		return nil
	},
}

func init() {
	rootCmd.AddCommand(serveCmd)
}
