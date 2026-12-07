package cmd

import (
	"fmt"
	"log/slog"
	"os"

	"github.com/joho/godotenv"
	"github.com/l3montree-dev/devguard-central-vex-exchange/artifact"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/exchange"
	"github.com/lmittmann/tint"
	"github.com/spf13/cobra"
	"gorm.io/gorm"
)

var rootCmd = &cobra.Command{
	Use:           "devguard-central-vex-exchange",
	Short:         "Exploitability Exchange",
	SilenceUsage:  true,
	SilenceErrors: true,
}

func Execute() {
	if err := rootCmd.Execute(); err != nil {
		slog.Error("command failed", "err", err)
		os.Exit(1)
	}
}

func init() {
	cobra.OnInitialize(initLogger, loadEnv)
}

func getLogLevel() slog.Level {
	switch os.Getenv("LOG_LEVEL") {
	case "debug":
		return slog.LevelDebug
	case "info":
		return slog.LevelInfo
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelDebug
	}
}

func initLogger() {
	// LOG_LEVEL = "debug" | "info" | "warn" | "error"
	loggingHandler := tint.NewTextHandler(os.Stdout, &tint.Options{
		AddSource: true,
		Level:     getLogLevel(),
	})
	logger := slog.New(loggingHandler)
	slog.SetDefault(logger)
}

func loadEnv() {
	if err := godotenv.Load(); err != nil {
		slog.Error("error loading .env file", "err", err)
	}
}

// signs once, so an unusable key stops the start instead of every publication
func loadSigningKey(path string) ([]byte, error) {
	key, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if _, err := artifact.Sign(key, nil); err != nil {
		return nil, err
	}
	return key, nil
}

func newServer() (*exchange.Server, *gorm.DB, error) {
	db, err := database.Init()
	if err != nil {
		return nil, nil, fmt.Errorf("failed to initialize database: %w", err)
	}

	configPath := os.Getenv("CONFIG_PATH")
	if configPath == "" {
		configPath = "config.yaml"
	}
	config, err := exchange.LoadConfig(configPath)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to load config %s: %w", configPath, err)
	}
	config.ArtifactDir = os.Getenv("ARTIFACT_DIR")
	if config.ArtifactDir == "" {
		config.ArtifactDir = "artifacts"
	}
	if keyPath := os.Getenv("ARTIFACT_SIGNING_KEY_PATH"); keyPath != "" {
		if config.SigningKey, err = loadSigningKey(keyPath); err != nil {
			return nil, nil, fmt.Errorf("failed to load the artifact signing key %s: %w", keyPath, err)
		}
	}

	server := exchange.NewServer(db, config)
	// the diffs are built against the previously published archives
	if err := server.LoadArtifacts(); err != nil {
		return nil, nil, fmt.Errorf("failed to load the published artifacts from %s: %w", config.ArtifactDir, err)
	}
	return server, db, nil
}
