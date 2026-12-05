// @title			Exploitability Exchange
// @version		1.0
// @description	DevGuard instances submit their VEX statements, the exchange votes on them and publishes the result as the dataset global-crowdsourced-vexing. Collectors publish the statements of upstream datasets. The exchange packs every dataset into an archive every 12 hours, which instances download.
package main

// every security scheme needs its own comment block, swag names all schemes of a block after the first one

//	@securityDefinitions.apikey	InstanceSignature
//	@in							header
//	@name						Signature
//	@description				HTTP message signature (RFC 9421) over @method and content-digest with the P-256 key of the instance, together with the Signature-Input, Content-Digest and X-Fingerprint headers.

//	@securityDefinitions.apikey	CollectorSecret
//	@in							header
//	@name						Authorization
//	@description				Shared secret of the collector as "Bearer <secret>", sent together with the X-Collector-ID header.

//go:generate go run github.com/swaggo/swag/v2/cmd/swag@v2.0.0-rc6 init --v3.1 --generalInfo main.go --output docs --outputTypes json,yaml

import (
	"errors"
	"log/slog"
	"net/http"
	"os"

	"github.com/joho/godotenv"
	"github.com/l3montree-dev/devguard-central-vex-exchange/artifact"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/exchange"
	"github.com/labstack/echo/v4"
	"github.com/labstack/echo/v4/middleware"
	"github.com/lmittmann/tint"
)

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

func main() {
	initLogger()

	err := godotenv.Load()
	if err != nil {
		slog.Error("error loading .env file", "err", err)
	}

	db, err := database.Init()
	if err != nil {
		slog.Error("failed to initialize database", "err", err)
		return
	}

	configPath := os.Getenv("CONFIG_PATH")
	if configPath == "" {
		configPath = "config.yaml"
	}
	config, err := exchange.LoadConfig(configPath)
	if err != nil {
		slog.Error("failed to load config", "path", configPath, "err", err)
		return
	}
	config.ArtifactDir = os.Getenv("ARTIFACT_DIR")
	if config.ArtifactDir == "" {
		config.ArtifactDir = "artifacts"
	}
	if keyPath := os.Getenv("ARTIFACT_SIGNING_KEY_PATH"); keyPath != "" {
		if config.SigningKey, err = loadSigningKey(keyPath); err != nil {
			slog.Error("failed to load the artifact signing key", "path", keyPath, "err", err)
			return
		}
	}

	server := exchange.NewServer(db, config)
	if err := server.LoadArtifacts(); err != nil {
		slog.Error("failed to load the published artifacts", "dir", config.ArtifactDir, "err", err)
		return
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

	slog.Info("starting server on :8080")
	if err := e.Start(":8080"); err != nil && !errors.Is(err, http.ErrServerClosed) {
		slog.Error("server failed", "err", err)
	}
}
