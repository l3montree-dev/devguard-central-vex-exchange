// Package main is the exploitability exchange server.
//
//	@title			Exploitability Exchange
//	@version		1.0
//	@description	DevGuard instances submit their VEX statements and fetch the recommendations the exchange votes from them. Collectors publish the statements of upstream datasets, which instances query by purl.
package main

// every security scheme needs its own comment block, swag names all schemes of a block after the first one

//	@securityDefinitions.apikey	InstanceSignature
//	@in							header
//	@name						Signature
//	@description				HTTP message signature (RFC 9421) over @method and content-digest with the P-256 key of the instance, together with the Signature-Input, Content-Digest and X-Fingerprint headers.

//	@securityDefinitions.apikey	CollectorID
//	@in							header
//	@name						X-Collector-ID
//	@description				Id of a collector configured on the exchange.

//	@securityDefinitions.apikey	CollectorSecret
//	@in							header
//	@name						Authorization
//	@description				Shared secret of the collector as "Bearer <secret>".

//go:generate go run github.com/swaggo/swag/v2/cmd/swag@v2.0.0-rc6 init --v3.1 --generalInfo main.go --output docs --outputTypes json,yaml

import (
	"errors"
	"log/slog"
	"net/http"
	"os"

	"github.com/joho/godotenv"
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
	server := exchange.NewServer(db, config)
	go server.RunRecommendationDaemon()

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
