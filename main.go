package main

import (
	"errors"
	"log/slog"
	"net/http"
	"os"

	"github.com/joho/godotenv"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database/repositories"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/instances"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/middlewares"
	"github.com/labstack/echo/v4"
	"github.com/labstack/echo/v4/middleware"
	"github.com/lmittmann/tint"
	"gorm.io/gorm"
)

type DB = *gorm.DB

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

	instanceRepository := repositories.NewInstanceRepository(db)
	instanceService := instances.NewInstanceService(instanceRepository)
	instanceController := instances.NewInstanceController(instanceService)

	e := echo.New()
	e.HideBanner = true
	e.Use(middleware.Recover())

	e.GET("/health", func(ctx echo.Context) error {
		return ctx.JSON(http.StatusOK, map[string]string{"status": "ok"})
	})
	e.POST("/instances/register", instanceController.Register, middlewares.RegistrationAuthMiddleware())

	instanceRoutes := e.Group("", middlewares.InstanceAuthMiddleware(instanceRepository))
	_ = instanceRoutes // TODO: submission and retrieval of VEX rules

	slog.Info("starting server on :8082")
	if err := e.Start(":8082"); err != nil && !errors.Is(err, http.ErrServerClosed) {
		slog.Error("server failed", "err", err)
	}
}
