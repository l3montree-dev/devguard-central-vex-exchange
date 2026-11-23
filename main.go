package main

import (
	"errors"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/joho/godotenv"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/daemons"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database/repositories"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/instances"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/middlewares"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/recommendations"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/vexRule"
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

func runHealthcheck() {
	client := http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://localhost:8080/health")
	if err != nil {
		os.Exit(1)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		os.Exit(1)
	}
	os.Exit(0)
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		runHealthcheck()
	}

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
	vexRuleRepository := repositories.NewVEXRuleRepository(db)
	recommendationRepository := repositories.NewRecommendationRepository(db)

	instanceService := instances.NewInstanceService(instanceRepository)
	vexRuleService := vexRule.NewVEXRuleService(vexRuleRepository)
	recommendationService := recommendations.NewRecommendationService(recommendationRepository, vexRuleRepository, instanceRepository, instanceService)

	instanceController := instances.NewInstanceController(instanceService)
	vexRuleController := vexRule.NewVEXRuleController(vexRuleService)
	recommendationController := recommendations.NewRecommendationController(recommendationRepository)

	// the voting runs independently of the submissions, once per interval
	go daemons.RunRecommendationDaemon(recommendationService, vexRuleService)

	e := echo.New()
	e.HideBanner = true
	e.Use(middleware.Recover())

	e.GET("/health", func(ctx echo.Context) error {
		return ctx.JSON(http.StatusOK, map[string]string{"status": "ok"})
	})
	e.POST("/instances/register", instanceController.Register, middlewares.RegistrationAuthMiddleware())

	instanceRoutes := e.Group("", middlewares.InstanceAuthMiddleware(instanceRepository))
	instanceRoutes.POST("/vex-rules", vexRuleController.Submit)
	instanceRoutes.GET("/recommendations", recommendationController.GetAll)

	slog.Info("starting server on :8080")
	if err := e.Start(":8080"); err != nil && !errors.Is(err, http.ErrServerClosed) {
		slog.Error("server failed", "err", err)
	}
}
