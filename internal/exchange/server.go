// Package exchange is the exploitability exchange server: instances register, submit their VEX statements and
// fetch the recommendations the voting on those statements produces.
package exchange

import (
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database"
	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

const (
	InitialTrustScore            = 0.01
	RecommendationDaemonInterval = 24 * time.Hour
)

type Server struct {
	db         *gorm.DB
	collectors map[string]CollectorConfig
}

func NewServer(db *gorm.DB, config Config) *Server {
	collectors := make(map[string]CollectorConfig, len(config.Collectors))
	for _, collector := range config.Collectors {
		collectors[collector.ID] = collector
	}
	return &Server{db: db, collectors: collectors}
}

func (server *Server) RegisterRoutes(e *echo.Echo) {
	e.POST("/instances/register", server.Register, RegistrationAuthMiddleware())

	collectorRoutes := e.Group("/datasets/:dataset/statements", server.CollectorAuthMiddleware())
	collectorRoutes.GET("", server.ListDatasetStatements)
	collectorRoutes.POST("", server.CreateDatasetStatement)
	collectorRoutes.DELETE("/:id", server.DeleteDatasetStatement)

	instanceRoutes := e.Group("", server.InstanceAuthMiddleware())
	instanceRoutes.POST("/vex-statements", server.SubmitStatements)
	instanceRoutes.GET("/recommendations", server.GetRecommendations)
	instanceRoutes.POST("/datasets/statements/query", server.QueryDatasets)
}

// ErrorResponse documents the body of every error response.
type ErrorResponse struct {
	Message string `json:"message"`
}

// the fingerprint is not part of the request, the server derives it from the public key
type registerRequest struct {
	PublicKey string `json:"publicKey"`
}

// Register godoc
//
//	@Summary		Register an instance
//	@Description	Registers the public key of an instance. The request has to be signed with that key. Registering a known key again changes nothing.
//	@Tags			instances
//	@Accept			json
//	@Param			request	body	registerRequest	true	"hex encoded X and Y of the P-256 public key"
//	@Success		201
//	@Failure		400	{object}	ErrorResponse
//	@Failure		401	{object}	ErrorResponse
//	@Security		InstanceSignature
//	@Router			/instances/register [post]
func (server *Server) Register(ctx echo.Context) error {
	var request registerRequest
	if err := ctx.Bind(&request); err != nil {
		return echo.NewHTTPError(http.StatusBadRequest, "invalid request body").WithInternal(err)
	}

	if err := server.register(request.PublicKey); err != nil {
		// the reason is only logged, so that no internal details are returned to the client
		slog.Error("could not register instance", "err", err)
		return echo.NewHTTPError(http.StatusInternalServerError, "internal server error")
	}

	slog.Info("registered instance", "fingerprint", fingerprintOfPublicKey(request.PublicKey))
	return ctx.NoContent(http.StatusCreated)
}

func (server *Server) register(publicKey string) error {
	if _, err := parsePublicKey(publicKey); err != nil {
		return fmt.Errorf("invalid public key: %w", err)
	}

	instance := database.Instance{
		Fingerprint: fingerprintOfPublicKey(publicKey),
		PublicKey:   publicKey,
		TrustScore:  InitialTrustScore,
	}
	if err := database.CreateInstanceIfNotExists(server.db, &instance); err != nil {
		return fmt.Errorf("could not register instance: %w", err)
	}
	return nil
}

// GetRecommendations godoc
//
//	@Summary	Get the recommendations
//	@Description	Returns the statements that won the voting of the instances, with the confidence in them.
//	@Tags		recommendations
//	@Produce	json
//	@Success	200	{array}		schemas.VEXRecommendation
//	@Failure	401	{object}	ErrorResponse
//	@Security	InstanceSignature
//	@Router		/recommendations [get]
func (server *Server) GetRecommendations(ctx echo.Context) error {
	pathPatternRecommendations, err := database.GetAll[database.PathPatternRecommendation](server.db)
	if err != nil {
		slog.Error("could not load path pattern recommendations", "err", err)
		return echo.NewHTTPError(http.StatusInternalServerError, "internal server error")
	}
	celRecommendations, err := database.GetAll[database.CELRecommendation](server.db)
	if err != nil {
		slog.Error("could not load cel recommendations", "err", err)
		return echo.NewHTTPError(http.StatusInternalServerError, "internal server error")
	}

	response := make([]schemas.VEXRecommendation, 0, len(pathPatternRecommendations)+len(celRecommendations))
	for _, recommendation := range pathPatternRecommendations {
		response = append(response, recommendation.ToSchema())
	}
	for _, recommendation := range celRecommendations {
		response = append(response, recommendation.ToSchema())
	}
	return ctx.JSON(http.StatusOK, response)
}

// RunRecommendationDaemon runs the voting once per interval, independently of the submissions.
func (server *Server) RunRecommendationDaemon() {
	ticker := time.NewTicker(RecommendationDaemonInterval)
	defer ticker.Stop()

	for {
		if err := database.DeleteStatementsOlderThan(server.db, time.Now().Add(-VEXStatementExpirationDuration)); err != nil {
			slog.Error("could not delete expired vex statements", "err", err)
		}

		start := time.Now()
		if err := server.UpdateRecommendations(); err != nil {
			// the daemon keeps running and tries again in the next interval
			slog.Error("could not update recommendations", "err", err)
		} else {
			slog.Info("updated recommendations", "duration", time.Since(start))
		}
		<-ticker.C
	}
}
