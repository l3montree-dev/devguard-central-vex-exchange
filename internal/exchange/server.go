package exchange

import (
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database"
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

	artifactDir string
	signingKey  []byte
	// a request has to open the file of the version it announces
	artifactsMutex sync.RWMutex
	archives       map[string]publishedArchive
}

func NewServer(db *gorm.DB, config Config) *Server {
	collectors := make(map[string]CollectorConfig, len(config.Collectors))
	for _, collector := range config.Collectors {
		collectors[collector.ID] = collector
	}
	return &Server{db: db, collectors: collectors, artifactDir: config.ArtifactDir, signingKey: config.SigningKey, archives: map[string]publishedArchive{}}
}

func (server *Server) RegisterRoutes(e *echo.Echo) {
	e.POST("/instances/register", server.Register, RegistrationAuthMiddleware())

	collectorRoutes := e.Group("/datasets/:dataset/statements", server.CollectorAuthMiddleware())
	collectorRoutes.POST("", server.CreateDatasetStatements)
	// POST, a body on DELETE is dropped by some proxies and clients
	collectorRoutes.POST("/delete", server.DeleteDatasetStatements)
	collectorRoutes.POST("/prune", server.PruneDatasetStatements)
	collectorRoutes.GET("/latest-timestamp", server.GetLatestDatasetTimestamp)

	instanceRoutes := e.Group("", server.InstanceAuthMiddleware())
	instanceRoutes.POST("/vex-statements", server.SubmitStatements)
	instanceRoutes.GET("/artifacts/datasets", server.ListDatasetArchives)
	instanceRoutes.GET("/artifacts/datasets/:dataset", server.GetDatasetArchive)
	instanceRoutes.GET("/artifacts/datasets/:dataset/diff", server.GetDatasetDiff)
	instanceRoutes.GET("/artifacts/recommendations", server.GetRecommendationsArchive)
	instanceRoutes.GET("/artifacts/recommendations/diff", server.GetRecommendationsDiff)
}

// only for the API docs, echo writes this body for every error
type ErrorResponse struct {
	Message string `json:"message"`
}

// the fingerprint is not part of the request, the server derives it from the public key
type registerRequest struct {
	PublicKey string `json:"publicKey"`
}

// Register godoc
//
//	@ID		registerInstance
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
