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
	collectorRoutes.POST("", server.CreateDatasetStatements)
	// POST, a body on DELETE is dropped by some proxies and clients
	collectorRoutes.POST("/delete", server.DeleteDatasetStatements)
	collectorRoutes.POST("/prune", server.PruneDatasetStatements)
	collectorRoutes.GET("/latest-timestamp", server.GetLatestDatasetTimestamp)

	instanceRoutes := e.Group("", server.InstanceAuthMiddleware())
	instanceRoutes.POST("/vex-statements", server.SubmitStatements)
	instanceRoutes.POST("/recommendations/query", server.QueryRecommendations)
	instanceRoutes.POST("/datasets/statements/query", server.QueryDatasets)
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

// QueryRecommendations godoc
//
//	@ID				queryRecommendations
//	@Summary		Query the recommendations about purls or ecosystems
//	@Description	Returns the path pattern recommendations whose path pattern ends with one of the purls in any version, or with a purl of one of the ecosystems, one page at a time. CEL recommendations cannot be matched by purl, all of them are on the first page. The instance checks the version constraints of the path patterns itself.
//	@Tags			recommendations
//	@Accept			json
//	@Produce		json
//	@Param			query	body		schemas.Query	true	"at most 100000 purls, a page has at most 10000 path pattern recommendations"
//	@Success		200		{object}	schemas.RecommendationPage
//	@Failure		400		{object}	ErrorResponse
//	@Failure		401		{object}	ErrorResponse
//	@Security		InstanceSignature
//	@Router			/recommendations/query [post]
func (server *Server) QueryRecommendations(ctx echo.Context) error {
	var query schemas.Query
	if err := ctx.Bind(&query); err != nil {
		return echo.NewHTTPError(http.StatusBadRequest, "invalid request body").WithInternal(err)
	}
	parsed, err := parseQuery(query)
	if err != nil {
		return err
	}

	pathPatternRecommendations, err := database.QueryPathPatternRecommendations(server.db, parsed.purlsWithoutVersion, parsed.ecosystems, parsed.after, parsed.limit)
	if err != nil {
		slog.Error("could not query path pattern recommendations", "err", err)
		return echo.NewHTTPError(http.StatusInternalServerError, "internal server error")
	}
	var celRecommendations []database.CELRecommendation
	if query.Cursor == "" {
		if celRecommendations, err = database.GetAll[database.CELRecommendation](server.db); err != nil {
			slog.Error("could not load cel recommendations", "err", err)
			return echo.NewHTTPError(http.StatusInternalServerError, "internal server error")
		}
	}

	page := schemas.RecommendationPage{Recommendations: make([]schemas.VEXRecommendation, 0, len(pathPatternRecommendations)+len(celRecommendations))}
	for _, recommendation := range pathPatternRecommendations {
		page.Recommendations = append(page.Recommendations, recommendation.ToSchema())
	}
	for _, recommendation := range celRecommendations {
		page.Recommendations = append(page.Recommendations, recommendation.ToSchema())
	}
	if len(pathPatternRecommendations) == parsed.limit {
		page.NextCursor = pathPatternRecommendations[len(pathPatternRecommendations)-1].Signature.String()
	}
	return ctx.JSON(http.StatusOK, page)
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
