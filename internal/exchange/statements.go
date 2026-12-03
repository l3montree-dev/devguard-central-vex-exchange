package exchange

import (
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database"
	"github.com/l3montree-dev/devguard-central-vex-exchange/normalize"
	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
	"github.com/labstack/echo/v4"
)

const (
	// DominanceThreshold is the share one status needs among the contradicting statements of one instance
	DominanceThreshold             = 0.8
	VEXStatementExpirationDuration = 3 * 24 * time.Hour
)

// SubmitStatements godoc
//
//	@Summary		Submit the statements of an instance
//	@Description	Replaces the statements of the instance with the submitted ones. CEL statements that only check one vulnerability and a path pattern are converted into path pattern statements, statements that do not match their schema are dropped.
//	@Tags			statements
//	@Accept			json
//	@Param			submission	body	schemas.VEXSubmission	true	"statements, import_time is set by the exchange"
//	@Success		204
//	@Failure		400	{object}	ErrorResponse
//	@Failure		401	{object}	ErrorResponse
//	@Security		InstanceSignature
//	@Router			/vex-statements [post]
func (server *Server) SubmitStatements(ctx echo.Context) error {
	instance := GetInstance(ctx)

	var submission schemas.VEXSubmission
	if err := ctx.Bind(&submission); err != nil {
		return echo.NewHTTPError(http.StatusBadRequest, "invalid request body").WithInternal(err)
	}

	pathPatternStatements, celStatements := validStatements(instance.ID, submission, time.Now())
	pathPatternStatements = consistentStatements(pathPatternStatements, DominanceThreshold)
	celStatements = consistentStatements(celStatements, DominanceThreshold)

	if err := database.ReplaceStatementsForInstance(server.db, instance.ID, pathPatternStatements, celStatements); err != nil {
		slog.Error("could not store submitted vex statements", "fingerprint", instance.Fingerprint, "err", err)
		return echo.NewHTTPError(http.StatusInternalServerError, "internal server error")
	}

	slog.Info("stored submitted vex statements", "fingerprint", instance.Fingerprint, "submitted", len(submission.PathPatternStatements)+len(submission.CELStatements), "accepted", len(pathPatternStatements)+len(celStatements))
	return ctx.NoContent(http.StatusNoContent)
}

// validStatements normalizes the submitted statements and sets their import time. CEL statements that only
// check one vulnerability and a path pattern become path pattern statements. Every statement that does not
// match its schema afterwards is dropped.
func validStatements(instanceID uuid.UUID, submission schemas.VEXSubmission, importTime time.Time) ([]database.CrowdsourcedPathPatternStatement, []database.CrowdsourcedCELStatement) {
	pathPatternStatements := make([]database.CrowdsourcedPathPatternStatement, 0, len(submission.PathPatternStatements))
	celStatements := make([]database.CrowdsourcedCELStatement, 0, len(submission.CELStatements))
	dropped := 0

	acceptPathPatternStatement := func(statement schemas.PathPatternVEXStatement) {
		statement = normalize.PathPatternStatement(statement)
		// only upstream statements come from a dataset
		statement.Dataset = nil
		statement.ImportTime = importTime
		if err := schemas.ValidatePathPatternVEXStatement(statement); err != nil {
			dropped++
			return
		}
		pathPatternStatements = append(pathPatternStatements, database.NewCrowdsourcedPathPatternStatement(instanceID, statement))
	}

	for _, statement := range submission.PathPatternStatements {
		acceptPathPatternStatement(statement)
	}

	for _, statement := range submission.CELStatements {
		statement, err := normalize.CELStatement(statement)
		if err != nil {
			dropped++
			continue
		}
		if pathPatternStatement, ok := normalize.PathPatternStatementOfCEL(statement); ok {
			acceptPathPatternStatement(pathPatternStatement)
			continue
		}

		statement.ImportTime = importTime
		if err := schemas.ValidateCELVEXStatement(statement); err != nil {
			dropped++
			continue
		}
		celStatements = append(celStatements, database.NewCrowdsourcedCELStatement(instanceID, statement))
	}

	if dropped > 0 {
		slog.Warn("dropped VEX statements that do not match their schema or have an invalid expression", "dropped", dropped)
	}
	return pathPatternStatements, celStatements
}

// consistentStatements reduces the statements of one instance to one statement per candidate. Contradicting
// statements on a candidate are dropped, unless one status reaches the dominance threshold.
func consistentStatements[Statement database.Voter](statements []Statement, dominanceThreshold float64) []Statement {
	groups := make(map[uuid.UUID][]Statement)
	for _, statement := range statements {
		signature := statement.Vote().Signature
		groups[signature] = append(groups[signature], statement)
	}

	signatures := make([]uuid.UUID, 0, len(groups))
	for signature := range groups {
		signatures = append(signatures, signature)
	}
	slices.SortFunc(signatures, func(a, b uuid.UUID) int {
		return strings.Compare(a.String(), b.String())
	})

	consistent := make([]Statement, 0, len(signatures))
	contradicting := 0
	for _, signature := range signatures {
		dominant, ok := dominantStatement(groups[signature], dominanceThreshold)
		if !ok {
			contradicting++
			continue
		}
		consistent = append(consistent, dominant)
	}
	if contradicting > 0 {
		slog.Info("skipped contradicting VEX statements without a dominant status", "groups", contradicting)
	}
	return consistent
}

func dominantStatement[Statement database.Voter](group []Statement, dominanceThreshold float64) (Statement, bool) {
	statementsPerStatus := make(map[schemas.Status]int)
	for _, statement := range group {
		statementsPerStatus[statement.Vote().Status]++
	}

	for _, statement := range group {
		share := float64(statementsPerStatus[statement.Vote().Status]) / float64(len(group))
		if share >= dominanceThreshold {
			return statement, true
		}
	}
	var none Statement
	return none, false
}
