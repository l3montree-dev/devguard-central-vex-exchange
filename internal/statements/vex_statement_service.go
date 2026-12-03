package statements

import (
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/constants"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database/models"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database/repositories"
	"github.com/l3montree-dev/devguard-central-vex-exchange/normalize"
	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
)

type VEXStatementService struct {
	vexStatementRepository *repositories.VEXStatementRepository
}

func NewVEXStatementService(vexStatementRepository *repositories.VEXStatementRepository) *VEXStatementService {
	return &VEXStatementService{
		vexStatementRepository: vexStatementRepository,
	}
}

// HandleAndReplace returns the number of accepted statements.
func (service *VEXStatementService) HandleAndReplace(instanceID uuid.UUID, submission schemas.VEXSubmission) (int, error) {
	pathPatternStatements, celStatements := validStatements(instanceID, submission, time.Now())
	pathPatternStatements = consistentStatements(pathPatternStatements, constants.DominanceThreshold)
	celStatements = consistentStatements(celStatements, constants.DominanceThreshold)

	if err := service.vexStatementRepository.ReplaceForInstance(nil, instanceID, pathPatternStatements, celStatements); err != nil {
		return 0, err
	}
	return len(pathPatternStatements) + len(celStatements), nil
}

func (service *VEXStatementService) DeleteExpired(expirationDuration time.Duration) error {
	cutoffTime := time.Now().Add(-expirationDuration)
	return service.vexStatementRepository.DeleteOlderThan(nil, cutoffTime)
}

// validStatements normalizes the submitted statements and sets their import time. CEL statements that only
// check one vulnerability and a path pattern become path pattern statements. Every statement that does not
// match its schema afterwards is dropped.
func validStatements(instanceID uuid.UUID, submission schemas.VEXSubmission, importTime time.Time) ([]models.PathPatternStatement, []models.CELStatement) {
	pathPatternStatements := make([]models.PathPatternStatement, 0, len(submission.PathPatternStatements))
	celStatements := make([]models.CELStatement, 0, len(submission.CELStatements))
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
		pathPatternStatements = append(pathPatternStatements, models.NewPathPatternStatement(instanceID, statement))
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
		celStatements = append(celStatements, models.NewCELStatement(instanceID, statement))
	}

	if dropped > 0 {
		slog.Warn("dropped VEX statements that do not match their schema or have an invalid expression", "dropped", dropped)
	}
	return pathPatternStatements, celStatements
}

// consistentStatements reduces the statements of one instance to one statement per candidate. Contradicting
// statements on a candidate are dropped, unless one status reaches the dominance threshold.
func consistentStatements[Statement models.Voter](statements []Statement, dominanceThreshold float64) []Statement {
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

func dominantStatement[Statement models.Voter](group []Statement, dominanceThreshold float64) (Statement, bool) {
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
