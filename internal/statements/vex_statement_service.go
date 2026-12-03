package statements

import (
	"log/slog"
	"sort"
	"time"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/constants"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database/models"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database/repositories"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/normalize"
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

func (service *VEXStatementService) HandleAndReplace(instanceID uuid.UUID, submission schemas.VEXSubmission) ([]models.VEXStatement, error) {
	statements := consistentStatements(validStatements(instanceID, submission, time.Now()), constants.DominanceThreshold)

	if err := service.vexStatementRepository.ReplaceForInstance(nil, instanceID, statements); err != nil {
		return nil, err
	}
	return statements, nil
}

func (service *VEXStatementService) DeleteExpired(expirationDuration time.Duration) error {
	cutoffTime := time.Now().Add(-expirationDuration)
	return service.vexStatementRepository.DeleteOlderThan(nil, cutoffTime)
}

// validStatements normalizes the submitted statements and sets their import time. Every statement that does
// not match its schema afterwards is dropped.
func validStatements(instanceID uuid.UUID, submission schemas.VEXSubmission, importTime time.Time) []models.VEXStatement {
	statements := make([]models.VEXStatement, 0, len(submission.PathPatternStatements)+len(submission.CELStatements))
	dropped := 0

	for _, statement := range submission.PathPatternStatements {
		statement = normalize.PathPatternStatement(statement)
		// only upstream statements come from a dataset
		statement.Dataset = nil
		statement.ImportTime = importTime
		if err := schemas.ValidatePathPatternVEXStatement(statement); err != nil {
			dropped++
			continue
		}
		statements = append(statements, models.VEXStatement{
			InstanceID:           instanceID,
			Signature:            models.Signature(&statement, nil),
			PathPatternStatement: &statement,
		})
	}

	for _, statement := range submission.CELStatements {
		statement, err := normalize.CELStatement(statement)
		if err != nil {
			dropped++
			continue
		}
		statement.ImportTime = importTime
		if err := schemas.ValidateCELVEXStatement(statement); err != nil {
			dropped++
			continue
		}
		statements = append(statements, models.VEXStatement{
			InstanceID:   instanceID,
			Signature:    models.Signature(nil, &statement),
			CELStatement: &statement,
		})
	}

	if dropped > 0 {
		slog.Warn("dropped VEX statements that do not match their schema or have an invalid expression", "dropped", dropped)
	}
	return statements
}

// consistentStatements reduces the statements of one instance to one statement per candidate. Contradicting
// statements on a candidate are dropped, unless one status reaches the dominance threshold.
func consistentStatements(statements []models.VEXStatement, dominanceThreshold float64) []models.VEXStatement {
	groups := make(map[string][]models.VEXStatement)
	for _, statement := range statements {
		groups[statement.Signature] = append(groups[statement.Signature], statement)
	}

	signatures := make([]string, 0, len(groups))
	for signature := range groups {
		signatures = append(signatures, signature)
	}
	sort.Strings(signatures)

	consistent := make([]models.VEXStatement, 0, len(signatures))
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

func dominantStatement(group []models.VEXStatement, dominanceThreshold float64) (models.VEXStatement, bool) {
	statementsPerStatus := make(map[schemas.Status]int)
	for _, statement := range group {
		statementsPerStatus[statement.Status()]++
	}

	for _, statement := range group {
		share := float64(statementsPerStatus[statement.Status()]) / float64(len(group))
		if share >= dominanceThreshold {
			return statement, true
		}
	}
	return models.VEXStatement{}, false
}
