// Copyright 2026 refaeishikho
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package statements

import (
	"log/slog"
	"sort"
	"time"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/constants"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database/models"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database/repositories"
	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
	"github.com/l3montree-dev/devguard/normalize"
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

// validStatements sets the import time of the submitted statements and drops every statement
// that does not match its schema afterwards. CEL expressions are normalized, so that equivalent expressions
// vote on the same candidate.
func validStatements(instanceID uuid.UUID, submission schemas.VEXSubmission, importTime time.Time) []models.VEXStatement {
	statements := make([]models.VEXStatement, 0, len(submission.PathPatternStatements)+len(submission.CELStatements))
	dropped := 0

	for _, statement := range submission.PathPatternStatements {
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
		normalized, err := normalize.NormalizeCELExpression(statement.CELExpression)
		if err != nil {
			dropped++
			continue
		}
		statement.CELExpression = normalized.CELExpression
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
