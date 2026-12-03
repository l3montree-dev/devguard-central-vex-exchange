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

package recommendations

import (
	"time"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/constants"

	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database/models"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database/repositories"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/instances"
	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
	"gorm.io/gorm"
)

type RecommendationService struct {
	recommendationRepository *repositories.RecommendationRepository
	vexStatementRepository   *repositories.VEXStatementRepository
	instanceRepository       *repositories.InstanceRepository
	instanceService          *instances.InstanceService
}

func NewRecommendationService(recommendationRepository *repositories.RecommendationRepository, vexStatementRepository *repositories.VEXStatementRepository, instanceRepository *repositories.InstanceRepository, instanceService *instances.InstanceService) *RecommendationService {
	return &RecommendationService{
		recommendationRepository: recommendationRepository,
		vexStatementRepository:   vexStatementRepository,
		instanceRepository:       instanceRepository,
		instanceService:          instanceService,
	}
}

func (service *RecommendationService) UpdateRecommendations() error {
	return service.recommendationRepository.GetDB(nil).Transaction(func(tx *gorm.DB) error {
		statements, err := service.vexStatementRepository.GetAll(tx)
		if err != nil {
			return err
		}

		instances, err := service.instanceRepository.GetAll(tx)
		if err != nil {
			return err
		}

		eligibleInstances := filterEligibleInstances(instances, time.Now())

		// group the statements by the candidate they vote on
		statementGroups := make(map[string][]models.VEXStatement)
		for _, statement := range statements {
			statementGroups[statement.Signature] = append(statementGroups[statement.Signature], statement)
		}

		var recommendations []models.VEXRecommendation
		// number of lost votings per instance ID
		lostVotingsPerInstance := make(map[uuid.UUID]int)
		for _, statementGroup := range statementGroups {
			recommendation, groupLoserIDs, ok := vote(statementGroup, eligibleInstances)
			if !ok {
				continue
			}
			recommendations = append(recommendations, recommendation)
			for _, instanceID := range groupLoserIDs {
				lostVotingsPerInstance[instanceID]++
			}
		}

		// Replace all recommendations in the database with the newly calculated ones
		if err := service.recommendationRepository.ReplaceAll(tx, recommendations); err != nil {
			return err
		}

		return service.instanceService.RecalculateDynamicTrustScores(tx, lostVotingsPerInstance)
	})
}

func filterEligibleInstances(instances []models.Instance, now time.Time) map[uuid.UUID]models.Instance {
	eligible := make(map[uuid.UUID]models.Instance)
	for _, instance := range instances {
		if instance.Status == models.InstanceStatusBlocked || now.Sub(instance.CreatedAt) < constants.MinimumInstanceAge {
			continue
		}
		eligible[instance.ID] = instance
	}
	return eligible
}

func vote(statementGroup []models.VEXStatement, eligibleInstances map[uuid.UUID]models.Instance) (models.VEXRecommendation, []uuid.UUID, bool) {
	// sum up the voting weights per status, counting only eligible instances
	weightPerStatus := make(map[schemas.Status]float64)
	var votes []models.VEXStatement
	var totalWeight float64
	// instances without voting weight vote, but do not count towards the minimum number of voters
	weightedVoters := 0
	for _, statement := range statementGroup {
		instance, ok := eligibleInstances[statement.InstanceID]
		if !ok {
			continue
		}
		votes = append(votes, statement)
		weightPerStatus[statement.Status()] += instance.VotingWeight()
		totalWeight += instance.VotingWeight()
		if instance.VotingWeight() > 0 {
			weightedVoters++
		}
	}

	if weightedVoters < constants.MinimumVotersForRecommendation || totalWeight == 0 {
		return models.VEXRecommendation{}, []uuid.UUID{}, false
	}

	// determine the strongest and the second strongest status
	var winner schemas.Status
	var winnerWeight, runnerUpWeight float64
	for status, weight := range weightPerStatus {
		if weight > winnerWeight {
			runnerUpWeight = winnerWeight
			winner, winnerWeight = status, weight
		} else if weight > runnerUpWeight {
			runnerUpWeight = weight
		}
	}

	winnerShare := winnerWeight / totalWeight
	runnerUpShare := runnerUpWeight / totalWeight
	if winnerShare-runnerUpShare < constants.MinimumShareDifferenceForRecommendation {
		// tie: no recommendation and no trust score changes
		return models.VEXRecommendation{}, []uuid.UUID{}, false
	}

	var loserInstanceIDs []uuid.UUID
	var winningVote *models.VEXStatement
	for _, statement := range votes {
		if statement.Status() != winner {
			loserInstanceIDs = append(loserInstanceIDs, statement.InstanceID)
		} else if winningVote == nil {
			winningVote = &statement
		}
	}

	return models.VEXRecommendation{
		Recommendation: schemas.VEXRecommendation{
			PathPatternStatement: winningVote.PathPatternStatement,
			CELStatement:         winningVote.CELStatement,
			ConfidenceScore:      calculateConfidenceScore(winnerWeight, winnerShare),
		},
	}, loserInstanceIDs, true
}

func calculateConfidenceScore(supportingWeight float64, winnerShare float64) float64 {
	return min(supportingWeight*winnerShare*constants.ConfidenceScorePerTrustUnit, 1)
}
