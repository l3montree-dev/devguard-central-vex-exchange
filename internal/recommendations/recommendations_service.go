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
	"gorm.io/gorm"
)

type RecommendationService struct {
	recommendationRepository *repositories.RecommendationRepository
	vexRuleRepository        *repositories.VEXRuleRepository
	instanceRepository       *repositories.InstanceRepository
	instanceService          *instances.InstanceService
}

func NewRecommendationService(recommendationRepository *repositories.RecommendationRepository, vexRuleRepository *repositories.VEXRuleRepository, instanceRepository *repositories.InstanceRepository, instanceService *instances.InstanceService) *RecommendationService {
	return &RecommendationService{
		recommendationRepository: recommendationRepository,
		vexRuleRepository:        vexRuleRepository,
		instanceRepository:       instanceRepository,
		instanceService:          instanceService,
	}
}

func (service *RecommendationService) UpdateRecommendations() error {
	return service.recommendationRepository.GetDB(nil).Transaction(func(tx *gorm.DB) error {
		vexRules, err := service.vexRuleRepository.GetAll(tx)
		if err != nil {
			return err
		}

		instances, err := service.instanceRepository.GetAll(tx)
		if err != nil {
			return err
		}

		eligibleInstances := filterEligibleInstances(instances, time.Now())

		// group VEX rules by normalized CEL expression
		vexRuleGroups := make(map[string][]models.VEXRule)
		for _, vexRule := range vexRules {
			vexRuleGroups[vexRule.VexRuleSignature] = append(vexRuleGroups[vexRule.VexRuleSignature], vexRule)
		}

		var recommendations []models.Recommendation
		// number of lost votings per instance ID
		lostVotingsPerInstance := make(map[uuid.UUID]int)
		for _, vexRuleGroup := range vexRuleGroups {
			recommendation, groupLoserIDs, ok := vote(vexRuleGroup, eligibleInstances)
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

func vote(vexRuleGroup []models.VEXRule, eligibleInstances map[uuid.UUID]models.Instance) (models.Recommendation, []uuid.UUID, bool) {
	// sum up the voting weights per assessment, counting only eligible instances
	weightPerAssessment := make(map[models.VulnEventType]float64)
	var votes []models.VEXRule
	var totalWeight float64
	// instances without voting weight vote, but do not count towards the minimum number of voters
	weightedVoters := 0
	for _, vexRule := range vexRuleGroup {
		instance, ok := eligibleInstances[vexRule.InstanceID]
		if !ok {
			continue
		}
		votes = append(votes, vexRule)
		weightPerAssessment[vexRule.EventType] += instance.VotingWeight()
		totalWeight += instance.VotingWeight()
		if instance.VotingWeight() > 0 {
			weightedVoters++
		}
	}

	if weightedVoters < constants.MinimumVotersForRecommendation || totalWeight == 0 {
		return models.Recommendation{}, []uuid.UUID{}, false
	}

	// determine the strongest and the second strongest assessment
	var winner models.VulnEventType
	var winnerWeight, runnerUpWeight float64
	for assessment, weight := range weightPerAssessment {
		if weight > winnerWeight {
			runnerUpWeight = winnerWeight
			winner, winnerWeight = assessment, weight
		} else if weight > runnerUpWeight {
			runnerUpWeight = weight
		}
	}

	winnerShare := winnerWeight / totalWeight
	runnerUpShare := runnerUpWeight / totalWeight
	if winnerShare-runnerUpShare < constants.MinimumShareDifferenceForRecommendation {
		// tie: no recommendation and no trust score changes
		return models.Recommendation{}, []uuid.UUID{}, false
	}

	var loserInstanceIDs []uuid.UUID
	var winningVote models.VEXRule
	for _, vexRule := range votes {
		if vexRule.EventType != winner {
			loserInstanceIDs = append(loserInstanceIDs, vexRule.InstanceID)
		} else if winningVote.EventType == "" {
			winningVote = vexRule
		}
	}

	return models.Recommendation{
		CVEScope:                winningVote.CVEScope,
		CELExpression:           winningVote.CELExpression,
		EventType:               winner,
		Title:                   winningVote.Title,
		Justification:           winningVote.Justification,
		MechanicalJustification: winningVote.MechanicalJustification,
		ConfidenceScore:         calculateConfidenceScore(winnerWeight, winnerShare),
	}, loserInstanceIDs, true
}

func calculateConfidenceScore(supportingWeight float64, winnerShare float64) float64 {
	return min(supportingWeight*winnerShare*constants.ConfidenceScorePerTrustUnit, 1)
}
