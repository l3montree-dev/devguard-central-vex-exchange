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

	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database/models"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database/repositories"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/instances"
	"gorm.io/gorm"
)

var (
	MinimumVotersForRecommendation          = 3
	MinimumInstanceAge                      = 30 * 24 * time.Hour
	MinimumShareDifferenceForRecommendation = 0.1 // 10 %
	BaseConfidenceScore                     = 0.01
	ConfidenceScorePerTrustUnit             = 0.01 // confidence of 1 is reached at a supporting weight of 99
	TrustScoreDecreasePerLostVoting         = 0.01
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

		// group VEX rules by CVE scope and normalized CEL expression
		vexRuleGroups := make(map[string][]models.VEXRule)
		for _, vexRule := range vexRules {
			vexRuleGroups[vexRule.VexRuleSignature] = append(vexRuleGroups[vexRule.VexRuleSignature], vexRule)
		}

		var recommendations []models.Recommendation
		// number of lost votings per instance ID
		lostVotingsPerInstance := make(map[uint]int)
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

		// Decrease the trust score of instances that voted against the winning assessment,
		// once per lost voting
		for instanceID, lostVotings := range lostVotingsPerInstance {
			instance, ok := eligibleInstances[instanceID]
			if !ok {
				continue
			}
			decrease := -TrustScoreDecreasePerLostVoting * float64(lostVotings)
			if err := service.instanceService.UpdateTrustScores(tx, []models.Instance{instance}, decrease); err != nil {
				return err
			}
		}

		return nil
	})
}

func filterEligibleInstances(instances []models.Instance, now time.Time) map[uint]models.Instance {
	eligible := make(map[uint]models.Instance)
	for _, instance := range instances {
		if instance.Blocked || instance.TrustScore <= 0 || now.Sub(instance.CreatedAt) < MinimumInstanceAge {
			continue
		}
		eligible[instance.ID] = instance
	}
	return eligible
}

func vote(vexRuleGroup []models.VEXRule, eligibleInstances map[uint]models.Instance) (models.Recommendation, []uint, bool) {
	// sum up the trust scores per assessment, counting only eligible instances
	weightPerAssessment := make(map[string]float64)
	var votes []models.VEXRule
	var totalWeight float64
	for _, vexRule := range vexRuleGroup {
		instance, ok := eligibleInstances[vexRule.InstanceID]
		if !ok {
			continue
		}
		votes = append(votes, vexRule)
		weightPerAssessment[vexRule.Assessment] += instance.TrustScore
		totalWeight += instance.TrustScore
	}

	if len(votes) < MinimumVotersForRecommendation || totalWeight == 0 {
		return models.Recommendation{}, []uint{}, false
	}

	// determine the strongest and the second strongest assessment
	var winner string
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
	if winnerShare-runnerUpShare < MinimumShareDifferenceForRecommendation {
		// tie: no recommendation and no trust score changes
		return models.Recommendation{}, []uint{}, false
	}

	var loserInstanceIDs []uint
	for _, vexRule := range votes {
		if vexRule.Assessment != winner {
			loserInstanceIDs = append(loserInstanceIDs, vexRule.InstanceID)
		}
	}

	return models.Recommendation{
		CVEScope:        votes[0].CVEScope,
		CELExpression:   votes[0].CELExpression,
		Assessment:      winner,
		ConfidenceScore: calculateConfidenceScore(winnerWeight, winnerShare),
	}, loserInstanceIDs, true
}

func calculateConfidenceScore(supportingWeight float64, winnerShare float64) float64 {
	return min(BaseConfidenceScore+(supportingWeight*winnerShare*ConfidenceScorePerTrustUnit), 1)
}
