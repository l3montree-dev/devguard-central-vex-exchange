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
)

var (
	MinimumVotersForRecommendation          = 3
	MinimumInstanceAge                      = 30 * 24 * time.Hour
	MinimumShareDifferenceForRecommendation = 0.1 // 10 %
)

type RecommendationService struct {
	recommendationRepository *repositories.RecommendationRepository
	vexRuleRepository        *repositories.VEXRuleRepository
	instanceRepository       *repositories.InstanceRepository
	instanceService          instances.InstanceService
}

func NewRecommendationService(recommendationRepository *repositories.RecommendationRepository, vexRuleRepository *repositories.VEXRuleRepository, instanceRepository *repositories.InstanceRepository, instanceService *instances.InstanceService) *RecommendationService {
	return &RecommendationService{
		recommendationRepository: recommendationRepository,
		vexRuleRepository:        vexRuleRepository,
		instanceRepository:       instanceRepository,
		instanceService:          *instanceService,
	}
}

func (service *RecommendationService) UpdateRecommendations() error {
	vexRules, err := service.vexRuleRepository.GetAll(nil)
	if err != nil {
		return err
	}

	instances, err := service.instanceRepository.GetAll(nil)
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
	var loserInstanceIDs []uint
	for _, vexRuleGroup := range vexRuleGroups {
		recommendation, groupLoserIDs, ok := vote(vexRuleGroup, eligibleInstances)
		if !ok {
			continue
		}
		recommendations = append(recommendations, recommendation)
		loserInstanceIDs = append(loserInstanceIDs, groupLoserIDs...)
	}

	// Replace all recommendations in the database with the newly calculated ones
	if err := service.recommendationRepository.ReplaceAll(nil, recommendations); err != nil {
		return err
	}

	// Update trust scores for instances that voted against the winning assessment
	var loserInstances []models.Instance
	for _, instanceID := range loserInstanceIDs {
		if instance, ok := eligibleInstances[instanceID]; ok {
			loserInstances = append(loserInstances, instance)
		}
	}
	if err := service.instanceService.UpdateTrustScores(nil, loserInstances, -0.01); err != nil {
		return err
	}

	return nil
}

func filterEligibleInstances(instances []models.Instance, now time.Time) map[uint]models.Instance {
	eligible := make(map[uint]models.Instance)
	for _, instance := range instances {
		if instance.Blocked || now.Sub(instance.CreatedAt) < MinimumInstanceAge {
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

	var supportingVoters int
	var loserInstanceIDs []uint
	for _, vexRule := range votes {
		if vexRule.Assessment == winner {
			supportingVoters++
		} else {
			loserInstanceIDs = append(loserInstanceIDs, vexRule.InstanceID)
		}
	}

	return models.Recommendation{
		CVEScope:        votes[0].CVEScope,
		CELExpression:   votes[0].CELExpression,
		Assessment:      winner,
		ConfidenceScore: calculateConfidenceScore(supportingVoters, winnerShare),
	}, loserInstanceIDs, true
}

func calculateConfidenceScore(supportingVoters int, winnerShare float64) float64 {
	return 0.01 + (float64(supportingVoters) * winnerShare * 0.01)
}
