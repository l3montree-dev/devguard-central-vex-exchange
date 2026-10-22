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

package vexRule

import (
	"log/slog"
	"slices"

	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/constants"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database/models"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database/repositories"
)

type VEXRuleService struct {
	vexRuleRepository *repositories.VEXRuleRepository
}

func NewVEXRuleService(vexRuleRepository *repositories.VEXRuleRepository) *VEXRuleService {
	return &VEXRuleService{
		vexRuleRepository: vexRuleRepository,
	}
}

func (service *VEXRuleService) HandleAndReplace(instanceID uint, vexRules []models.VEXRule) ([]models.VEXRule, error) {
	vexRules = filterAllowedAssessments(vexRules)

	for i := range vexRules {
		normalized, err := normalizeCELExpression(vexRules[i].CELExpression)
		if err != nil {
			return nil, err
		}
		vexRules[i].InstanceID = instanceID
		vexRules[i].CELExpression = normalized
	}

	vexRules, err := consistencyCheckVEXRules(vexRules)
	if err != nil {
		return nil, err
	}

	err = service.vexRuleRepository.ReplaceForInstance(nil, instanceID, vexRules)
	if err != nil {
		return nil, err
	}

	return vexRules, nil
}

// allowedMechanicalJustifications are the justifications a false positive may have,
// the same as in DevGuard.
var allowedMechanicalJustifications = []models.MechanicalJustificationType{
	models.ComponentNotPresent,
	models.VulnerableCodeNotPresent,
	models.VulnerableCodeNotInExecutePath,
	models.VulnerableCodeCannotBeControlledByAdversary,
	models.InlineMitigationsAlreadyExist,
}

func isAllowedAssessment(vexRule models.VEXRule) bool {
	switch vexRule.EventType {
	case models.EventTypeAccepted:
		return true
	case models.EventTypeFalsePositive:
		return slices.Contains(allowedMechanicalJustifications, vexRule.MechanicalJustification)
	default:
		return false
	}
}

func filterAllowedAssessments(vexRules []models.VEXRule) []models.VEXRule {
	allowed := make([]models.VEXRule, 0, len(vexRules))
	for _, vexRule := range vexRules {
		if isAllowedAssessment(vexRule) {
			allowed = append(allowed, vexRule)
		}
	}
	if dropped := len(vexRules) - len(allowed); dropped > 0 {
		slog.Warn("dropped vex rules with an assessment that is not allowed", "dropped", dropped)
	}
	return allowed
}

func consistencyCheckVEXRules(vexRules []models.VEXRule) ([]models.VEXRule, error) {
	groups := make(map[string][]models.VEXRule)

	var signatures []string
	for _, vexRule := range vexRules {
		signature := vexRule.GenerateSignature()
		if _, exists := groups[signature]; !exists {
			signatures = append(signatures, signature)
		}
		groups[signature] = append(groups[signature], vexRule)
	}

	consistent := make([]models.VEXRule, 0, len(signatures))
	for _, signature := range signatures {
		if dominant, ok := dominantRule(groups[signature]); ok {
			consistent = append(consistent, dominant)
		}
	}
	return consistent, nil
}

func dominantRule(group []models.VEXRule) (models.VEXRule, bool) {
	rulesPerAssessment := make(map[models.VulnEventType]int)
	for _, vexRule := range group {
		rulesPerAssessment[vexRule.EventType]++
	}

	for _, vexRule := range group {
		share := float64(rulesPerAssessment[vexRule.EventType]) / float64(len(group))
		if share >= constants.DominanceThreshold {
			return vexRule, true
		}
	}
	return models.VEXRule{}, false
}
