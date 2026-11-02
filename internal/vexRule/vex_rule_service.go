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
	"time"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/constants"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database/models"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database/repositories"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/vexexchange"
)

type VEXRuleService struct {
	vexRuleRepository *repositories.VEXRuleRepository
}

func NewVEXRuleService(vexRuleRepository *repositories.VEXRuleRepository) *VEXRuleService {
	return &VEXRuleService{
		vexRuleRepository: vexRuleRepository,
	}
}

func (service *VEXRuleService) HandleAndReplace(instanceID uuid.UUID, rules []dtos.VEXExchangeRuleDTO) ([]models.VEXRule, error) {
	consistent := vexexchange.ConsistentRules(rules, constants.DominanceThreshold)

	vexRules := make([]models.VEXRule, 0, len(consistent))
	for _, rule := range consistent {
		vexRules = append(vexRules, models.VEXRule{
			InstanceID:              instanceID,
			CVEScope:                rule.CVEScope,
			CELExpression:           rule.CELExpression,
			Title:                   rule.Title,
			Justification:           rule.Justification,
			EventType:               models.VulnEventType(rule.EventType),
			MechanicalJustification: models.MechanicalJustificationType(rule.MechanicalJustification),
		})
	}

	if err := service.vexRuleRepository.ReplaceForInstance(nil, instanceID, vexRules); err != nil {
		return nil, err
	}
	return vexRules, nil
}

func (service *VEXRuleService) DeleteExpired(expirationDuration time.Duration) error {
	cutoffTime := time.Now().Add(-expirationDuration)
	return service.vexRuleRepository.DeleteOlderThan(nil, cutoffTime)
}
