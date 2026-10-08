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

	vexRules, err := consistencyCheckVEXRules(vexRules)
	if err != nil {
		return nil, err
	}

	// Normalize CEL expressions and perform consistency checks
	for i := range vexRules {
		vexRules[i].InstanceID = instanceID
		vexRules[i].CELExpression = normalizeCELExpression(vexRules[i].CELExpression)
	}

	err = service.vexRuleRepository.ReplaceForInstance(nil, instanceID, vexRules)
	if err != nil {
		return nil, err
	}

	return vexRules, nil
}

func consistencyCheckVEXRules(vexRules []models.VEXRule) ([]models.VEXRule, error) {
	//TODO: Implement consistency check logic for VEX rules
	return vexRules, nil
}

func normalizeCELExpression(celExpression string) string {
	//TODO: Implement normalization logic for CEL expressions
	normalized := celExpression
	return normalized
}
