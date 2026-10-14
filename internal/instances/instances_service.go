package instances

import (
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database/models"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database/repositories"
	"gorm.io/gorm"
)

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

type InstanceService struct {
	instanceRepository *repositories.InstanceRepository
}

func NewInstanceService(instanceRepository *repositories.InstanceRepository) *InstanceService {
	return &InstanceService{
		instanceRepository: instanceRepository,
	}
}

func (service *InstanceService) UpdateTrustScores(tx *gorm.DB, instances []models.Instance, changedValue float64) error {
	// index access, since range returns a copy of each instance
	for i := range instances {
		// the trust score is limited to the range [0, 1]
		instances[i].TrustScore = min(max(instances[i].TrustScore+changedValue, 0), 1)
	}

	return service.instanceRepository.UpdateTrustScores(tx, instances)
}
