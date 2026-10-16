package instances

import (
	"fmt"

	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database/models"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database/repositories"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/utils"
	"gorm.io/gorm"
)

// InitialTrustScore is the low trust score a newly registered instance receives (mitigations 7 to 9).
var InitialTrustScore = 0.01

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

func (service *InstanceService) Register(publicKey, fingerprint string) (models.Instance, error) {
	if err := utils.ValidatePublicKey(publicKey); err != nil {
		return models.Instance{}, fmt.Errorf("invalid public key: %w", err)
	}
	if utils.FingerprintOfPublicKey(publicKey) != fingerprint {
		return models.Instance{}, fmt.Errorf("fingerprint does not match the public key")
	}

	instance := models.Instance{
		Fingerprint: fingerprint,
		PublicKey:   publicKey,
		TrustScore:  InitialTrustScore,
	}

	// an already registered fingerprint fails because of the unique index
	if err := service.instanceRepository.Save(nil, &instance); err != nil {
		return models.Instance{}, fmt.Errorf("could not register instance: %w", err)
	}
	return instance, nil
}

func (service *InstanceService) UpdateTrustScores(tx *gorm.DB, instances []models.Instance, changedValue float64) error {
	// index access, since range returns a copy of each instance
	for i := range instances {
		// the trust score is limited to the range [0, 1]
		instances[i].TrustScore = min(max(instances[i].TrustScore+changedValue, 0), 1)
	}

	return service.instanceRepository.UpdateTrustScores(tx, instances)
}
