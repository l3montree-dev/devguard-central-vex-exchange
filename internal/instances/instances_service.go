package instances

import (
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/constants"

	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database/models"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database/repositories"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/utils"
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

func (service *InstanceService) Register(publicKey string) (instance models.Instance, created bool, err error) {
	if err := utils.ValidatePublicKey(publicKey); err != nil {
		return models.Instance{}, false, fmt.Errorf("invalid public key: %w", err)
	}
	fingerprint := utils.FingerprintOfPublicKey(publicKey)

	existing, err := service.registeredInstance(fingerprint)
	if err != nil {
		return models.Instance{}, false, err
	}
	if existing != nil {
		return *existing, false, nil
	}

	instance = models.Instance{
		Fingerprint: fingerprint,
		PublicKey:   publicKey,
		TrustScore:  constants.InitialTrustScore,
	}
	if err := service.instanceRepository.Save(nil, &instance); err != nil {
		return models.Instance{}, false, fmt.Errorf("could not register instance: %w", err)
	}
	return instance, true, nil
}

func (service *InstanceService) registeredInstance(fingerprint string) (*models.Instance, error) {
	instance, err := service.instanceRepository.GetByFingerprint(nil, fingerprint)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("could not look up instance: %w", err)
	}
	if instance.Status == models.InstanceStatusBlocked {
		return nil, fmt.Errorf("instance is blocked")
	}
	return &instance, nil
}

func (service *InstanceService) RecalculateDynamicTrustScores(tx *gorm.DB, lostVotingsPerInstance map[uuid.UUID]int) error {
	dynamicTrustScores := make(map[uuid.UUID]float64, len(lostVotingsPerInstance))
	for instanceID, lostVotings := range lostVotingsPerInstance {
		dynamicTrustScores[instanceID] = max(1-constants.TrustScoreDecreasePerLostVoting*float64(lostVotings), 0)
	}
	return service.instanceRepository.ReplaceDynamicTrustScores(tx, dynamicTrustScores)
}
