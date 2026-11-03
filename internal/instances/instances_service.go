package instances

import (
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

func (service *InstanceService) Register(publicKey string) error {
	if err := utils.ValidatePublicKey(publicKey); err != nil {
		return fmt.Errorf("invalid public key: %w", err)
	}

	instance := models.Instance{
		Fingerprint: utils.FingerprintOfPublicKey(publicKey),
		PublicKey:   publicKey,
		TrustScore:  constants.InitialTrustScore,
	}
	if err := service.instanceRepository.CreateIfNotExists(nil, &instance); err != nil {
		return fmt.Errorf("could not register instance: %w", err)
	}
	return nil
}

func (service *InstanceService) RecalculateDynamicTrustScores(tx *gorm.DB, lostVotingsPerInstance map[uuid.UUID]int) error {
	dynamicTrustScores := make(map[uuid.UUID]float64, len(lostVotingsPerInstance))
	for instanceID, lostVotings := range lostVotingsPerInstance {
		dynamicTrustScores[instanceID] = max(1-constants.TrustScoreDecreasePerLostVoting*float64(lostVotings), 0)
	}
	return service.instanceRepository.ReplaceDynamicTrustScores(tx, dynamicTrustScores)
}
