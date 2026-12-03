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
