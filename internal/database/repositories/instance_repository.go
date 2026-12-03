package repositories

import (
	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database/models"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type InstanceRepository struct {
	db database.DB
}

func NewInstanceRepository(db database.DB) *InstanceRepository {
	err := db.AutoMigrate(&models.Instance{})

	if err != nil {
		panic(err)
	}

	return &InstanceRepository{db: db}
}

func (repository *InstanceRepository) GetDB(tx *gorm.DB) *gorm.DB {
	if tx != nil {
		return tx
	}
	return repository.db
}

func (repository *InstanceRepository) GetAll(tx *gorm.DB) ([]models.Instance, error) {
	var instances []models.Instance
	err := repository.GetDB(tx).Find(&instances).Error
	if err != nil {
		return nil, err
	}
	return instances, nil
}

func (repository *InstanceRepository) GetByFingerprint(tx *gorm.DB, fingerprint string) (models.Instance, error) {
	var instance models.Instance
	err := repository.GetDB(tx).Where("fingerprint = ?", fingerprint).First(&instance).Error
	return instance, err
}

func (repository *InstanceRepository) CreateIfNotExists(tx *gorm.DB, instance *models.Instance) error {
	return repository.GetDB(tx).
		Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "fingerprint"}}, DoNothing: true}).
		Create(instance).Error
}

func (repository *InstanceRepository) ReplaceDynamicTrustScores(tx *gorm.DB, dynamicTrustScores map[uuid.UUID]float64) error {
	return repository.GetDB(tx).Transaction(func(tx *gorm.DB) error {
		err := tx.Model(&models.Instance{}).Where("dynamic_trust_score <> ?", 1).Update("dynamic_trust_score", 1).Error
		if err != nil {
			return err
		}
		for instanceID, dynamicTrustScore := range dynamicTrustScores {
			err := tx.Model(&models.Instance{}).Where("id = ?", instanceID).Update("dynamic_trust_score", dynamicTrustScore).Error
			if err != nil {
				return err
			}
		}
		return nil
	})
}
