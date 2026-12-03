package repositories

import (
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database/models"
	"gorm.io/gorm"
)

type RecommendationRepository struct {
	db database.DB
}

func (repository *RecommendationRepository) GetDB(tx *gorm.DB) *gorm.DB {
	if tx != nil {
		return tx
	}
	return repository.db
}

func NewRecommendationRepository(db database.DB) *RecommendationRepository {
	err := db.AutoMigrate(&models.VEXRecommendation{})

	if err != nil {
		panic(err)
	}

	return &RecommendationRepository{db: db}
}

func (repository *RecommendationRepository) GetAll(tx *gorm.DB) ([]models.VEXRecommendation, error) {
	var recommendations []models.VEXRecommendation
	err := repository.GetDB(tx).Find(&recommendations).Error
	return recommendations, err
}

func (repository *RecommendationRepository) ReplaceAll(tx *gorm.DB, recommendations []models.VEXRecommendation) error {
	return repository.GetDB(tx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Exec("DELETE FROM vex_recommendations").Error; err != nil {
			return err
		}
		if len(recommendations) == 0 {
			return nil
		}

		batchSize, err := database.CalcBatchSize(tx, &models.VEXRecommendation{})
		if err != nil {
			return err
		}

		return tx.CreateInBatches(recommendations, batchSize).Error
	})
}
