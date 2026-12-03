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
	err := db.AutoMigrate(&models.PathPatternRecommendation{}, &models.CELRecommendation{})

	if err != nil {
		panic(err)
	}

	return &RecommendationRepository{db: db}
}

func (repository *RecommendationRepository) GetAllPathPatternRecommendations(tx *gorm.DB) ([]models.PathPatternRecommendation, error) {
	var recommendations []models.PathPatternRecommendation
	err := repository.GetDB(tx).Find(&recommendations).Error
	return recommendations, err
}

func (repository *RecommendationRepository) GetAllCELRecommendations(tx *gorm.DB) ([]models.CELRecommendation, error) {
	var recommendations []models.CELRecommendation
	err := repository.GetDB(tx).Find(&recommendations).Error
	return recommendations, err
}

func (repository *RecommendationRepository) ReplaceAll(tx *gorm.DB, pathPatternRecommendations []models.PathPatternRecommendation, celRecommendations []models.CELRecommendation) error {
	return repository.GetDB(tx).Transaction(func(tx *gorm.DB) error {
		if err := replaceAll(tx, pathPatternRecommendations); err != nil {
			return err
		}
		return replaceAll(tx, celRecommendations)
	})
}

func replaceAll[Recommendation any](tx *gorm.DB, recommendations []Recommendation) error {
	if err := tx.Session(&gorm.Session{AllowGlobalUpdate: true}).Delete(new(Recommendation)).Error; err != nil {
		return err
	}
	if len(recommendations) == 0 {
		return nil
	}

	batchSize, err := database.CalcBatchSize(tx, new(Recommendation))
	if err != nil {
		return err
	}

	return tx.CreateInBatches(recommendations, batchSize).Error
}
