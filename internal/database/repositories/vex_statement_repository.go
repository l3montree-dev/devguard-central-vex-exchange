package repositories

import (
	"time"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database/models"
	"gorm.io/gorm"
)

type VEXStatementRepository struct {
	db database.DB
}

func NewVEXStatementRepository(db database.DB) *VEXStatementRepository {
	err := db.AutoMigrate(&models.PathPatternStatement{}, &models.CELStatement{})

	if err != nil {
		panic(err)
	}

	return &VEXStatementRepository{db: db}
}

// GetDB returns tx if the caller passes a running transaction, otherwise the default connection.
func (repository *VEXStatementRepository) GetDB(tx *gorm.DB) *gorm.DB {
	if tx != nil {
		return tx
	}
	return repository.db
}

func (repository *VEXStatementRepository) ReplaceForInstance(tx *gorm.DB, instanceID uuid.UUID, pathPatternStatements []models.PathPatternStatement, celStatements []models.CELStatement) error {
	return repository.GetDB(tx).Transaction(func(tx *gorm.DB) error {
		if err := replaceForInstance(tx, instanceID, pathPatternStatements); err != nil {
			return err
		}
		return replaceForInstance(tx, instanceID, celStatements)
	})
}

func replaceForInstance[Statement any](tx *gorm.DB, instanceID uuid.UUID, statements []Statement) error {
	if err := tx.Where("instance_id = ?", instanceID).Delete(new(Statement)).Error; err != nil {
		return err
	}
	if len(statements) == 0 {
		return nil
	}

	batchSize, err := database.CalcBatchSize(tx, new(Statement))
	if err != nil {
		return err
	}

	return tx.CreateInBatches(statements, batchSize).Error
}

func (repository *VEXStatementRepository) GetAllPathPatternStatements(tx *gorm.DB) ([]models.PathPatternStatement, error) {
	var statements []models.PathPatternStatement
	err := repository.GetDB(tx).Find(&statements).Error
	return statements, err
}

func (repository *VEXStatementRepository) GetAllCELStatements(tx *gorm.DB) ([]models.CELStatement, error) {
	var statements []models.CELStatement
	err := repository.GetDB(tx).Find(&statements).Error
	return statements, err
}

func (repository *VEXStatementRepository) DeleteOlderThan(tx *gorm.DB, cutoffTime time.Time) error {
	return repository.GetDB(tx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("updated_at < ?", cutoffTime).Delete(&models.PathPatternStatement{}).Error; err != nil {
			return err
		}
		return tx.Where("updated_at < ?", cutoffTime).Delete(&models.CELStatement{}).Error
	})
}
