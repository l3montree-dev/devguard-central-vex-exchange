package database

import (
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// every function takes the connection or a running transaction

func GetAll[Model any](db *gorm.DB) ([]Model, error) {
	var models []Model
	err := db.Find(&models).Error
	return models, err
}

func GetInstanceByFingerprint(db *gorm.DB, fingerprint string) (Instance, error) {
	var instance Instance
	err := db.Where("fingerprint = ?", fingerprint).First(&instance).Error
	return instance, err
}

// CreateInstanceIfNotExists keeps a known instance unchanged, so registering again cannot unblock it.
func CreateInstanceIfNotExists(db *gorm.DB, instance *Instance) error {
	return db.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "fingerprint"}}, DoNothing: true}).
		Create(instance).Error
}

// ReplaceDynamicTrustScores resets every instance to 1 before setting the given scores.
func ReplaceDynamicTrustScores(db *gorm.DB, dynamicTrustScores map[uuid.UUID]float64) error {
	return db.Transaction(func(tx *gorm.DB) error {
		err := tx.Model(&Instance{}).Where("dynamic_trust_score <> ?", 1).Update("dynamic_trust_score", 1).Error
		if err != nil {
			return err
		}
		for instanceID, dynamicTrustScore := range dynamicTrustScores {
			err := tx.Model(&Instance{}).Where("id = ?", instanceID).Update("dynamic_trust_score", dynamicTrustScore).Error
			if err != nil {
				return err
			}
		}
		return nil
	})
}

func ReplaceStatementsForInstance(db *gorm.DB, instanceID uuid.UUID, pathPatternStatements []PathPatternStatement, celStatements []CELStatement) error {
	return db.Transaction(func(tx *gorm.DB) error {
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
	return createInBatches(tx, statements)
}

func DeleteStatementsOlderThan(db *gorm.DB, cutoffTime time.Time) error {
	return db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("updated_at < ?", cutoffTime).Delete(&PathPatternStatement{}).Error; err != nil {
			return err
		}
		return tx.Where("updated_at < ?", cutoffTime).Delete(&CELStatement{}).Error
	})
}

func ReplaceRecommendations(db *gorm.DB, pathPatternRecommendations []PathPatternRecommendation, celRecommendations []CELRecommendation) error {
	return db.Transaction(func(tx *gorm.DB) error {
		if err := replaceAll(tx, pathPatternRecommendations); err != nil {
			return err
		}
		return replaceAll(tx, celRecommendations)
	})
}

func replaceAll[Model any](tx *gorm.DB, models []Model) error {
	if err := tx.Session(&gorm.Session{AllowGlobalUpdate: true}).Delete(new(Model)).Error; err != nil {
		return err
	}
	return createInBatches(tx, models)
}

func createInBatches[Model any](tx *gorm.DB, models []Model) error {
	if len(models) == 0 {
		return nil
	}
	batchSize, err := calcBatchSize(tx, new(Model))
	if err != nil {
		return err
	}
	return tx.CreateInBatches(models, batchSize).Error
}
