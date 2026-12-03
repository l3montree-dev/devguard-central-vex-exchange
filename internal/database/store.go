package database

import (
	"slices"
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

func ReplaceStatementsForInstance(db *gorm.DB, instanceID uuid.UUID, pathPatternStatements []CrowdsourcedPathPatternStatement, celStatements []CrowdsourcedCELStatement) error {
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
		if err := tx.Where("updated_at < ?", cutoffTime).Delete(&CrowdsourcedPathPatternStatement{}).Error; err != nil {
			return err
		}
		return tx.Where("updated_at < ?", cutoffTime).Delete(&CrowdsourcedCELStatement{}).Error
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

// UpsertDatasetPathPatternStatement creates the statement or updates the one with the same vulnerability and
// path pattern.
func UpsertDatasetPathPatternStatement(db *gorm.DB, statement *DatasetPathPatternStatement) error {
	return db.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "id"}}, UpdateAll: true}).Create(statement).Error
}

// DeleteDatasetPathPatternStatement returns gorm.ErrRecordNotFound if the dataset has no statement with the id.
func DeleteDatasetPathPatternStatement(db *gorm.DB, dataset string, id uuid.UUID) error {
	result := db.Where("dataset = ? AND id = ?", dataset, id).Delete(&DatasetPathPatternStatement{})
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected == 0 {
		return gorm.ErrRecordNotFound
	}
	return nil
}

// ListDatasetPathPatternStatements returns up to limit statements of the dataset with an id greater than after,
// ordered by id.
func ListDatasetPathPatternStatements(db *gorm.DB, dataset string, after uuid.UUID, limit int) ([]DatasetPathPatternStatement, error) {
	var statements []DatasetPathPatternStatement
	err := db.Where("dataset = ? AND id > ?", dataset, after).Order("id").Limit(limit).Find(&statements).Error
	return statements, err
}

// postgres allows 65535 parameters per statement
const purlsPerQuery = 10000

// GetDatasetStatementsByPurls returns the statements indexed by one of the purls, limited to the datasets unless
// datasets is empty.
func GetDatasetStatementsByPurls(db *gorm.DB, purlsWithoutVersion []string, datasets []string) ([]DatasetPathPatternStatement, error) {
	var statements []DatasetPathPatternStatement
	for chunk := range slices.Chunk(purlsWithoutVersion, purlsPerQuery) {
		query := db.Where("purl_without_version IN ?", chunk)
		if len(datasets) > 0 {
			query = query.Where("dataset IN ?", datasets)
		}
		var found []DatasetPathPatternStatement
		if err := query.Find(&found).Error; err != nil {
			return nil, err
		}
		statements = append(statements, found...)
	}
	return statements, nil
}
