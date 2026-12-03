package database

import (
	"database/sql"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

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

// a known instance stays unchanged, registering again must not unblock it
func CreateInstanceIfNotExists(db *gorm.DB, instance *Instance) error {
	return db.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "fingerprint"}}, DoNothing: true}).
		Create(instance).Error
}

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

func UpsertDatasetPathPatternStatement(db *gorm.DB, statement *DatasetPathPatternStatement) error {
	return db.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "id"}}, UpdateAll: true}).Create(statement).Error
}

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

func ListDatasetPathPatternStatements(db *gorm.DB, dataset string, after uuid.UUID, limit int) ([]DatasetPathPatternStatement, error) {
	var statements []DatasetPathPatternStatement
	err := db.Where("dataset = ? AND id > ?", dataset, after).Order("id").Limit(limit).Find(&statements).Error
	return statements, err
}

// matchesPurlsOrEcosystems pages through the rows ordered by the key column
func matchesPurlsOrEcosystems(db *gorm.DB, purlsWithoutVersion []string, ecosystems []string, key string, after uuid.UUID, limit int) *gorm.DB {
	// a single array parameter instead of an IN list, postgres allows at most 65535 parameters per statement
	return db.Where("(purl_without_version = ANY(?) OR ecosystem = ANY(?))", pq.Array(purlsWithoutVersion), pq.Array(ecosystems)).
		Where(key+" > ?", after).Order(key).Limit(limit)
}

func QueryDatasetStatements(db *gorm.DB, purlsWithoutVersion []string, ecosystems []string, datasets []string, after uuid.UUID, limit int) ([]DatasetPathPatternStatement, error) {
	query := matchesPurlsOrEcosystems(db, purlsWithoutVersion, ecosystems, "id", after, limit)
	if len(datasets) > 0 {
		query = query.Where("dataset = ANY(?)", pq.Array(datasets))
	}
	var statements []DatasetPathPatternStatement
	err := query.Find(&statements).Error
	return statements, err
}

func QueryPathPatternRecommendations(db *gorm.DB, purlsWithoutVersion []string, ecosystems []string, after uuid.UUID, limit int) ([]PathPatternRecommendation, error) {
	var recommendations []PathPatternRecommendation
	err := matchesPurlsOrEcosystems(db, purlsWithoutVersion, ecosystems, "signature", after, limit).Find(&recommendations).Error
	return recommendations, err
}

func LatestDatasetTimestamp(db *gorm.DB, dataset string) (*time.Time, error) {
	var latest sql.NullTime
	if err := db.Model(&DatasetPathPatternStatement{}).Where("dataset = ?", dataset).Select("max(timestamp)").Scan(&latest).Error; err != nil {
		return nil, err
	}
	if !latest.Valid {
		return nil, nil
	}
	return &latest.Time, nil
}
