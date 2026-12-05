package database

import (
	"database/sql"
	"time"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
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

func ReplaceDatasetStatements(db *gorm.DB, dataset string, pathPatternStatements []DatasetPathPatternStatement, celStatements []DatasetCELStatement) error {
	return db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("dataset = ?", dataset).Delete(&DatasetPathPatternStatement{}).Error; err != nil {
			return err
		}
		if err := tx.Where("dataset = ?", dataset).Delete(&DatasetCELStatement{}).Error; err != nil {
			return err
		}
		if err := createInBatches(tx, pathPatternStatements); err != nil {
			return err
		}
		return createInBatches(tx, celStatements)
	})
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

// postgres rejects an upsert that affects the same row twice, so the ids have to be unique
func UpsertDatasetPathPatternStatements(db *gorm.DB, statements []DatasetPathPatternStatement) error {
	if len(statements) == 0 {
		return nil
	}
	batchSize, err := calcBatchSize(db, new(DatasetPathPatternStatement))
	if err != nil {
		return err
	}
	return db.Transaction(func(tx *gorm.DB) error {
		return tx.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "id"}}, UpdateAll: true}).CreateInBatches(statements, batchSize).Error
	})
}

func DeleteDatasetPathPatternStatements(db *gorm.DB, dataset string, ids []uuid.UUID) (int64, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	values := make([]string, len(ids))
	for i, id := range ids {
		values[i] = id.String()
	}
	result := db.Where("dataset = ? AND id = ANY(?::uuid[])", dataset, pq.Array(values)).Delete(&DatasetPathPatternStatement{})
	return result.RowsAffected, result.Error
}

func DeleteDatasetPathPatternStatementsImportedBefore(db *gorm.DB, dataset string, before time.Time) (int64, error) {
	result := db.Where("dataset = ? AND import_time < ?", dataset, before).Delete(&DatasetPathPatternStatement{})
	return result.RowsAffected, result.Error
}

func DatasetsWithStatements(db *gorm.DB) ([]string, error) {
	var datasets []string
	err := db.Raw("SELECT dataset FROM dataset_path_pattern_vex_statements WHERE dataset IS NOT NULL UNION SELECT dataset FROM dataset_cel_vex_statements ORDER BY dataset").Scan(&datasets).Error
	return datasets, err
}

// in one snapshot, a vote replaces both tables of the dataset global-crowdsourced-vexing at once. FindInBatches orders by id, so
// the same statements always end up in the same archive.
func GetDatasetStatements(db *gorm.DB, dataset string) ([]schemas.PathPatternVEXStatement, []schemas.CELVEXStatement, error) {
	var statements []schemas.PathPatternVEXStatement
	var celStatements []schemas.CELVEXStatement
	err := db.Transaction(func(tx *gorm.DB) error {
		var batch []DatasetPathPatternStatement
		if err := tx.Where("dataset = ?", dataset).FindInBatches(&batch, 10_000, func(*gorm.DB, int) error {
			for _, statement := range batch {
				statements = append(statements, statement.PathPatternVEXStatement)
			}
			return nil
		}).Error; err != nil {
			return err
		}
		var celBatch []DatasetCELStatement
		return tx.Where("dataset = ?", dataset).FindInBatches(&celBatch, 10_000, func(*gorm.DB, int) error {
			for _, statement := range celBatch {
				celStatements = append(celStatements, statement.CELVEXStatement)
			}
			return nil
		}).Error
	}, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	return statements, celStatements, err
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
