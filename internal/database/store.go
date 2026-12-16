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

func ReplaceStatementsForInstance(db *gorm.DB, instanceID uuid.UUID, statements []CrowdsourcedStatement) error {
	return db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("instance_id = ?", instanceID).Delete(&CrowdsourcedStatement{}).Error; err != nil {
			return err
		}
		return createInBatches(tx, statements)
	})
}

func GetStatementsOfInstances(db *gorm.DB, instanceIDs []uuid.UUID) ([]CrowdsourcedStatement, error) {
	if len(instanceIDs) == 0 {
		return nil, nil
	}
	values := make([]string, len(instanceIDs))
	for i, id := range instanceIDs {
		values[i] = id.String()
	}
	var statements []CrowdsourcedStatement
	err := db.Where("instance_id = ANY(?::uuid[])", pq.Array(values)).Find(&statements).Error
	return statements, err
}

func DeleteStatementsOlderThan(db *gorm.DB, cutoffTime time.Time) error {
	return db.Where("updated_at < ?", cutoffTime).Delete(&CrowdsourcedStatement{}).Error
}

func ReplaceDatasetStatements(db *gorm.DB, dataset string, statements []DatasetStatement) error {
	return db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("dataset = ?", dataset).Delete(&DatasetStatement{}).Error; err != nil {
			return err
		}
		return createInBatches(tx, statements)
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
func UpsertDatasetStatements(db *gorm.DB, statements []DatasetStatement) error {
	if len(statements) == 0 {
		return nil
	}
	batchSize, err := calcBatchSize(db, new(DatasetStatement))
	if err != nil {
		return err
	}
	return db.Transaction(func(tx *gorm.DB) error {
		return tx.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "id"}}, UpdateAll: true}).CreateInBatches(statements, batchSize).Error
	})
}

func DeleteDatasetStatements(db *gorm.DB, dataset string, ids []uuid.UUID) (int64, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	values := make([]string, len(ids))
	for i, id := range ids {
		values[i] = id.String()
	}
	result := db.Where("dataset = ? AND id = ANY(?::uuid[])", dataset, pq.Array(values)).Delete(&DatasetStatement{})
	return result.RowsAffected, result.Error
}

func DeleteDatasetStatementsImportedBefore(db *gorm.DB, dataset string, before time.Time) (int64, error) {
	result := db.Where("dataset = ? AND import_time < ?", dataset, before).Delete(&DatasetStatement{})
	return result.RowsAffected, result.Error
}

func DatasetsWithStatements(db *gorm.DB) ([]string, error) {
	var datasets []string
	err := db.Model(&DatasetStatement{}).Distinct("dataset").Order("dataset").Pluck("dataset", &datasets).Error
	return datasets, err
}

// In one snapshot, a vote may replace the dataset between two batches. FindInBatches orders by id, so the same
// statements always end up in the same archive.
func GetNotAffectedDatasetStatements(db *gorm.DB, dataset string) ([]schemas.VEXStatement, error) {
	var statements []schemas.VEXStatement
	err := db.Transaction(func(tx *gorm.DB) error {
		var batch []DatasetStatement
		return tx.Where("dataset = ? AND status != ?", dataset, schemas.StatusAffected).FindInBatches(&batch, 10_000, func(*gorm.DB, int) error {
			for _, statement := range batch {
				statements = append(statements, statement.VEXStatement)
			}
			return nil
		}).Error
	}, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	return statements, err
}

func LatestDatasetTimestamp(db *gorm.DB, dataset string) (*time.Time, error) {
	var latest sql.NullTime
	if err := db.Model(&DatasetStatement{}).Where("dataset = ?", dataset).Select("max(timestamp)").Scan(&latest).Error; err != nil {
		return nil, err
	}
	if !latest.Valid {
		return nil, nil
	}
	return &latest.Time, nil
}
