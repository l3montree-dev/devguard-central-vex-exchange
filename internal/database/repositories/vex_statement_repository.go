// Copyright 2026 refaeishikho
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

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
	err := db.AutoMigrate(&models.VEXStatement{})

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

func (repository *VEXStatementRepository) ReplaceForInstance(tx *gorm.DB, instanceID uuid.UUID, statements []models.VEXStatement) error {
	return repository.GetDB(tx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("instance_id = ?", instanceID).Delete(&models.VEXStatement{}).Error; err != nil {
			return err
		}
		if len(statements) == 0 {
			return nil
		}

		batchSize, err := database.CalcBatchSize(tx, &models.VEXStatement{})
		if err != nil {
			return err
		}

		return tx.CreateInBatches(statements, batchSize).Error
	})
}

func (repository *VEXStatementRepository) GetAll(tx *gorm.DB) ([]models.VEXStatement, error) {
	var statements []models.VEXStatement
	err := repository.GetDB(tx).Find(&statements).Error
	return statements, err
}

func (repository *VEXStatementRepository) DeleteOlderThan(tx *gorm.DB, cutoffTime time.Time) error {
	return repository.GetDB(tx).Where("updated_at < ?", cutoffTime).Delete(&models.VEXStatement{}).Error
}
