package database

import (
	"fmt"
	"log/slog"
	"os"

	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func Init() (*gorm.DB, error) {
	slog.Debug("Connecting to database", "host", os.Getenv("POSTGRES_HOST"), "user", os.Getenv("POSTGRES_USER"), "dbname", os.Getenv("POSTGRES_DB"), "port", os.Getenv("POSTGRES_PORT"))

	dsn := "host=" + os.Getenv("POSTGRES_HOST") + " user=" + os.Getenv("POSTGRES_USER") + " password=" + os.Getenv("POSTGRES_PASSWORD") + " dbname=" + os.Getenv("POSTGRES_DB") + " port=" + os.Getenv("POSTGRES_PORT") + " sslmode=disable"
	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{})
	if err != nil {
		return nil, fmt.Errorf("could not open database: %w", err)
	}

	if err := Migrate(db); err != nil {
		return nil, fmt.Errorf("could not migrate database: %w", err)
	}
	return db, nil
}

// Migrate creates the tables of all models. The instances come first, the statements reference them.
func Migrate(db *gorm.DB) error {
	return db.AutoMigrate(&Instance{}, &PathPatternStatement{}, &CELStatement{}, &PathPatternRecommendation{}, &CELRecommendation{})
}

const maxPostgresParams = 65535

func calcBatchSize(db *gorm.DB, model any) (int, error) {
	stmt := &gorm.Statement{DB: db}
	if err := stmt.Parse(model); err != nil {
		return 0, fmt.Errorf("parsing schema: %w", err)
	}

	numFields := len(stmt.Schema.DBNames)
	if numFields == 0 {
		return 0, fmt.Errorf("no db fields found for model %T", model)
	}

	size := max(int(float64(maxPostgresParams/numFields)*0.9), 1)
	return size, nil
}
