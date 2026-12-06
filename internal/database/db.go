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

// the instances come first, the statements reference them
func Migrate(db *gorm.DB) error {
	if err := db.AutoMigrate(&Instance{}, &CrowdsourcedStatement{}, &DatasetStatement{}); err != nil {
		return err
	}
	// the columns come from the embedded schema type, which cannot carry index tags or constraints
	for _, statement := range []string{
		"CREATE INDEX IF NOT EXISTS idx_dataset_vex_statements_dataset_timestamp ON dataset_vex_statements (dataset, timestamp)",
		"CREATE INDEX IF NOT EXISTS idx_dataset_vex_statements_dataset_import_time ON dataset_vex_statements (dataset, import_time)",
		vexStatementMatcherConstraint("crowdsourced_vex_statements"),
		vexStatementMatcherConstraint("dataset_vex_statements"),
	} {
		if err := db.Exec(statement).Error; err != nil {
			return err
		}
	}
	return nil
}

func vexStatementMatcherConstraint(table string) string {
	return fmt.Sprintf(`ALTER TABLE %[1]s DROP CONSTRAINT IF EXISTS %[1]s_matcher, ADD CONSTRAINT %[1]s_matcher CHECK (
		num_nonnulls(path_pattern, cel_expression) = 1
		AND (path_pattern IS NULL OR vulnerability IS NOT NULL)
	)`, table)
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
