package database

import (
	"log/slog"
	"os"

	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

type DB = *gorm.DB

func Init() (DB, error) {
	slog.Debug("Connecting to database", "host", os.Getenv("POSTGRES_HOST"), "user", os.Getenv("POSTGRES_USER"), "dbname", os.Getenv("POSTGRES_DB"), "port", os.Getenv("POSTGRES_PORT"))

	dsn := "host=" + os.Getenv("POSTGRES_HOST") + " user=" + os.Getenv("POSTGRES_USER") + " password=" + os.Getenv("POSTGRES_PASSWORD") + " dbname=" + os.Getenv("POSTGRES_DB") + " port=" + os.Getenv("POSTGRES_PORT") + " sslmode=disable"
	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{})
	if err != nil {
		slog.Error("could not open database", "err", err)
		panic("failed to connect database")
	}

	return db, nil
}
