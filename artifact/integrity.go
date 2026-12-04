package artifact

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"time"
)

// IntegrityFile is part of every archive. The importer checks the files of the archive against it before reading
// them, and the database after the import against the tables.
const IntegrityFile = "integrity_checks.json"

type FileIntegrity struct {
	Name   string `json:"name"`
	Items  int    `json:"items"`
	SHA256 string `json:"sha256"`
}

// TableIntegrity describes the rows an import has to end up with. How the checksum is calculated is up to the
// table, the exporter and the importer only have to calculate it the same way.
type TableIntegrity struct {
	TableName  string `json:"table_name"`
	Checksum   []byte `json:"checksum"`
	TotalCount int    `json:"total_count"`
}

type Integrity struct {
	Files            []FileIntegrity  `json:"files,omitempty"`
	TableIntegrity   []TableIntegrity `json:"table_integrity,omitempty"`
	ImportTimestamp  time.Time        `json:"import_timestamp"`
	ArtifactChecksum string           `json:"artifact_checksum,omitempty"`
}

func NewFileIntegrity(path string, items int) (FileIntegrity, error) {
	checksum, err := fileSHA256(path)
	if err != nil {
		return FileIntegrity{}, err
	}
	return FileIntegrity{Name: filepath.Base(path), Items: items, SHA256: checksum}, nil
}

func WriteIntegrity(dir string, integrity Integrity) (string, error) {
	path := filepath.Join(dir, IntegrityFile)
	content, err := json.Marshal(integrity)
	if err != nil {
		return "", fmt.Errorf("could not marshal integrity information: %w", err)
	}
	if err := os.WriteFile(path, content, 0o644); err != nil {
		return "", fmt.Errorf("could not write %s: %w", IntegrityFile, err)
	}
	return path, nil
}

func ReadIntegrity(dir string) (Integrity, error) {
	content, err := os.ReadFile(filepath.Join(dir, IntegrityFile))
	if err != nil {
		return Integrity{}, fmt.Errorf("could not read %s: %w", IntegrityFile, err)
	}
	var integrity Integrity
	if err := json.Unmarshal(content, &integrity); err != nil {
		return Integrity{}, fmt.Errorf("could not decode %s: %w", IntegrityFile, err)
	}
	return integrity, nil
}

// VerifyFiles checks the checksums of the extracted files. The item counts are checked by the caller while reading.
func VerifyFiles(dir string, integrity Integrity) error {
	for _, file := range integrity.Files {
		checksum, err := fileSHA256(filepath.Join(dir, filepath.Base(file.Name)))
		if err != nil {
			return err
		}
		if checksum != file.SHA256 {
			return fmt.Errorf("checksum of %s does not match: expected %s, got %s", file.Name, file.SHA256, checksum)
		}
	}
	return nil
}

func (integrity Integrity) File(name string) (FileIntegrity, bool) {
	for _, file := range integrity.Files {
		if file.Name == name {
			return file, true
		}
	}
	return FileIntegrity{}, false
}

// ValidateTableIntegrity returns the tables whose rows do not match the ground truth, and every table that is
// not part of it.
func ValidateTableIntegrity(groundTruth []TableIntegrity, actual []TableIntegrity) ([]string, bool) {
	var failing []string
	for _, table := range actual {
		expected, ok := findTable(groundTruth, table.TableName)
		if !ok {
			slog.Error("unexpected table found when importing", "table", table.TableName, "count", table.TotalCount, "checksum", fmt.Sprintf("%x", table.Checksum))
			failing = append(failing, table.TableName)
			continue
		}
		if !table.Equal(expected) {
			slog.Error("invalid checksum when importing", "table", table.TableName, "expectedCount", expected.TotalCount, "actualCount", table.TotalCount, "expectedChecksum", fmt.Sprintf("%x", expected.Checksum), "actualChecksum", fmt.Sprintf("%x", table.Checksum))
			failing = append(failing, table.TableName)
		}
	}
	return failing, len(failing) == 0
}

func findTable(tables []TableIntegrity, name string) (TableIntegrity, bool) {
	for _, table := range tables {
		if table.TableName == name {
			return table, true
		}
	}
	return TableIntegrity{}, false
}

func (table TableIntegrity) Equal(other TableIntegrity) bool {
	return table.TotalCount == other.TotalCount && bytes.Equal(table.Checksum, other.Checksum)
}

func fileSHA256(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}
