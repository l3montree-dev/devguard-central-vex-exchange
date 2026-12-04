package artifact

import (
	"crypto/sha256"
	"encoding/json"
	"slices"
	"time"

	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
)

const (
	DatasetStatementsFile = "statements.gob"
	RecommendationsFile   = "recommendations.gob"

	StatementsTable      = "statements"
	RecommendationsTable = "recommendations"

	SignatureHeader = "X-Artifact-Signature"
)

func StatementsIntegrity(statements []schemas.PathPatternVEXStatement) TableIntegrity {
	hashes := make([][32]byte, len(statements))
	for i, statement := range statements {
		hashes[i] = rowHash(canonicalStatement(statement))
	}
	return tableIntegrity(StatementsTable, hashes)
}

func RecommendationsIntegrity(recommendations []schemas.VEXRecommendation) TableIntegrity {
	hashes := make([][32]byte, len(recommendations))
	for i, recommendation := range recommendations {
		if recommendation.PathPatternStatement != nil {
			recommendation.PathPatternStatement = new(canonicalStatement(*recommendation.PathPatternStatement))
		}
		if recommendation.CELStatement != nil {
			statement := *recommendation.CELStatement
			statement.ImportTime = time.Time{}
			recommendation.CELStatement = &statement
		}
		recommendation.Confidence = float64(float32(recommendation.Confidence))
		hashes[i] = rowHash(recommendation)
	}
	return tableIntegrity(RecommendationsTable, hashes)
}

// the importer reads the statements back from its database, which may store times in microseconds and the
// confidence as float32. The archives carry no import time.
func canonicalStatement(statement schemas.PathPatternVEXStatement) schemas.PathPatternVEXStatement {
	statement.ImportTime = time.Time{}
	if statement.Timestamp != nil {
		statement.Timestamp = new(canonicalTime(*statement.Timestamp))
	}
	if statement.Confidence != nil {
		statement.Confidence = new(float64(float32(*statement.Confidence)))
	}
	return statement
}

func canonicalTime(t time.Time) time.Time {
	return t.UTC().Truncate(time.Microsecond)
}

func rowHash(row any) [32]byte {
	content, _ := json.Marshal(row)
	return sha256.Sum256(content)
}

// independent of the order, the importer reads the rows in any order
func tableIntegrity(table string, hashes [][32]byte) TableIntegrity {
	slices.SortFunc(hashes, func(a, b [32]byte) int { return slices.Compare(a[:], b[:]) })
	total := sha256.New()
	for _, hash := range hashes {
		total.Write(hash[:])
	}
	return TableIntegrity{TableName: table, Checksum: total.Sum(nil), TotalCount: len(hashes)}
}
