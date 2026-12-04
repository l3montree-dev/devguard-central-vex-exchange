package artifact

import (
	"crypto/sha256"
	"encoding/json"

	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
)

// the table integrity of a diff covers the complete current version, so the importer can verify its whole database
// after applying it
const (
	UpsertedFile = "upserted.gob"
	DeletedFile  = "deleted.gob"
)

// a CEL recommendation is identified by its expression alone
type StatementKey struct {
	Vulnerability string
	PathPattern   string
	CELExpression string
}

func KeyOfStatement(statement schemas.PathPatternVEXStatement) StatementKey {
	pathPattern, _ := statement.PathPattern.Value()
	return StatementKey{Vulnerability: statement.Vulnerability, PathPattern: pathPattern.(string)}
}

func KeyOfRecommendation(recommendation schemas.VEXRecommendation) StatementKey {
	if recommendation.CELStatement != nil {
		return StatementKey{CELExpression: recommendation.CELStatement.CELExpression}
	}
	if recommendation.PathPatternStatement != nil {
		return KeyOfStatement(*recommendation.PathPatternStatement)
	}
	return StatementKey{}
}

func Diff[T any](previous, current []T, key func(T) StatementKey) (upserted []T, deleted []StatementKey) {
	previousHashes := make(map[StatementKey][32]byte, len(previous))
	for _, item := range previous {
		previousHashes[key(item)] = contentHash(item)
	}
	currentKeys := make(map[StatementKey]struct{}, len(current))
	for _, item := range current {
		k := key(item)
		currentKeys[k] = struct{}{}
		if hash, ok := previousHashes[k]; !ok || hash != contentHash(item) {
			upserted = append(upserted, item)
		}
	}
	for _, item := range previous {
		if _, ok := currentKeys[key(item)]; !ok {
			deleted = append(deleted, key(item))
		}
	}
	return upserted, deleted
}

func contentHash(item any) [32]byte {
	content, _ := json.Marshal(item)
	return sha256.Sum256(content)
}
