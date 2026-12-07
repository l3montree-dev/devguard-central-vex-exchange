package artifact

import (
	"crypto/sha256"
	"encoding/json"

	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
)

// the diff is part of the archive of the complete version, its table integrity lets the importer verify its whole
// database after applying it
const (
	UpsertedFile = "upserted.gob"
	DeletedFile  = "deleted.gob"
)

// a CEL statement is identified by its expression alone
type StatementKey struct {
	Vulnerability string
	PathPattern   string
	CELExpression string
}

func KeyOfStatement(statement schemas.VEXStatement) StatementKey {
	if !statement.IsPathPattern() {
		return StatementKey{CELExpression: *statement.CELExpression}
	}
	pathPattern, _ := statement.PathPattern.Value()
	return StatementKey{Vulnerability: *statement.Vulnerability, PathPattern: pathPattern.(string)}
}

func Diff(previous, current []schemas.VEXStatement) (upserted []schemas.VEXStatement, deleted []StatementKey) {
	previousHashes := make(map[StatementKey][32]byte, len(previous))
	for _, statement := range previous {
		previousHashes[KeyOfStatement(statement)] = contentHash(statement)
	}
	currentKeys := make(map[StatementKey]struct{}, len(current))
	for _, statement := range current {
		key := KeyOfStatement(statement)
		currentKeys[key] = struct{}{}
		if hash, ok := previousHashes[key]; !ok || hash != contentHash(statement) {
			upserted = append(upserted, statement)
		}
	}
	for _, statement := range previous {
		if _, ok := currentKeys[KeyOfStatement(statement)]; !ok {
			deleted = append(deleted, KeyOfStatement(statement))
		}
	}
	return upserted, deleted
}

func contentHash(item any) [32]byte {
	content, _ := json.Marshal(item)
	return sha256.Sum256(content)
}
