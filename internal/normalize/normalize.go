// Package normalize brings statements into a canonical form, so that statements matching the same
// vulnerabilities vote on the same candidate.
package normalize

import (
	"slices"

	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
	celnormalize "github.com/l3montree-dev/devguard/normalize"
)

const pathPatternWildcard schemas.PathElement = "*"

func PathPatternStatement(statement schemas.PathPatternVEXStatement) schemas.PathPatternVEXStatement {
	statement.PathPattern = PathPattern(statement.PathPattern)
	return statement
}

// PathPattern collapses consecutive wildcards, a wildcard already matches any number of path elements:
// [A, *, *, *, B] matches the same paths as [A, *, B].
func PathPattern(pattern []schemas.PathElement) []schemas.PathElement {
	return slices.CompactFunc(slices.Clone(pattern), func(previous, current schemas.PathElement) bool {
		return previous == pathPatternWildcard && current == pathPatternWildcard
	})
}

// CELStatement sorts the operands of commutative operators, so expressions only differing in their order
// are the same.
func CELStatement(statement schemas.CELVEXStatement) (schemas.CELVEXStatement, error) {
	normalized, err := celnormalize.NormalizeCELExpression(statement.CELExpression)
	if err != nil {
		return schemas.CELVEXStatement{}, err
	}
	statement.CELExpression = normalized.CELExpression
	return statement, nil
}
