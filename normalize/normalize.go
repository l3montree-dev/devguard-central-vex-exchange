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
// [A, *, *, *, B] matches the same paths as [A, *, B]. A leading wildcard is removed, since patterns are
// matched against the suffix of a path anyway: [*, A] matches the same paths as [A].
func PathPattern(pattern schemas.PathPattern) schemas.PathPattern {
	normalized := slices.CompactFunc(slices.Clone(pattern), func(previous, current schemas.PathElement) bool {
		return previous == pathPatternWildcard && current == pathPatternWildcard
	})
	// a pattern of only wildcards stays [*], it has to keep at least one element
	if len(normalized) > 1 && normalized[0] == pathPatternWildcard {
		return normalized[1:]
	}
	return normalized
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
