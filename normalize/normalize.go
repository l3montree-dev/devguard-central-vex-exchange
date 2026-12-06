package normalize

import (
	"net/url"
	"slices"
	"strings"
	"unicode"

	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
)

const pathPatternWildcard schemas.PathElement = "*"

// The one normalization of a statement, the exchange and the instances store the same statement for it. A CEL
// statement that only checks one vulnerability and a path pattern becomes a path pattern statement. The statement
// still has to be validated.
func Statement(statement schemas.VEXStatement) (schemas.VEXStatement, error) {
	if statement.CELExpression != nil {
		normalized, err := NormalizeCELExpression(*statement.CELExpression)
		if err != nil {
			return statement, err
		}
		statement.CELExpression = &normalized.CELExpression
		if vulnerability, pathPattern, ok := pathPatternOfCELExpression(normalized.CELExpression); ok {
			statement.CELExpression = nil
			statement.Vulnerability = &vulnerability
			statement.PathPattern = pathPattern
		}
	}
	if statement.PathPattern != nil {
		statement.PathPattern = PathPattern(statement.PathPattern)
	}
	return statement, nil
}

// PathPattern collapses consecutive wildcards, a wildcard already matches any number of path elements:
// [A, *, *, *, B] matches the same paths as [A, *, B]. A leading wildcard is removed, since patterns are
// matched against the suffix of a path anyway: [*, A] matches the same paths as [A].
func PathPattern(pattern schemas.PathPattern) schemas.PathPattern {
	normalized := make(schemas.PathPattern, len(pattern))
	for i, element := range pattern {
		normalized[i] = PathElement(element)
	}
	normalized = slices.CompactFunc(normalized, func(previous, current schemas.PathElement) bool {
		return previous == pathPatternWildcard && current == pathPatternWildcard
	})
	// a pattern of only wildcards stays [*], it has to keep at least one element
	if len(normalized) > 1 && normalized[0] == pathPatternWildcard {
		return normalized[1:]
	}
	return normalized
}

// PathElement decodes the purl, path elements are compared in their decoded form. Sources write the same purl
// both ways, e.g. pkg:golang/golang.org%2Fx%2Fnet and pkg:golang/golang.org/x/net. An element that would contain
// whitespace once decoded stays encoded, path patterns are stored separated by spaces.
func PathElement(element schemas.PathElement) schemas.PathElement {
	decoded, err := url.PathUnescape(string(element))
	if err != nil || strings.ContainsFunc(decoded, unicode.IsSpace) {
		return element
	}
	return schemas.PathElement(decoded)
}
