package normalize

import (
	"regexp"
	"strconv"

	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
)

// celString matches a string literal as the normalization prints it: double quoted with backslash escapes.
const celString = `"(?:[^"\\]|\\.)*"`

var (
	pathPatternRule  = regexp.MustCompile(`^matchesPattern\(vuln, \[(` + celString + `(?:, ` + celString + `)*)\]\)\s*&&\s*vuln\.cveId == (` + celString + `)$`)
	celStringLiteral = regexp.MustCompile(celString)
)

// The expression has to be normalized: the operands are sorted then, so matchesPattern always comes first, and the
// expression is printed in one format, except that long expressions are wrapped after the &&.
func pathPatternOfCELExpression(celExpression string) (string, schemas.PathPattern, bool) {
	match := pathPatternRule.FindStringSubmatch(celExpression)
	if match == nil {
		return "", nil, false
	}

	cveID, err := strconv.Unquote(match[2])
	if err != nil || cveID == "" {
		return "", nil, false
	}

	elements := celStringLiteral.FindAllString(match[1], -1)
	pathPattern := make(schemas.PathPattern, len(elements))
	for i, element := range elements {
		value, err := strconv.Unquote(element)
		if err != nil {
			return "", nil, false
		}
		pathPattern[i] = schemas.PathElement(value)
	}
	return cveID, pathPattern, true
}
