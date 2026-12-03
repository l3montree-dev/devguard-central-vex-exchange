package normalize

import (
	"regexp"
	"strconv"

	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
)

// celString matches a string literal as the normalization prints it: double quoted with backslash escapes.
const celString = `"(?:[^"\\]|\\.)*"`

var (
	pathPatternRule  = regexp.MustCompile(`^matchesPattern\(vuln, \[(` + celString + `(?:, ` + celString + `)*)\]\) && vuln\.cveId == (` + celString + `)$`)
	celStringLiteral = regexp.MustCompile(celString)
)

// PathPatternStatementOfCEL converts a CEL statement of the form vuln.cveId == "<id>" &&
// matchesPattern(vuln, [...]) into a path pattern statement. It returns false for every other expression,
// those stay CEL statements. The statement has to be normalized already: the operands are sorted then, so
// matchesPattern always comes first, and the expression is printed in one format.
func PathPatternStatementOfCEL(statement schemas.CELVEXStatement) (schemas.PathPatternVEXStatement, bool) {
	match := pathPatternRule.FindStringSubmatch(statement.CELExpression)
	if match == nil {
		return schemas.PathPatternVEXStatement{}, false
	}

	cveID, err := strconv.Unquote(match[2])
	if err != nil || cveID == "" {
		return schemas.PathPatternVEXStatement{}, false
	}

	elements := celStringLiteral.FindAllString(match[1], -1)
	pathPattern := make(schemas.PathPattern, len(elements))
	for i, element := range elements {
		value, err := strconv.Unquote(element)
		if err != nil {
			return schemas.PathPatternVEXStatement{}, false
		}
		pathPattern[i] = schemas.PathElement(value)
	}

	return schemas.PathPatternVEXStatement{
		Vulnerability:   cveID,
		PathPattern:     pathPattern,
		Status:          statement.Status,
		Justification:   statement.Justification,
		ImpactStatement: statement.ImpactStatement,
		ActionStatement: statement.ActionStatement,
		ImportTime:      statement.ImportTime,
	}, true
}
