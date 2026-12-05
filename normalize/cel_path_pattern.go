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

// the statement has to be normalized: the operands are sorted then, so matchesPattern always comes first, and
// the expression is printed in one format, except that long expressions are wrapped after the &&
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
		Confidence:      statement.Confidence,
	}, true
}

// The one definition of a CEL statement that is a path pattern statement, the exchange and the instances store the
// same pattern for it. The statement still has to be validated.
func PathPatternStatementOfCELStatement(statement schemas.CELVEXStatement) (schemas.PathPatternVEXStatement, bool) {
	normalized, err := CELStatement(statement)
	if err != nil {
		return schemas.PathPatternVEXStatement{}, false
	}
	pathPatternStatement, ok := PathPatternStatementOfCEL(normalized)
	if !ok {
		return schemas.PathPatternVEXStatement{}, false
	}
	return PathPatternStatement(pathPatternStatement), true
}
