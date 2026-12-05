package normalize

import (
	"testing"

	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func normalizedCELStatement(t *testing.T, expression string) schemas.CELVEXStatement {
	t.Helper()
	statement, err := CELStatement(schemas.CELVEXStatement{
		CELExpression:   expression,
		Status:          schemas.StatusNotAffected,
		Justification:   new(schemas.JustificationVulnerableCodeNotInExecutePath),
		ImpactStatement: new("not reachable"),
	})
	require.NoError(t, err)
	return statement
}

func TestPathPatternStatementOfCEL(t *testing.T) {
	statement := normalizedCELStatement(t, `vuln.cveId == "CVE-2026-1001" && matchesPattern(vuln, ["pkg:oci/image@>=1.0.0", "*", "pkg:npm/lib@1.2.3"])`)

	converted, ok := PathPatternStatementOfCEL(statement)

	require.True(t, ok)
	assert.Equal(t, schemas.PathPatternVEXStatement{
		Vulnerability:   "CVE-2026-1001",
		PathPattern:     schemas.PathPattern{"pkg:oci/image@>=1.0.0", "*", "pkg:npm/lib@1.2.3"},
		Status:          schemas.StatusNotAffected,
		Justification:   statement.Justification,
		ImpactStatement: statement.ImpactStatement,
	}, converted)
}

func TestPathPatternStatementOfCEL_UnescapesStrings(t *testing.T) {
	statement := normalizedCELStatement(t, `vuln.cveId == 'CVE-2026-1001' && matchesPattern(vuln, ["pkg:npm/lib@1.2.3?note=\"a\\b"])`)

	converted, ok := PathPatternStatementOfCEL(statement)

	require.True(t, ok)
	assert.Equal(t, schemas.PathPattern{`pkg:npm/lib@1.2.3?note="a\b`}, converted.PathPattern)
}

// the conversion only matches the format the normalization prints, so this test fails if the normalization
// starts to sort the operands differently or to print them in another format
func TestPathPatternStatementOfCEL_NormalizationPutsMatchesPatternFirst(t *testing.T) {
	for _, expression := range []string{
		`vuln.cveId == "CVE-2026-1001" && matchesPattern(vuln, ["pkg:npm/lib@1.2.3"])`,
		`matchesPattern(vuln, ["pkg:npm/lib@1.2.3"]) && vuln.cveId == "CVE-2026-1001"`,
	} {
		t.Run(expression, func(t *testing.T) {
			converted, ok := PathPatternStatementOfCEL(normalizedCELStatement(t, expression))

			require.True(t, ok)
			assert.Equal(t, "CVE-2026-1001", converted.Vulnerability)
			assert.Equal(t, schemas.PathPattern{"pkg:npm/lib@1.2.3"}, converted.PathPattern)
		})
	}
}

func TestPathPatternStatementOfCEL_OtherExpressionsStayCEL(t *testing.T) {
	expressions := map[string]string{
		"further condition":         `vuln.cveId == "CVE-2026-1001" && matchesPattern(vuln, ["pkg:npm/lib@1.2.3"]) && vuln.depth > 1`,
		"no vulnerability":          `matchesPattern(vuln, ["pkg:npm/lib@1.2.3"])`,
		"several vulnerabilities":   `vuln.cveId in ["CVE-2026-1001", "CVE-2026-1002"] && matchesPattern(vuln, ["pkg:npm/lib@1.2.3"])`,
		"pattern is no literal":     `vuln.cveId == "CVE-2026-1001" && matchesPattern(vuln, patterns)`,
		"disjunction":               `vuln.cveId == "CVE-2026-1001" || matchesPattern(vuln, ["pkg:npm/lib@1.2.3"])`,
		"other variable is matched": `vuln.cveId == "CVE-2026-1001" && matchesPattern(other, ["pkg:npm/lib@1.2.3"])`,
	}
	for name, expression := range expressions {
		t.Run(name, func(t *testing.T) {
			_, ok := PathPatternStatementOfCEL(normalizedCELStatement(t, expression))
			assert.False(t, ok)
		})
	}
}

func TestPathPatternStatementOfCEL_LongExpressionsAreWrapped(t *testing.T) {
	product := "pkg:oci/mirrored-cloud-provider-vsphere-csi-release-driver@*?repository_url=index.docker.io/rancher/mirrored-cloud-provider-vsphere-csi-release-driver"
	statement := normalizedCELStatement(t, `vuln.cveId == "CVE-2026-1001" && matchesPattern(vuln, ["`+product+`", "*", "pkg:deb/debian/krb5@1.20"])`)
	require.Contains(t, statement.CELExpression, "\n", "the normalization wraps the expression")

	converted, ok := PathPatternStatementOfCEL(statement)

	require.True(t, ok)
	assert.Equal(t, "CVE-2026-1001", converted.Vulnerability)
	assert.Equal(t, schemas.PathPattern{schemas.PathElement(product), "*", "pkg:deb/debian/krb5@1.20"}, converted.PathPattern)
}

func TestPathPatternStatementOfCELStatement_NormalizesExpressionAndPattern(t *testing.T) {
	statement, ok := PathPatternStatementOfCELStatement(schemas.CELVEXStatement{
		CELExpression: `vuln.cveId == "CVE-2026-1001" && matchesPattern(vuln, ["*", "pkg:npm/%40scope/lib@1.0.0"])`,
		Status:        schemas.StatusNotAffected,
		Justification: new(schemas.JustificationVulnerableCodeNotInExecutePath),
	})
	require.True(t, ok)
	assert.Equal(t, "CVE-2026-1001", statement.Vulnerability)
	assert.Equal(t, PathPatternStatement(schemas.PathPatternVEXStatement{PathPattern: schemas.PathPattern{"*", "pkg:npm/%40scope/lib@1.0.0"}}).PathPattern, statement.PathPattern)

	_, ok = PathPatternStatementOfCELStatement(schemas.CELVEXStatement{CELExpression: `vuln.cveId == "CVE-2026-1001" && vuln.depth > 1`, Status: schemas.StatusAffected})
	assert.False(t, ok)
}
