package normalize

import (
	"testing"

	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func normalizedStatement(t *testing.T, expression string) schemas.VEXStatement {
	t.Helper()
	statement, err := Statement(schemas.VEXStatement{
		CELExpression:   new(expression),
		Status:          schemas.StatusNotAffected,
		Justification:   new(schemas.JustificationVulnerableCodeNotInExecutePath),
		ImpactStatement: new("not reachable"),
	})
	require.NoError(t, err)
	return statement
}

func TestStatement_ConvertsAPathPatternRule(t *testing.T) {
	statement := normalizedStatement(t, `vuln.cveId == "CVE-2026-1001" && matchesPattern(vuln, ["pkg:oci/image@>=1.0.0", "*", "pkg:npm/lib@1.2.3"])`)

	assert.Equal(t, schemas.VEXStatement{
		Vulnerability:   new("CVE-2026-1001"),
		PathPattern:     schemas.PathPattern{"pkg:oci/image@>=1.0.0", "*", "pkg:npm/lib@1.2.3"},
		Status:          schemas.StatusNotAffected,
		Justification:   new(schemas.JustificationVulnerableCodeNotInExecutePath),
		ImpactStatement: new("not reachable"),
	}, statement)
}

func TestPathPatternOfCELExpression_UnescapesStrings(t *testing.T) {
	normalized, err := NormalizeCELExpression(`vuln.cveId == 'CVE-2026-1001' && matchesPattern(vuln, ["pkg:npm/lib@1.2.3?note=\"a\\b"])`)
	require.NoError(t, err)

	_, pathPattern, ok := pathPatternOfCELExpression(normalized.CELExpression)

	require.True(t, ok)
	assert.Equal(t, schemas.PathPattern{`pkg:npm/lib@1.2.3?note="a\b`}, pathPattern)
}

// the conversion only matches the format the normalization prints, so this test fails if the normalization
// starts to sort the operands differently or to print them in another format
func TestStatement_NormalizationPutsMatchesPatternFirst(t *testing.T) {
	for _, expression := range []string{
		`vuln.cveId == "CVE-2026-1001" && matchesPattern(vuln, ["pkg:npm/lib@1.2.3"])`,
		`matchesPattern(vuln, ["pkg:npm/lib@1.2.3"]) && vuln.cveId == "CVE-2026-1001"`,
	} {
		t.Run(expression, func(t *testing.T) {
			statement := normalizedStatement(t, expression)

			require.True(t, statement.IsPathPattern())
			assert.Equal(t, new("CVE-2026-1001"), statement.Vulnerability)
			assert.Equal(t, schemas.PathPattern{"pkg:npm/lib@1.2.3"}, statement.PathPattern)
			assert.Nil(t, statement.CELExpression)
		})
	}
}

func TestStatement_OtherExpressionsStayCEL(t *testing.T) {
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
			statement := normalizedStatement(t, expression)
			assert.False(t, statement.IsPathPattern())
			assert.NotNil(t, statement.CELExpression)
			assert.Nil(t, statement.Vulnerability)
		})
	}
}

func TestPathPatternOfCELExpression_LongExpressionsAreWrapped(t *testing.T) {
	product := "pkg:oci/mirrored-cloud-provider-vsphere-csi-release-driver@*?repository_url=index.docker.io/rancher/mirrored-cloud-provider-vsphere-csi-release-driver"
	normalized, err := NormalizeCELExpression(`vuln.cveId == "CVE-2026-1001" && matchesPattern(vuln, ["` + product + `", "*", "pkg:deb/debian/krb5@1.20"])`)
	require.NoError(t, err)
	require.Contains(t, normalized.CELExpression, "\n", "the normalization wraps the expression")

	vulnerability, pathPattern, ok := pathPatternOfCELExpression(normalized.CELExpression)

	require.True(t, ok)
	assert.Equal(t, "CVE-2026-1001", vulnerability)
	assert.Equal(t, schemas.PathPattern{schemas.PathElement(product), "*", "pkg:deb/debian/krb5@1.20"}, pathPattern)
}

func TestStatement_NormalizesThePatternOfAConvertedRule(t *testing.T) {
	statement := normalizedStatement(t, `vuln.cveId == "CVE-2026-1001" && matchesPattern(vuln, ["*", "pkg:npm/%40scope/lib@1.0.0"])`)

	assert.Equal(t, PathPattern(schemas.PathPattern{"*", "pkg:npm/%40scope/lib@1.0.0"}), statement.PathPattern)
}
