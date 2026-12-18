package convert

import (
	"testing"
	"time"

	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const openVEXDocument = `{
	"@context": "https://openvex.dev/ns/v0.2.0",
	"@id": "https://example.com/vex",
	"author": "example",
	"timestamp": "2026-12-01T10:00:00Z",
	"version": 1,
	"statements": [
		{
			"vulnerability": {"name": "CVE-2026-1001"},
			"timestamp": "2026-12-02T10:00:00Z",
			"products": [{"@id": "pkg:oci/image?repository_url=example.com/image", "subcomponents": [{"@id": "pkg:npm/@scope/lib@1.2.3"}]}],
			"status": "not_affected",
			"justification": "vulnerable_code_not_in_execute_path"
		},
		{
			"vulnerability": {"@id": "https://nvd.nist.gov/vuln/detail/CVE-2026-1002"},
			"products": [{"@id": "pkg:npm/lib@>=2.0.0,<2.3.1"}],
			"status": "affected",
			"justification": "component_not_present",
			"action_statement": "Upgrade to 2.3.1."
		},
		{
			"vulnerability": {"name": "CVE-2026-1003"},
			"products": [{"@id": "pkg:npm/lib@1.0.0"}],
			"status": "unknown"
		}
	]
}`

// shaped like the documents of rancher/vexhub: a product without version and its components
const csafDocument = `{
	"document": {"category": "csaf_vex", "tracking": {"current_release_date": "2026-10-20T21:41:46Z"}},
	"product_tree": {
		"branches": [
			{"category": "product_name", "name": "pkg:golang/lambda-time", "product": {"name": "lambda-time", "product_id": "lambda-time", "product_identification_helper": {"purl": "pkg:golang/lambda-time"}}},
			{"category": "product_version", "name": "stdlib", "product": {"name": "stdlib", "product_id": "stdlib", "product_identification_helper": {"purl": "pkg:golang/stdlib@v1.24.11"}}}
		],
		"relationships": [
			{"category": "default_component_of", "full_product_name": {"name": "stdlib in lambda-time", "product_id": "stdlib-in-lambda-time"}, "product_reference": "stdlib", "relates_to_product_reference": "lambda-time"}
		]
	},
	"vulnerabilities": [
		{
			"cve": "CVE-2026-1001",
			"notes": [{"category": "description", "text": "the vulnerable function is not called"}],
			"product_status": {"known_not_affected": ["stdlib-in-lambda-time"]}
		},
		{
			"cve": "CVE-2026-1002",
			"flags": [{"label": "vulnerable_code_not_present", "product_ids": ["lambda-time"]}],
			"product_status": {"known_not_affected": ["lambda-time"]}
		}
	]
}`

const cycloneDXDocument = `{
	"bomFormat": "CycloneDX",
	"specVersion": "1.6",
	"metadata": {"timestamp": "2026-11-01T00:00:00Z", "component": {"type": "container", "name": "image", "purl": "pkg:oci/image"}},
	"components": [{"type": "library", "name": "lib", "bom-ref": "lib-ref", "purl": "pkg:npm/lib@1.2.3"}],
	"vulnerabilities": [
		{
			"id": "CVE-2026-1001",
			"affects": [{"ref": "lib-ref"}],
			"analysis": {"state": "not_affected", "justification": "code_not_reachable", "detail": "only used in tests", "lastUpdated": "2026-11-02T00:00:00Z"}
		},
		{
			"id": "CVE-2026-1002",
			"affects": [{"ref": "pkg:npm/other@2.0.0"}],
			"analysis": {"state": "exploitable", "detail": "upgrade other"}
		},
		{
			"id": "CVE-2026-1003",
			"affects": [{"ref": "lib-ref"}],
			"analysis": {"state": "not_affected", "justification": "requires_environment", "detail": "needs a debug build"}
		}
	]
}`

func timestamp(value string) *time.Time {
	t, _ := time.Parse(time.RFC3339, value)
	return &t
}

func TestOpenVEX(t *testing.T) {
	statements, products, err := Document([]byte(openVEXDocument))

	require.NoError(t, err)
	assert.Equal(t, []string{"pkg:npm/lib@>=2.0.0,<2.3.1", "pkg:oci/image@*?repository_url=example.com/image"}, products)
	assert.Equal(t, []schemas.VEXStatement{
		{
			Vulnerability: new("CVE-2026-1001"),
			PathPattern:   schemas.PathPattern{"pkg:oci/image@*?repository_url=example.com/image", "*", "pkg:npm/@scope/lib@1.2.3"},
			Status:        schemas.StatusNotAffected,
			Justification: new(schemas.JustificationVulnerableCodeNotInExecutePath),
			Timestamp:     timestamp("2026-12-02T10:00:00Z"),
		},
		{
			Vulnerability:   new("CVE-2026-1002"),
			PathPattern:     schemas.PathPattern{"pkg:npm/lib@>=2.0.0,<2.3.1", "*"},
			Status:          schemas.StatusAffected,
			ActionStatement: new("Upgrade to 2.3.1."),
			Timestamp:       timestamp("2026-12-01T10:00:00Z"),
		},
	}, statements, "a justification is only kept for not affected statements, unknown statuses are dropped")
}

func TestCSAF(t *testing.T) {
	statements, products, err := Document([]byte(csafDocument))

	require.NoError(t, err)
	assert.Equal(t, []string{"pkg:golang/lambda-time@*"}, products)
	assert.ElementsMatch(t, []schemas.VEXStatement{
		{
			Vulnerability:   new("CVE-2026-1001"),
			PathPattern:     schemas.PathPattern{"pkg:golang/lambda-time@*", "*", "pkg:golang/stdlib@v1.24.11"},
			Status:          schemas.StatusNotAffected,
			ImpactStatement: new("the vulnerable function is not called"),
			Timestamp:       timestamp("2026-10-20T21:41:46Z"),
		},
		{
			Vulnerability: new("CVE-2026-1002"),
			PathPattern:   schemas.PathPattern{"pkg:golang/lambda-time@*", "*"},
			Status:        schemas.StatusNotAffected,
			Justification: new(schemas.JustificationVulnerableCodeNotPresent),
			Timestamp:     timestamp("2026-10-20T21:41:46Z"),
		},
	}, statements)
}

func TestCSAF_ImpactThatRepeatsTheJustificationIsDropped(t *testing.T) {
	statements, _, err := Document([]byte(`{
		"document": {"category": "csaf_vex"},
		"product_tree": {"branches": [
			{"category": "product_name", "name": "a", "product": {"product_id": "a", "product_identification_helper": {"purl": "pkg:golang/a@v1.0.0"}}},
			{"category": "product_name", "name": "b", "product": {"product_id": "b", "product_identification_helper": {"purl": "pkg:golang/b@v1.0.0"}}}
		]},
		"vulnerabilities": [{
			"cve": "CVE-2026-1001",
			"notes": [{"category": "description", "text": "concerns only one of the products"}],
			"flags": [{"label": "vulnerable_code_not_present", "product_ids": ["a"]}],
			"threats": [
				{"category": "impact", "details": "vulnerable_code_not_present", "product_ids": ["a"]},
				{"category": "impact", "details": "vulnerable_code_not_in_execute_path", "product_ids": ["b"]}
			],
			"product_status": {"known_not_affected": ["a", "b"]}
		}]
	}`))

	require.NoError(t, err)
	assert.ElementsMatch(t, []schemas.VEXStatement{
		{Vulnerability: new("CVE-2026-1001"), PathPattern: schemas.PathPattern{"pkg:golang/a@v1.0.0", "*"}, Status: schemas.StatusNotAffected, Justification: new(schemas.JustificationVulnerableCodeNotPresent)},
		{Vulnerability: new("CVE-2026-1001"), PathPattern: schemas.PathPattern{"pkg:golang/b@v1.0.0", "*"}, Status: schemas.StatusNotAffected, Justification: new(schemas.JustificationVulnerableCodeNotInExecutePath)},
	}, statements, "an impact without flag becomes the justification")
}

func TestCycloneDX(t *testing.T) {
	statements, products, err := Document([]byte(cycloneDXDocument))

	require.NoError(t, err)
	assert.Equal(t, []string{"pkg:oci/image@*"}, products)
	assert.Equal(t, []schemas.VEXStatement{
		{
			Vulnerability:   new("CVE-2026-1001"),
			PathPattern:     schemas.PathPattern{"pkg:oci/image@*", "*", "pkg:npm/lib@1.2.3"},
			Status:          schemas.StatusNotAffected,
			Justification:   new(schemas.JustificationVulnerableCodeNotInExecutePath),
			ImpactStatement: new("only used in tests"),
			Timestamp:       timestamp("2026-11-02T00:00:00Z"),
		},
		{
			Vulnerability:   new("CVE-2026-1002"),
			PathPattern:     schemas.PathPattern{"pkg:oci/image@*", "*", "pkg:npm/other@2.0.0"},
			Status:          schemas.StatusAffected,
			ActionStatement: new("upgrade other"),
			Timestamp:       timestamp("2026-11-01T00:00:00Z"),
		},
		{
			Vulnerability:   new("CVE-2026-1003"),
			PathPattern:     schemas.PathPattern{"pkg:oci/image@*", "*", "pkg:npm/lib@1.2.3"},
			Status:          schemas.StatusNotAffected,
			ImpactStatement: new("needs a debug build"),
			Timestamp:       timestamp("2026-11-01T00:00:00Z"),
		},
	}, statements, "a justification without VEX counterpart is only kept in the impact statement")
}

func TestCycloneDX_ProductWithoutPurlIsNamed(t *testing.T) {
	_, products, err := Document([]byte(`{
		"bomFormat": "CycloneDX",
		"metadata": {"component": {"type": "application", "name": "app", "version": "main"}},
		"vulnerabilities": []
	}`))

	require.NoError(t, err)
	assert.Equal(t, []string{"app@main"}, products)
}

func TestCycloneDX_DevGuardVulnerabilityPaths(t *testing.T) {
	statements, _, err := Document([]byte(`{
		"bomFormat": "CycloneDX",
		"metadata": {"component": {"type": "application", "name": "app", "purl": "pkg:devguard/app@main"}},
		"vulnerabilities": [{
			"id": "CVE-2026-1001",
			"affects": [{"ref": "pkg:npm/lib@1.2.3"}],
			"analysis": {"state": "not_affected", "justification": "code_not_reachable"},
			"properties": [
				{"name": "devguard:vulnerabilityPath", "value": "[\"pkg:npm/a@1.0.0\",\"pkg:npm/lib@1.2.3\"]"},
				{"name": "devguard:vulnerabilityPath", "value": "[\"pkg:npm/lib@1.2.3\"]"}
			]
		}]
	}`))

	require.NoError(t, err)
	patterns := make([]schemas.PathPattern, len(statements))
	for i, statement := range statements {
		patterns[i] = statement.PathPattern
	}
	assert.Equal(t, []schemas.PathPattern{
		{"pkg:devguard/app@main", "pkg:npm/a@1.0.0", "pkg:npm/lib@1.2.3"},
		{"pkg:devguard/app@main", "pkg:npm/lib@1.2.3"},
	}, patterns, "the paths DevGuard decided on, anchored at the product, replace the component of the product")
}

func TestCycloneDX_DevGuardConfidence(t *testing.T) {
	convert := func(value string) []schemas.VEXStatement {
		statements, err := Document([]byte(`{
			"bomFormat": "CycloneDX",
			"vulnerabilities": [{
				"id": "CVE-2026-1001",
				"affects": [{"ref": "pkg:npm/lib@1.2.3"}],
				"analysis": {"state": "not_affected", "justification": "code_not_reachable"},
				"properties": [{"name": "devguard:confidence", "value": "` + value + `"}]
			}]
		}`))
		require.NoError(t, err)
		return statements
	}

	for value, expected := range map[string]float64{"0.8": 0.8, "1": 1} {
		statements := convert(value)
		require.Len(t, statements, 1)
		assert.Equal(t, new(expected), statements[0].Confidence)
	}
	for _, value := range []string{"1.5", "-0.1", "high"} {
		assert.Empty(t, convert(value), "a statement with the invalid confidence %q must not become authoritative", value)
	}
}

func TestCSAF_DevGuardExportsExactPaths(t *testing.T) {
	document := func(generator string) string {
		return `{
			"document": {"category": "csaf_vex", "tracking": {"generator": {"engine": {"name": "` + generator + `"}}}},
			"product_tree": {
				"full_product_names": [{"name": "app", "product_id": "pkg:devguard/app@main"}],
				"relationships": [
					{"category": "default_component_of", "full_product_name": {"name": "a in app", "product_id": "a-in-app", "product_identification_helper": {"purl": "pkg:npm/a@1.0.0"}}, "product_reference": "a", "relates_to_product_reference": "pkg:devguard/app@main"},
					{"category": "default_component_of", "full_product_name": {"name": "lib in a", "product_id": "lib-in-a"}, "product_reference": "lib", "relates_to_product_reference": "a-in-app"}
				],
				"branches": [
					{"category": "product_name", "name": "a", "product": {"name": "a", "product_id": "a", "product_identification_helper": {"purl": "pkg:npm/a@1.0.0"}}},
					{"category": "product_name", "name": "lib", "product": {"name": "lib", "product_id": "lib", "product_identification_helper": {"purl": "pkg:npm/lib@1.2.3"}}}
				]
			},
			"vulnerabilities": [{"cve": "CVE-2026-1001", "flags": [{"label": "vulnerable_code_not_present", "product_ids": ["lib-in-a"]}], "product_status": {"known_not_affected": ["lib-in-a"]}}]
		}`
	}

	statements, _, err := Document([]byte(document("DevGuard CSAF Generator")))
	require.NoError(t, err)
	require.Len(t, statements, 1)
	assert.Equal(t, schemas.PathPattern{"pkg:devguard/app@main", "pkg:npm/a@1.0.0", "pkg:npm/lib@1.2.3"}, statements[0].PathPattern, "the chain is the dependency path")

	statements, _, err = Document([]byte(document("another generator")))
	require.NoError(t, err)
	require.Len(t, statements, 1)
	assert.Equal(t, schemas.PathPattern{"pkg:devguard/app@main", "*", "pkg:npm/lib@1.2.3"}, statements[0].PathPattern, "the component applies on every path of the product")
}

func TestDocument_RejectsOtherDocuments(t *testing.T) {
	_, _, err := Document([]byte(`{"name": "VEX Hub", "versions": []}`))
	assert.ErrorIs(t, err, ErrUnknownFormat)
}

func TestPathElement(t *testing.T) {
	assert.Equal(t, schemas.PathElement("pkg:npm/lib@1.0.0"), pathElement("pkg:npm/lib@1.0.0"))
	assert.Equal(t, schemas.PathElement("pkg:npm/@scope/lib@*"), pathElement("pkg:npm/@scope/lib"))
	assert.Equal(t, schemas.PathElement("pkg:golang/lambda-time@*"), pathElement("pkg:golang/lambda-time"))
	assert.Equal(t, schemas.PathElement("pkg:generic/nodejs/node@v5.1.1"), pathElement("pkg:generic/nodejs/node@v5.1.1"))
	assert.Equal(t, schemas.PathElement("pkg:generic/nodejs/node@>=10.9.0"), pathElement("pkg:generic/nodejs/node@v>= 10.9.0"))
	assert.Equal(t, schemas.PathElement("pkg:npm/lib@>=2.0.0,<2.3.1"), pathElement("pkg:npm/lib@>= 2.0.0, < 2.3.1"))
}
