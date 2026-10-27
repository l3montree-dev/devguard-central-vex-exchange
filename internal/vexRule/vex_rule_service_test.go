// Copyright 2026 refaeishikho
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package vexRule

import (
	"testing"

	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// --- Test constants and helpers ---

const (
	// the event type is the assessment the instances vote on
	testAssessmentPrimary   = models.EventTypeFalsePositive
	testAssessmentSecondary = models.EventTypeAccepted
)

func makeVexRule(cveScope *string, expression string, assessment models.VulnEventType) models.VEXRule {
	return models.VEXRule{
		CVEScope:      cveScope,
		CELExpression: expression,
		EventType:     assessment,
	}
}

func makeVexRules(n int, expression string, assessment models.VulnEventType) []models.VEXRule {
	var rules []models.VEXRule
	for range n {
		rules = append(rules, makeVexRule(nil, expression, assessment))
	}
	return rules
}

func mustNormalize(t *testing.T, expression string) string {
	t.Helper()
	normalized, err := normalizeCELExpression(expression)
	require.NoError(t, err)
	return normalized
}

// --- normalizeCELExpression tests ---

func TestNormalizeCELExpression_EquivalentExpressionsBecomeIdentical(t *testing.T) {
	cases := []struct {
		name  string
		left  string
		right string
	}{
		{"whitespace", `vuln.cveId=="CVE-2025-0001"`, `vuln.cveId  ==  "CVE-2025-0001"`},
		{"swapped && operands", `a && b`, `b && a`},
		{"swapped || operands", `a || b`, `b || a`},
		{"different nesting of &&", `a && (b && c)`, `(c && a) && b`},
		{"|| nested in &&", `(x || y) && z`, `z && (y || x)`},
		{"&& nested in ||", `(a && b) || c`, `c || (b && a)`},
		{
			"DevGuard path pattern expression",
			`vuln.cveId == "CVE-2025-61725" && matchesPattern(vuln, ["*", "pkg:golang/stdlib"])`,
			`matchesPattern(vuln, ["*", "pkg:golang/stdlib"]) && vuln.cveId == "CVE-2025-61725"`,
		},
		{"operands inside a macro", `vuln.paths.exists(p, p == "a" && p != "b")`, `vuln.paths.exists(p, p != "b" && p == "a")`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, mustNormalize(t, tc.left), mustNormalize(t, tc.right))
		})
	}
}

func TestNormalizeCELExpression_DifferentExpressionsStayDifferent(t *testing.T) {
	cases := []struct {
		name  string
		left  string
		right string
	}{
		{"different operators", `a && b`, `a || b`},
		{"different operands", `a && b`, `a && c`},
		{"different grouping of mixed operators", `(a && b) || c`, `a && (b || c)`},
		// documented limitation: only && and || are treated as commutative
		{"swapped == operands", `a == b`, `b == a`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.NotEqual(t, mustNormalize(t, tc.left), mustNormalize(t, tc.right))
		})
	}
}

func TestNormalizeCELExpression_SortsOperands(t *testing.T) {
	assert.Equal(t, "a && b && c", mustNormalize(t, `c && (b && a)`))
}

func TestNormalizeCELExpression_IsIdempotent(t *testing.T) {
	expressions := []string{
		`c && (b && a)`,
		`(x || y) && z`,
		`vuln.cveId == "CVE-2025-61725" && matchesPattern(vuln, ["*", "pkg:golang/stdlib"])`,
		`vuln.paths.exists(p, p == "a" && p != "b")`,
	}

	for _, expression := range expressions {
		t.Run(expression, func(t *testing.T) {
			normalized := mustNormalize(t, expression)
			assert.Equal(t, normalized, mustNormalize(t, normalized))
		})
	}
}

func TestSecurity_NormalizeCELExpression_RejectsInvalidInput(t *testing.T) {
	invalid := []string{
		``,
		`vuln.cveId ==`,
		`a && && b`,
		`(a && b`,
	}

	for _, expression := range invalid {
		t.Run("invalid expression: "+expression, func(t *testing.T) {
			_, err := normalizeCELExpression(expression)
			assert.Error(t, err)
		})
	}
}

// --- consistencyCheckVEXRules tests ---

func TestConsistencyCheck_AgreeingRulesAreReducedToOne(t *testing.T) {
	rules := makeVexRules(3, `a && b`, testAssessmentPrimary)

	consistent, err := consistencyCheckVEXRules(rules)
	require.NoError(t, err)
	require.Len(t, consistent, 1)
	assert.Equal(t, testAssessmentPrimary, consistent[0].EventType)
}

func TestConsistencyCheck_DominanceThreshold(t *testing.T) {
	cases := []struct {
		name      string
		primary   int
		secondary int
		expected  []models.VulnEventType
	}{
		{"4 vs 1 (80 %) keeps the dominant assessment", 4, 1, []models.VulnEventType{testAssessmentPrimary}},
		{"1 vs 4 (80 %) keeps the dominant assessment", 1, 4, []models.VulnEventType{testAssessmentSecondary}},
		{"9 vs 1 (90 %) keeps the dominant assessment", 9, 1, []models.VulnEventType{testAssessmentPrimary}},
		{"3 vs 1 (75 %) drops the group", 3, 1, nil},
		{"1 vs 1 (50 %) drops the group", 1, 1, nil},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rules := append(
				makeVexRules(tc.primary, `a && b`, testAssessmentPrimary),
				makeVexRules(tc.secondary, `a && b`, testAssessmentSecondary)...,
			)

			consistent, err := consistencyCheckVEXRules(rules)
			require.NoError(t, err)

			var assessments []models.VulnEventType
			for _, rule := range consistent {
				assessments = append(assessments, rule.EventType)
			}
			assert.Equal(t, tc.expected, assessments)
		})
	}
}

func TestConsistencyCheck_DifferentConditionsAreNoContradiction(t *testing.T) {
	t.Run("different expressions", func(t *testing.T) {
		rules := []models.VEXRule{
			makeVexRule(nil, `a && b`, testAssessmentPrimary),
			makeVexRule(nil, `a && c`, testAssessmentSecondary),
		}

		consistent, err := consistencyCheckVEXRules(rules)
		require.NoError(t, err)
		assert.Len(t, consistent, 2)
	})

}

func TestConsistencyCheck_CVEScopeIsNoPartOfTheCondition(t *testing.T) {
	// the scope is derived from the expression, so the same expression is the same condition
	cveScope := "CVE-2025-0001"
	rules := []models.VEXRule{
		makeVexRule(nil, `a && b`, testAssessmentPrimary),
		makeVexRule(&cveScope, `a && b`, testAssessmentSecondary),
	}

	consistent, err := consistencyCheckVEXRules(rules)
	require.NoError(t, err)
	assert.Empty(t, consistent, "the contradiction has no dominant assessment")
}

func TestConsistencyCheck_KeepsOrderOfFirstOccurrence(t *testing.T) {
	rules := []models.VEXRule{
		makeVexRule(nil, `c`, testAssessmentPrimary),
		makeVexRule(nil, `a`, testAssessmentPrimary),
		makeVexRule(nil, `c`, testAssessmentPrimary),
		makeVexRule(nil, `b`, testAssessmentPrimary),
	}

	consistent, err := consistencyCheckVEXRules(rules)
	require.NoError(t, err)
	require.Len(t, consistent, 3)
	assert.Equal(t, `c`, consistent[0].CELExpression)
	assert.Equal(t, `a`, consistent[1].CELExpression)
	assert.Equal(t, `b`, consistent[2].CELExpression)
}

func TestConsistencyCheck_EmptyInput(t *testing.T) {
	consistent, err := consistencyCheckVEXRules(nil)
	require.NoError(t, err)
	assert.Empty(t, consistent)
}

func TestSecurity_ConsistencyCheckAfterNormalization(t *testing.T) {
	// contradicting rules that only differ in the order of the operands must be detected
	rules := []models.VEXRule{
		makeVexRule(nil, mustNormalize(t, `a && b`), testAssessmentPrimary),
		makeVexRule(nil, mustNormalize(t, `b && a`), testAssessmentSecondary),
	}

	consistent, err := consistencyCheckVEXRules(rules)
	require.NoError(t, err)
	assert.Empty(t, consistent, "a 50/50 contradiction must not be submitted")
}

// --- filterAllowedAssessments tests ---

func TestIsAllowedAssessment(t *testing.T) {
	cases := []struct {
		name                    string
		eventType               models.VulnEventType
		mechanicalJustification models.MechanicalJustificationType
		allowed                 bool
	}{
		{"accepted without justification", models.EventTypeAccepted, "", true},
		{"false positive: component not present", models.EventTypeFalsePositive, models.ComponentNotPresent, true},
		{"false positive: vulnerable code not present", models.EventTypeFalsePositive, models.VulnerableCodeNotPresent, true},
		{"false positive: not in execute path", models.EventTypeFalsePositive, models.VulnerableCodeNotInExecutePath, true},
		{"false positive: cannot be controlled by adversary", models.EventTypeFalsePositive, models.VulnerableCodeCannotBeControlledByAdversary, true},
		{"false positive: inline mitigations", models.EventTypeFalsePositive, models.InlineMitigationsAlreadyExist, true},
		{"false positive without justification", models.EventTypeFalsePositive, "", false},
		{"false positive with unknown justification", models.EventTypeFalsePositive, "quatsch", false},
		{"unknown event type", "irgendwas", "", false},
		{"other DevGuard event type", "reopened", "", false},
		{"empty event type", "", models.ComponentNotPresent, false},
		{"event type with different case", "FalsePositive", models.ComponentNotPresent, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rule := models.VEXRule{
				CELExpression:           `a && b`,
				EventType:               tc.eventType,
				MechanicalJustification: tc.mechanicalJustification,
			}
			assert.Equal(t, tc.allowed, isAllowedAssessment(rule))
		})
	}
}

func TestSecurity_FilterAllowedAssessments_DropsOnlyInvalidRules(t *testing.T) {
	rules := []models.VEXRule{
		{CELExpression: `a`, EventType: models.EventTypeAccepted},
		{CELExpression: `b`, EventType: "irgendwas"},
		{CELExpression: `c`, EventType: models.EventTypeFalsePositive, MechanicalJustification: models.ComponentNotPresent},
		{CELExpression: `d`, EventType: models.EventTypeFalsePositive, MechanicalJustification: "quatsch"},
	}

	allowed := filterAllowedAssessments(rules)

	require.Len(t, allowed, 2)
	assert.Equal(t, `a`, allowed[0].CELExpression)
	assert.Equal(t, `c`, allowed[1].CELExpression)
}
