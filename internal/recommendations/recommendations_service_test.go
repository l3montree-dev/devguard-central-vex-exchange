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

package recommendations

import (
	"fmt"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/constants"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database/models"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database/repositories"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/instances"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/testutils"
	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// --- Test constants and helpers ---

const (
	// the status is the assessment the instances vote on
	testAssessmentPrimary   = schemas.StatusNotAffected
	testAssessmentSecondary = schemas.StatusAffected
)

func ptr[T any](value T) *T {
	return &value
}

func oldInstance() time.Time {
	return time.Now().Add(-365 * 24 * time.Hour)
}

func youngInstance() time.Time {
	return time.Now().Add(-7 * 24 * time.Hour)
}

func testExpression(name string) string {
	return fmt.Sprintf("vuln.cveId == %q", name)
}

// testDB is shared by all tests in this package; starting one container per test is too slow.
var testDB *gorm.DB

func TestMain(m *testing.M) {
	db, terminate := testutils.InitDatabaseContainer()
	testDB = db
	code := m.Run()
	terminate()
	os.Exit(code)
}

// setupRecommendationService resets the shared database, creates the schema and
// wires the recommendation service with its real repositories.
func setupRecommendationService(t *testing.T) (*RecommendationService, *gorm.DB) {
	t.Helper()
	db := testDB
	require.NoError(t, testutils.TruncateAllTables(db))

	// the instance table has to exist before the vex statements table because of the foreign key
	instanceRepository := repositories.NewInstanceRepository(db)
	vexStatementRepository := repositories.NewVEXStatementRepository(db)
	recommendationRepository := repositories.NewRecommendationRepository(db)
	instanceService := instances.NewInstanceService(instanceRepository)

	return NewRecommendationService(recommendationRepository, vexStatementRepository, instanceRepository, instanceService), db
}

func createInstance(t *testing.T, db *gorm.DB, name string, trustScore float64, createdAt time.Time) models.Instance {
	t.Helper()
	instance := models.Instance{
		Fingerprint: name,
		PublicKey:   "public-key-" + name,
		TrustScore:  trustScore,
	}
	instance.CreatedAt = createdAt
	require.NoError(t, db.Create(&instance).Error)
	return instance
}

func createStatement(t *testing.T, db *gorm.DB, instanceID uuid.UUID, expression string, assessment schemas.Status) models.VEXStatement {
	t.Helper()
	statement := models.VEXStatement{
		InstanceID: instanceID,
		CELStatement: &schemas.CELVEXStatement{
			CELExpression: expression,
			Status:        assessment,
		},
	}
	require.NoError(t, db.Create(&statement).Error)
	return statement
}

// createVoters creates n distinct instances that each submitted one statement
// with the given assessment for the candidate identified by expression.
func createVoters(t *testing.T, db *gorm.DB, n int, prefix, expression string, assessment schemas.Status, trustScore float64, createdAt time.Time) []models.Instance {
	t.Helper()
	var voters []models.Instance
	for i := range n {
		instance := createInstance(t, db, fmt.Sprintf("%s-%d", prefix, i), trustScore, createdAt)
		createStatement(t, db, instance.ID, expression, assessment)
		voters = append(voters, instance)
	}
	return voters
}

func getRecommendations(t *testing.T, db *gorm.DB) []schemas.VEXRecommendation {
	t.Helper()
	var stored []models.VEXRecommendation
	require.NoError(t, db.Find(&stored).Error)
	recommendations := make([]schemas.VEXRecommendation, 0, len(stored))
	for _, recommendation := range stored {
		recommendations = append(recommendations, recommendation.Recommendation)
	}
	return recommendations
}

func findRecommendation(recommendations []schemas.VEXRecommendation, expression string) (schemas.VEXRecommendation, bool) {
	for _, recommendation := range recommendations {
		if recommendation.CELStatement != nil && recommendation.CELStatement.CELExpression == expression {
			return recommendation, true
		}
	}
	return schemas.VEXRecommendation{}, false
}

func getInstance(t *testing.T, db *gorm.DB, instanceID uuid.UUID) models.Instance {
	t.Helper()
	var instance models.Instance
	require.NoError(t, db.First(&instance, "id = ?", instanceID).Error)
	return instance
}

func setDynamicTrustScore(t *testing.T, db *gorm.DB, instanceID uuid.UUID, dynamicTrustScore float64) {
	t.Helper()
	require.NoError(t, db.Model(&models.Instance{}).Where("id = ?", instanceID).Update("dynamic_trust_score", dynamicTrustScore).Error)
}

// --- UpdateRecommendations tests ---

func TestUpdateRecommendations_UniformVote(t *testing.T) {
	service, db := setupRecommendationService(t)
	expression := testExpression("CVE-2025-0001")
	createVoters(t, db, 5, "voter", expression, testAssessmentPrimary, 0.8, oldInstance())

	require.NoError(t, service.UpdateRecommendations())

	recommendations := getRecommendations(t, db)
	require.Len(t, recommendations, 1)
	require.NotNil(t, recommendations[0].CELStatement)
	assert.Equal(t, expression, recommendations[0].CELStatement.CELExpression)
	assert.Equal(t, testAssessmentPrimary, recommendations[0].CELStatement.Status)
}

func TestUpdateRecommendations_TakesStatementFromWinningVote(t *testing.T) {
	service, db := setupRecommendationService(t)
	expression := testExpression("CVE-2025-0001")

	// the losing vote is created first, so it would be the first vote of the group
	loser := createInstance(t, db, "loser", 0.8, oldInstance())
	require.NoError(t, db.Create(&models.VEXStatement{InstanceID: loser.ID, CELStatement: &schemas.CELVEXStatement{CELExpression: expression, Status: testAssessmentSecondary, ActionStatement: ptr("loser action")}}).Error)
	for i := range 4 {
		winner := createInstance(t, db, fmt.Sprintf("winner-%d", i), 0.8, oldInstance())
		require.NoError(t, db.Create(&models.VEXStatement{InstanceID: winner.ID, CELStatement: &schemas.CELVEXStatement{CELExpression: expression, Status: testAssessmentPrimary, ImpactStatement: ptr("winner impact"), Justification: ptr(schemas.JustificationVulnerableCodeNotPresent)}}).Error)
	}

	require.NoError(t, service.UpdateRecommendations())

	recommendations := getRecommendations(t, db)
	require.Len(t, recommendations, 1)
	statement := recommendations[0].CELStatement
	require.NotNil(t, statement)
	assert.Equal(t, testAssessmentPrimary, statement.Status)
	assert.Equal(t, ptr("winner impact"), statement.ImpactStatement)
	assert.Equal(t, ptr(schemas.JustificationVulnerableCodeNotPresent), statement.Justification)
	assert.Nil(t, statement.ActionStatement)
}

func TestUpdateRecommendations_HigherTrustscoreWins(t *testing.T) {
	service, db := setupRecommendationService(t)

	cases := []struct {
		name     string
		lowTrust float64
		hiTrust  float64
	}{
		{"0.3 vs 0.7", 0.3, 0.7},
		{"0.1 vs 0.5", 0.1, 0.5},
		{"0.5 vs 0.9", 0.5, 0.9},
		{"0.01 vs 0.99", 0.01, 0.99},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			expression := testExpression("CVE-" + tc.name)
			createVoters(t, db, 2, "low-"+tc.name, expression, testAssessmentSecondary, tc.lowTrust, oldInstance())
			createVoters(t, db, 2, "hi-"+tc.name, expression, testAssessmentPrimary, tc.hiTrust, oldInstance())

			require.NoError(t, service.UpdateRecommendations())

			recommendation, ok := findRecommendation(getRecommendations(t, db), expression)
			require.True(t, ok)
			assert.Equal(t, testAssessmentPrimary, recommendation.CELStatement.Status, "higher trust score votes should win")
		})
	}
}

func TestUpdateRecommendations_QuantityVsQuality(t *testing.T) {
	service, db := setupRecommendationService(t)

	t.Run("few high-trust voters beat many low-trust voters", func(t *testing.T) {
		expression := testExpression("CVE-quality")
		createVoters(t, db, 1, "quality-high", expression, testAssessmentPrimary, 0.9, oldInstance())
		createVoters(t, db, 3, "quality-low", expression, testAssessmentSecondary, 0.1, oldInstance())

		require.NoError(t, service.UpdateRecommendations())

		recommendation, ok := findRecommendation(getRecommendations(t, db), expression)
		require.True(t, ok)
		assert.Equal(t, testAssessmentPrimary, recommendation.CELStatement.Status)
	})

	t.Run("many moderate-trust voters beat few high-trust voters", func(t *testing.T) {
		expression := testExpression("CVE-quantity")
		createVoters(t, db, 1, "quantity-high", expression, testAssessmentPrimary, 0.9, oldInstance())
		createVoters(t, db, 4, "quantity-moderate", expression, testAssessmentSecondary, 0.4, oldInstance())

		require.NoError(t, service.UpdateRecommendations())

		recommendation, ok := findRecommendation(getRecommendations(t, db), expression)
		require.True(t, ok)
		assert.Equal(t, testAssessmentSecondary, recommendation.CELStatement.Status)
	})
}

func TestUpdateRecommendations_GroupsPathPatternStatementsByVulnerabilityAndPattern(t *testing.T) {
	service, db := setupRecommendationService(t)
	pattern := []schemas.PathElement{"*", "pkg:npm/example-lib@>=2.0.0,<2.3.1"}

	// the aliases do not identify the candidate, so the three votes are one candidate
	for i := range 3 {
		instance := createInstance(t, db, fmt.Sprintf("voter-%d", i), 0.5, oldInstance())
		require.NoError(t, db.Create(&models.VEXStatement{InstanceID: instance.ID, PathPatternStatement: &schemas.PathPatternVEXStatement{
			Vulnerability: schemas.PathPatternVEXStatementVulnerability{Name: "CVE-2025-0002", Aliases: []string{fmt.Sprintf("GHSA-%d", i)}},
			PathPattern:   pattern,
			Status:        testAssessmentPrimary,
		}}).Error)
	}
	// a different pattern is a different candidate without enough voters
	other := createInstance(t, db, "other-pattern", 0.5, oldInstance())
	require.NoError(t, db.Create(&models.VEXStatement{InstanceID: other.ID, PathPatternStatement: &schemas.PathPatternVEXStatement{
		Vulnerability: schemas.PathPatternVEXStatementVulnerability{Name: "CVE-2025-0002"},
		PathPattern:   []schemas.PathElement{"pkg:npm/example-lib@>=2.0.0,<2.3.1"},
		Status:        testAssessmentSecondary,
	}}).Error)

	require.NoError(t, service.UpdateRecommendations())

	recommendations := getRecommendations(t, db)
	require.Len(t, recommendations, 1)
	require.NotNil(t, recommendations[0].PathPatternStatement)
	assert.Equal(t, pattern, recommendations[0].PathPatternStatement.PathPattern)
	assert.Equal(t, testAssessmentPrimary, recommendations[0].PathPatternStatement.Status)
	assert.InDelta(t, 1.0, getInstance(t, db, other.ID).DynamicTrustScore, 1e-9, "the other pattern is no vote against the candidate")
}

func TestUpdateRecommendations_ReplacesPreviousRecommendations(t *testing.T) {
	service, db := setupRecommendationService(t)
	stale := models.VEXRecommendation{Recommendation: schemas.VEXRecommendation{
		CELStatement:    &schemas.CELVEXStatement{CELExpression: testExpression("CVE-stale"), Status: testAssessmentPrimary},
		ConfidenceScore: 0.5,
	}}
	require.NoError(t, db.Create(&stale).Error)

	expression := testExpression("CVE-2025-0003")
	createVoters(t, db, 3, "voter", expression, testAssessmentPrimary, 0.5, oldInstance())

	require.NoError(t, service.UpdateRecommendations())

	recommendations := getRecommendations(t, db)
	require.Len(t, recommendations, 1, "recommendations without votes should be removed")
	require.NotNil(t, recommendations[0].CELStatement)
	assert.Equal(t, expression, recommendations[0].CELStatement.CELExpression)
}

func TestUpdateRecommendations_RecalculatesDynamicTrustScore(t *testing.T) {
	service, db := setupRecommendationService(t)

	t.Run("losers lose dynamic trust, winners keep 1, static trust is unchanged", func(t *testing.T) {
		expression := testExpression("CVE-trust")
		winners := createVoters(t, db, 3, "trust-winner", expression, testAssessmentPrimary, 0.5, oldInstance())
		losers := createVoters(t, db, 1, "trust-loser", expression, testAssessmentSecondary, 0.5, oldInstance())

		require.NoError(t, service.UpdateRecommendations())

		for _, winner := range winners {
			assert.InDelta(t, 1.0, getInstance(t, db, winner.ID).DynamicTrustScore, 1e-9)
		}
		loser := getInstance(t, db, losers[0].ID)
		assert.InDelta(t, 0.99, loser.DynamicTrustScore, 1e-9)
		assert.InDelta(t, 0.5, loser.TrustScore, 1e-9, "the static trust score must not change")
	})

	t.Run("dynamic trust score decreases once per lost voting", func(t *testing.T) {
		firstExpression := testExpression("CVE-trust-multi-1")
		secondExpression := testExpression("CVE-trust-multi-2")
		createVoters(t, db, 3, "multi-winner-1", firstExpression, testAssessmentPrimary, 0.5, oldInstance())
		createVoters(t, db, 3, "multi-winner-2", secondExpression, testAssessmentPrimary, 0.5, oldInstance())

		// the loser votes against the majority in both groups
		loser := createInstance(t, db, "multi-loser", 0.5, oldInstance())
		createStatement(t, db, loser.ID, firstExpression, testAssessmentSecondary)
		createStatement(t, db, loser.ID, secondExpression, testAssessmentSecondary)

		require.NoError(t, service.UpdateRecommendations())

		assert.InDelta(t, 0.98, getInstance(t, db, loser.ID).DynamicTrustScore, 1e-9)
	})

	t.Run("dynamic trust score does not drop below zero", func(t *testing.T) {
		instance := createInstance(t, db, "zero-loser", 0.5, oldInstance())

		// more lost votings than needed to reach 0
		require.NoError(t, service.instanceService.RecalculateDynamicTrustScores(nil, map[uuid.UUID]int{instance.ID: 150}))

		assert.InDelta(t, 0.0, getInstance(t, db, instance.ID).DynamicTrustScore, 1e-9)
	})
}

func TestUpdateRecommendations_DynamicTrustScoreIsRecalculatedFromOne(t *testing.T) {
	service, db := setupRecommendationService(t)
	expression := testExpression("CVE-recalculate")
	createVoters(t, db, 3, "recalculate-winner", expression, testAssessmentPrimary, 0.5, oldInstance())
	losers := createVoters(t, db, 1, "recalculate-loser", expression, testAssessmentSecondary, 0.5, oldInstance())
	loserID := losers[0].ID

	t.Run("repeated runs do not accumulate the decrease", func(t *testing.T) {
		require.NoError(t, service.UpdateRecommendations())
		require.NoError(t, service.UpdateRecommendations())
		require.NoError(t, service.UpdateRecommendations())

		assert.InDelta(t, 0.99, getInstance(t, db, loserID).DynamicTrustScore, 1e-9)
	})

	t.Run("instance recovers once it votes with the majority", func(t *testing.T) {
		require.NoError(t, db.Where("instance_id = ?", loserID).Delete(&models.VEXStatement{}).Error)
		createStatement(t, db, loserID, expression, testAssessmentPrimary)

		require.NoError(t, service.UpdateRecommendations())

		assert.InDelta(t, 1.0, getInstance(t, db, loserID).DynamicTrustScore, 1e-9)
	})
}

func TestUpdateRecommendations_DynamicTrustScoreReducesVotingWeight(t *testing.T) {
	service, db := setupRecommendationService(t)
	expression := testExpression("CVE-dynamic-weight")

	// by static trust the primary assessment would win (1.8 vs 1.0), but its instances
	// lost many votings before: voting weight 2 * 0.9 * 0.1 = 0.18 vs 2 * 0.5 * 1 = 1.0
	primary := createVoters(t, db, 2, "dynamic-primary", expression, testAssessmentPrimary, 0.9, oldInstance())
	createVoters(t, db, 2, "dynamic-secondary", expression, testAssessmentSecondary, 0.5, oldInstance())
	for _, instance := range primary {
		setDynamicTrustScore(t, db, instance.ID, 0.1)
	}

	require.NoError(t, service.UpdateRecommendations())

	recommendation, ok := findRecommendation(getRecommendations(t, db), expression)
	require.True(t, ok)
	assert.Equal(t, testAssessmentSecondary, recommendation.CELStatement.Status)
}

func TestUpdateRecommendations_StoresConfidenceScore(t *testing.T) {
	service, db := setupRecommendationService(t)

	t.Run("unanimous vote", func(t *testing.T) {
		// supporting weight 5 * 0.8 = 4.0, winner share 1.0
		expression := testExpression("CVE-confidence-unanimous")
		createVoters(t, db, 5, "unanimous", expression, testAssessmentPrimary, 0.8, oldInstance())

		require.NoError(t, service.UpdateRecommendations())

		recommendation, ok := findRecommendation(getRecommendations(t, db), expression)
		require.True(t, ok)
		assert.InDelta(t, 0.4, recommendation.ConfidenceScore, 1e-9)
	})

	t.Run("contested vote", func(t *testing.T) {
		// supporting weight 3 * 0.5 = 1.5, winner share 1.5 / 2.0 = 0.75
		expression := testExpression("CVE-confidence-contested")
		createVoters(t, db, 3, "contested-winner", expression, testAssessmentPrimary, 0.5, oldInstance())
		createVoters(t, db, 1, "contested-loser", expression, testAssessmentSecondary, 0.5, oldInstance())

		require.NoError(t, service.UpdateRecommendations())

		recommendation, ok := findRecommendation(getRecommendations(t, db), expression)
		require.True(t, ok)
		assert.InDelta(t, 0.1125, recommendation.ConfidenceScore, 1e-9)
	})

	t.Run("only eligible instances count towards the supporting weight", func(t *testing.T) {
		// the 2 young instances are ignored: supporting weight 3 * 0.8 = 2.4, winner share 1.0
		expression := testExpression("CVE-confidence-eligible")
		createVoters(t, db, 3, "eligible-old", expression, testAssessmentPrimary, 0.8, oldInstance())
		createVoters(t, db, 2, "eligible-young", expression, testAssessmentPrimary, 0.8, youngInstance())

		require.NoError(t, service.UpdateRecommendations())

		recommendation, ok := findRecommendation(getRecommendations(t, db), expression)
		require.True(t, ok)
		assert.InDelta(t, 0.24, recommendation.ConfidenceScore, 1e-9)
	})
}

// --- calculateConfidenceScore tests ---

func TestCalculateConfidenceScore(t *testing.T) {
	cases := []struct {
		name             string
		supportingWeight float64
		winnerShare      float64
		expected         float64
	}{
		{"weight 3, unanimous", 3, 1.0, 0.3},
		{"weight 5, unanimous", 5, 1.0, 0.5},
		{"weight 3, share 0.75", 3, 0.75, 0.225},
		{"no supporting weight", 0, 1.0, 0},
		{"weight 10 reaches the upper limit", 10, 1.0, 1.0},
		{"weight above 10 is limited to 1", 15, 1.0, 1.0},
		{"99 low-trust voters stay below the limit", 99 * 0.05, 1.0, 0.495},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.InDelta(t, tc.expected, calculateConfidenceScore(tc.supportingWeight, tc.winnerShare), 1e-9)
		})
	}
}

func TestCalculateConfidenceScore_GrowsWithSupportingWeight(t *testing.T) {
	previous := calculateConfidenceScore(1, 1.0)
	// below the upper limit of 1, which is reached at a supporting weight of 10
	for weight := 2; weight < 10; weight++ {
		current := calculateConfidenceScore(float64(weight), 1.0)
		assert.Greater(t, current, previous, "more supporting trust should increase the confidence (weight: %d)", weight)
		previous = current
	}
}

func TestCalculateConfidenceScore_GrowsWithWinnerShare(t *testing.T) {
	contested := calculateConfidenceScore(5, 0.6)
	clearMajority := calculateConfidenceScore(5, 0.9)
	assert.Greater(t, clearMajority, contested, "a clearer majority should increase the confidence")
}

func TestSecurity_MinInstanceAge(t *testing.T) {
	service, db := setupRecommendationService(t)

	t.Run("young instances are not counted", func(t *testing.T) {
		expression := testExpression("CVE-young")
		createVoters(t, db, 2, "age-old", expression, testAssessmentPrimary, 0.8, oldInstance())
		createVoters(t, db, 2, "age-young", expression, testAssessmentPrimary, 0.8, youngInstance())

		require.NoError(t, service.UpdateRecommendations())

		_, ok := findRecommendation(getRecommendations(t, db), expression)
		assert.False(t, ok, "only 2 instances are old enough, which is below the voter threshold")
	})

	t.Run("instances older than the minimum age are counted", func(t *testing.T) {
		expression := testExpression("CVE-boundary")
		createVoters(t, db, 3, "age-boundary", expression, testAssessmentPrimary, 0.8, time.Now().Add(-constants.MinimumInstanceAge-time.Hour))

		require.NoError(t, service.UpdateRecommendations())

		_, ok := findRecommendation(getRecommendations(t, db), expression)
		assert.True(t, ok)
	})
}

func TestSecurity_MinVoterThreshold(t *testing.T) {
	service, db := setupRecommendationService(t)

	t.Run("exactly threshold voters succeeds", func(t *testing.T) {
		expression := testExpression("CVE-threshold")
		createVoters(t, db, constants.MinimumVotersForRecommendation, "threshold", expression, testAssessmentPrimary, 0.8, oldInstance())

		require.NoError(t, service.UpdateRecommendations())

		_, ok := findRecommendation(getRecommendations(t, db), expression)
		assert.True(t, ok)
	})

	t.Run("threshold minus one returns nothing", func(t *testing.T) {
		expression := testExpression("CVE-below-threshold")
		createVoters(t, db, constants.MinimumVotersForRecommendation-1, "below-threshold", expression, testAssessmentPrimary, 0.8, oldInstance())

		require.NoError(t, service.UpdateRecommendations())

		_, ok := findRecommendation(getRecommendations(t, db), expression)
		assert.False(t, ok)
	})
}

func TestSecurity_TieBreaking(t *testing.T) {
	service, db := setupRecommendationService(t)

	t.Run("equal weight returns nothing and keeps trust scores", func(t *testing.T) {
		expression := testExpression("CVE-tie")
		primary := createVoters(t, db, 2, "tie-primary", expression, testAssessmentPrimary, 0.5, oldInstance())
		secondary := createVoters(t, db, 2, "tie-secondary", expression, testAssessmentSecondary, 0.5, oldInstance())

		require.NoError(t, service.UpdateRecommendations())

		_, ok := findRecommendation(getRecommendations(t, db), expression)
		assert.False(t, ok)
		for _, instance := range append(primary, secondary...) {
			stored := getInstance(t, db, instance.ID)
			assert.InDelta(t, 0.5, stored.TrustScore, 1e-9)
			assert.InDelta(t, 1.0, stored.DynamicTrustScore, 1e-9, "a tie must not decrease the dynamic trust score")
		}
	})

	t.Run("difference below the minimum share difference returns nothing", func(t *testing.T) {
		// shares 0.48 vs 0.52: difference of 4 % is below the 10 % threshold
		expression := testExpression("CVE-close")
		createVoters(t, db, 2, "close-primary", expression, testAssessmentPrimary, 0.52, oldInstance())
		createVoters(t, db, 2, "close-secondary", expression, testAssessmentSecondary, 0.48, oldInstance())

		require.NoError(t, service.UpdateRecommendations())

		_, ok := findRecommendation(getRecommendations(t, db), expression)
		assert.False(t, ok)
	})
}

func TestSecurity_BlockedInstancesAreIgnored(t *testing.T) {
	service, db := setupRecommendationService(t)
	expression := testExpression("CVE-blocked")
	createVoters(t, db, 2, "active", expression, testAssessmentPrimary, 0.8, oldInstance())
	blocked := createVoters(t, db, 1, "blocked", expression, testAssessmentPrimary, 0.8, oldInstance())
	require.NoError(t, db.Model(&models.Instance{}).Where("id = ?", blocked[0].ID).Update("status", models.InstanceStatusBlocked).Error)

	require.NoError(t, service.UpdateRecommendations())

	_, ok := findRecommendation(getRecommendations(t, db), expression)
	assert.False(t, ok, "the blocked instance must not count towards the voter threshold")
}

func TestSecurity_InstancesWithoutTrustAreIgnored(t *testing.T) {
	service, db := setupRecommendationService(t)
	expression := testExpression("CVE-zero-trust")
	createVoters(t, db, 2, "trusted", expression, testAssessmentPrimary, 0.8, oldInstance())
	untrusted := createVoters(t, db, 2, "untrusted", expression, testAssessmentPrimary, 0.8, oldInstance())
	// set the trust score to 0 afterwards, since GORM replaces a zero value with the column default on create
	for _, instance := range untrusted {
		require.NoError(t, db.Model(&models.Instance{}).Where("id = ?", instance.ID).Update("trust_score", 0).Error)
	}

	require.NoError(t, service.UpdateRecommendations())

	_, ok := findRecommendation(getRecommendations(t, db), expression)
	assert.False(t, ok, "instances without trust must not count towards the voter threshold")
}

func TestSecurity_InstancesWithoutDynamicTrustAreIgnored(t *testing.T) {
	service, db := setupRecommendationService(t)
	expression := testExpression("CVE-zero-dynamic-trust")
	createVoters(t, db, 2, "trusted", expression, testAssessmentPrimary, 0.8, oldInstance())
	untrusted := createVoters(t, db, 2, "untrusted", expression, testAssessmentPrimary, 0.8, oldInstance())
	for _, instance := range untrusted {
		setDynamicTrustScore(t, db, instance.ID, 0)
	}

	require.NoError(t, service.UpdateRecommendations())

	_, ok := findRecommendation(getRecommendations(t, db), expression)
	assert.False(t, ok, "instances with a dynamic trust score of 0 must not count towards the voter threshold")
}

func TestSecurity_DynamicTrustScoreStaysAtZeroWhileTheInstanceKeepsLosing(t *testing.T) {
	service, db := setupRecommendationService(t)
	majority := createVoters(t, db, 3, "majority", testExpression("CVE-setup"), testAssessmentPrimary, 0.8, oldInstance())
	loser := createInstance(t, db, "loser", 0.8, oldInstance())

	// the loser loses enough votings to drop its dynamic trust score to 0
	votings := int(1/constants.TrustScoreDecreasePerLostVoting) + 1
	for i := range votings {
		expression := testExpression(fmt.Sprintf("CVE-loss-%d", i))
		for _, instance := range majority {
			createStatement(t, db, instance.ID, expression, testAssessmentPrimary)
		}
		createStatement(t, db, loser.ID, expression, testAssessmentSecondary)
	}

	for run := range 2 {
		require.NoError(t, service.UpdateRecommendations())
		assert.Equal(t, 0.0, getInstance(t, db, loser.ID).DynamicTrustScore, "run %d: the score must not be reset while the instance keeps losing", run)
	}
}
