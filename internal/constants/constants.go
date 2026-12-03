package constants

import "time"

// MaxPostgresParams is the maximum number of bind parameters Postgres' extended protocol allows per statement.

// instances
const (
	InitialTrustScore          = 0.01
	ApprovedVotingWeightFactor = 100
)

// VEX statements
const DominanceThreshold = 0.8

// recommendations
const (
	MinimumVotersForRecommendation          = 3
	MinimumInstanceAge                      = 30 * 24 * time.Hour
	MinimumShareDifferenceForRecommendation = 0.1 // 10 %
	ConfidenceScorePerTrustUnit             = 0.1 // 10 %
	TrustScoreDecreasePerLostVoting         = 0.01
	RecommendationDaemonInterval            = 24 * time.Hour
	VEXStatementExpirationDuration          = 3 * 24 * time.Hour
)
