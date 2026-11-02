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

package constants

import "time"

// MaxPostgresParams is the maximum number of bind parameters Postgres' extended protocol allows per statement.

// instances
const (
	InitialTrustScore          = 0.01
	ApprovedVotingWeightFactor = 100
)

// VEX rules
const DominanceThreshold = 0.8

// recommendations
const (
	MinimumVotersForRecommendation          = 3
	MinimumInstanceAge                      = 30 * 24 * time.Hour
	MinimumShareDifferenceForRecommendation = 0.1 // 10 %
	BaseConfidenceScore                     = 0.01
	ConfidenceScorePerTrustUnit             = 0.1 // 10 %
	TrustScoreDecreasePerLostVoting         = 0.01
	RecommendationDaemonInterval            = 24 * time.Hour
	VEXRuleExpirationDuration               = 3 * 24 * time.Hour
)
