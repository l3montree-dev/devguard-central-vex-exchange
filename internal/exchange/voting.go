package exchange

import (
	"time"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard-central-vex-exchange/artifact"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database"
	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
	"gorm.io/gorm"
)

const (
	MinimumVotersForRecommendation          = 3
	MinimumInstanceAge                      = 30 * 24 * time.Hour
	MinimumShareDifferenceForRecommendation = 0.1 // 10 %
	ConfidenceScorePerTrustUnit             = 0.1 // 10 %
	TrustScoreDecreasePerLostVoting         = 0.01
	ApprovedVotingWeightFactor              = 100
)

func (server *Server) UpdateRecommendations() error {
	return server.db.Transaction(func(tx *gorm.DB) error {
		pathPatternStatements, err := database.GetAll[database.CrowdsourcedPathPatternStatement](tx)
		if err != nil {
			return err
		}
		celStatements, err := database.GetAll[database.CrowdsourcedCELStatement](tx)
		if err != nil {
			return err
		}

		instances, err := database.GetAll[database.Instance](tx)
		if err != nil {
			return err
		}

		eligibleInstances := filterEligibleInstances(instances, time.Now())

		lostVotingsPerInstance := make(map[uuid.UUID]int)
		pathPatternRecommendations := voteOnCandidates(pathPatternStatements, eligibleInstances, lostVotingsPerInstance, func(winningVote database.CrowdsourcedPathPatternStatement, confidence float64) (database.DatasetPathPatternStatement, bool) {
			statement := winningVote.PathPatternVEXStatement
			statement.Dataset = new(artifact.GlobalCrowdsourcedVexingDataset)
			statement.Confidence = &confidence
			return database.NewDatasetPathPatternStatement(statement)
		})
		celRecommendations := voteOnCandidates(celStatements, eligibleInstances, lostVotingsPerInstance, func(winningVote database.CrowdsourcedCELStatement, confidence float64) (database.DatasetCELStatement, bool) {
			statement := winningVote.CELVEXStatement
			statement.Confidence = &confidence
			return database.NewDatasetCELStatement(artifact.GlobalCrowdsourcedVexingDataset, statement), true
		})

		if err := database.ReplaceDatasetStatements(tx, artifact.GlobalCrowdsourcedVexingDataset, pathPatternRecommendations, celRecommendations); err != nil {
			return err
		}

		return recalculateDynamicTrustScores(tx, lostVotingsPerInstance)
	})
}

func voteOnCandidates[Statement database.Voter, Recommendation any](statements []Statement, eligibleInstances map[uuid.UUID]database.Instance, lostVotingsPerInstance map[uuid.UUID]int, recommend func(winningVote Statement, confidenceScore float64) (Recommendation, bool)) []Recommendation {
	statementGroups := make(map[uuid.UUID][]Statement)
	for _, statement := range statements {
		signature := statement.Vote().Signature
		statementGroups[signature] = append(statementGroups[signature], statement)
	}

	var recommendations []Recommendation
	for _, statementGroup := range statementGroups {
		winningVote, confidenceScore, groupLoserIDs, ok := vote(statementGroup, eligibleInstances)
		if !ok {
			continue
		}
		// a path pattern without purl cannot be looked up, its vote still counts for the trust scores
		if recommendation, ok := recommend(winningVote, confidenceScore); ok {
			recommendations = append(recommendations, recommendation)
		}
		for _, instanceID := range groupLoserIDs {
			lostVotingsPerInstance[instanceID]++
		}
	}
	return recommendations
}

func filterEligibleInstances(instances []database.Instance, now time.Time) map[uuid.UUID]database.Instance {
	eligible := make(map[uuid.UUID]database.Instance)
	for _, instance := range instances {
		if instance.Status == database.InstanceStatusBlocked || now.Sub(instance.CreatedAt) < MinimumInstanceAge {
			continue
		}
		eligible[instance.ID] = instance
	}
	return eligible
}

func vote[Statement database.Voter](statementGroup []Statement, eligibleInstances map[uuid.UUID]database.Instance) (Statement, float64, []uuid.UUID, bool) {
	weightPerStatus := make(map[schemas.Status]float64)
	var votes []Statement
	var totalWeight float64
	// instances without voting weight vote, but do not count towards the minimum number of voters
	weightedVoters := 0
	for _, statement := range statementGroup {
		instance, ok := eligibleInstances[statement.Vote().InstanceID]
		if !ok {
			continue
		}
		votes = append(votes, statement)
		weightPerStatus[statement.Vote().Status] += votingWeight(instance)
		totalWeight += votingWeight(instance)
		if votingWeight(instance) > 0 {
			weightedVoters++
		}
	}

	if weightedVoters < MinimumVotersForRecommendation || totalWeight == 0 {
		var none Statement
		return none, 0, []uuid.UUID{}, false
	}

	var winner schemas.Status
	var winnerWeight, runnerUpWeight float64
	for status, weight := range weightPerStatus {
		if weight > winnerWeight {
			runnerUpWeight = winnerWeight
			winner, winnerWeight = status, weight
		} else if weight > runnerUpWeight {
			runnerUpWeight = weight
		}
	}

	winnerShare := winnerWeight / totalWeight
	runnerUpShare := runnerUpWeight / totalWeight
	if winnerShare-runnerUpShare < MinimumShareDifferenceForRecommendation {
		// tie: no recommendation and no trust score changes
		var none Statement
		return none, 0, []uuid.UUID{}, false
	}

	var loserInstanceIDs []uuid.UUID
	var winningVote *Statement
	for _, statement := range votes {
		if statement.Vote().Status != winner {
			loserInstanceIDs = append(loserInstanceIDs, statement.Vote().InstanceID)
		} else if winningVote == nil {
			winningVote = &statement
		}
	}

	return *winningVote, calculateConfidenceScore(winnerWeight, winnerShare), loserInstanceIDs, true
}

func calculateConfidenceScore(supportingWeight float64, winnerShare float64) float64 {
	return min(supportingWeight*winnerShare*ConfidenceScorePerTrustUnit, 1)
}

func votingWeight(instance database.Instance) float64 {
	if instance.Status == database.InstanceStatusApproved {
		return instance.TrustScore * instance.DynamicTrustScore * ApprovedVotingWeightFactor
	}
	return instance.TrustScore * instance.DynamicTrustScore
}

// recalculateDynamicTrustScores starts every instance at 1, so an instance recovers once it stops losing.
func recalculateDynamicTrustScores(tx *gorm.DB, lostVotingsPerInstance map[uuid.UUID]int) error {
	dynamicTrustScores := make(map[uuid.UUID]float64, len(lostVotingsPerInstance))
	for instanceID, lostVotings := range lostVotingsPerInstance {
		dynamicTrustScores[instanceID] = max(1-TrustScoreDecreasePerLostVoting*float64(lostVotings), 0)
	}
	return database.ReplaceDynamicTrustScores(tx, dynamicTrustScores)
}
