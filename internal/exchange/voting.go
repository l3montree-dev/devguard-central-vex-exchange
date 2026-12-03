package exchange

import (
	"time"

	"github.com/google/uuid"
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

// UpdateRecommendations runs the voting on every candidate and replaces the recommendations and dynamic trust
// scores with the result.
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

		// number of lost votings per instance ID
		lostVotingsPerInstance := make(map[uuid.UUID]int)
		pathPatternRecommendations := voteOnCandidates(pathPatternStatements, eligibleInstances, lostVotingsPerInstance, func(winningVote database.CrowdsourcedPathPatternStatement, confidenceScore float64) database.PathPatternRecommendation {
			return database.PathPatternRecommendation{
				Signature:               winningVote.Signature,
				PathPatternVEXStatement: winningVote.PathPatternVEXStatement,
				ConfidenceScore:         confidenceScore,
			}
		})
		celRecommendations := voteOnCandidates(celStatements, eligibleInstances, lostVotingsPerInstance, func(winningVote database.CrowdsourcedCELStatement, confidenceScore float64) database.CELRecommendation {
			return database.CELRecommendation{
				Signature:       winningVote.Signature,
				CELVEXStatement: winningVote.CELVEXStatement,
				ConfidenceScore: confidenceScore,
			}
		})

		// Replace all recommendations in the database with the newly calculated ones
		if err := database.ReplaceRecommendations(tx, pathPatternRecommendations, celRecommendations); err != nil {
			return err
		}

		return recalculateDynamicTrustScores(tx, lostVotingsPerInstance)
	})
}

// voteOnCandidates groups the statements by the candidate they vote on and turns the winning vote of every
// candidate into a recommendation. The lost votings are added to lostVotingsPerInstance.
func voteOnCandidates[Statement database.Voter, Recommendation any](statements []Statement, eligibleInstances map[uuid.UUID]database.Instance, lostVotingsPerInstance map[uuid.UUID]int, recommend func(winningVote Statement, confidenceScore float64) Recommendation) []Recommendation {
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
		recommendations = append(recommendations, recommend(winningVote, confidenceScore))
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
	// sum up the voting weights per status, counting only eligible instances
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

	// determine the strongest and the second strongest status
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
