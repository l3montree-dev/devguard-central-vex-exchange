package recommendations

import (
	"time"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/constants"

	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database/models"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database/repositories"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/instances"
	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
	"gorm.io/gorm"
)

type RecommendationService struct {
	recommendationRepository *repositories.RecommendationRepository
	vexStatementRepository   *repositories.VEXStatementRepository
	instanceRepository       *repositories.InstanceRepository
	instanceService          *instances.InstanceService
}

func NewRecommendationService(recommendationRepository *repositories.RecommendationRepository, vexStatementRepository *repositories.VEXStatementRepository, instanceRepository *repositories.InstanceRepository, instanceService *instances.InstanceService) *RecommendationService {
	return &RecommendationService{
		recommendationRepository: recommendationRepository,
		vexStatementRepository:   vexStatementRepository,
		instanceRepository:       instanceRepository,
		instanceService:          instanceService,
	}
}

func (service *RecommendationService) UpdateRecommendations() error {
	return service.recommendationRepository.GetDB(nil).Transaction(func(tx *gorm.DB) error {
		pathPatternStatements, err := service.vexStatementRepository.GetAllPathPatternStatements(tx)
		if err != nil {
			return err
		}
		celStatements, err := service.vexStatementRepository.GetAllCELStatements(tx)
		if err != nil {
			return err
		}

		instances, err := service.instanceRepository.GetAll(tx)
		if err != nil {
			return err
		}

		eligibleInstances := filterEligibleInstances(instances, time.Now())

		// number of lost votings per instance ID
		lostVotingsPerInstance := make(map[uuid.UUID]int)
		pathPatternRecommendations := voteOnCandidates(pathPatternStatements, eligibleInstances, lostVotingsPerInstance, func(winningVote models.PathPatternStatement, confidenceScore float64) models.PathPatternRecommendation {
			return models.PathPatternRecommendation{
				Signature:               winningVote.Signature,
				PathPatternVEXStatement: winningVote.PathPatternVEXStatement,
				ConfidenceScore:         confidenceScore,
			}
		})
		celRecommendations := voteOnCandidates(celStatements, eligibleInstances, lostVotingsPerInstance, func(winningVote models.CELStatement, confidenceScore float64) models.CELRecommendation {
			return models.CELRecommendation{
				Signature:       winningVote.Signature,
				CELVEXStatement: winningVote.CELVEXStatement,
				ConfidenceScore: confidenceScore,
			}
		})

		// Replace all recommendations in the database with the newly calculated ones
		if err := service.recommendationRepository.ReplaceAll(tx, pathPatternRecommendations, celRecommendations); err != nil {
			return err
		}

		return service.instanceService.RecalculateDynamicTrustScores(tx, lostVotingsPerInstance)
	})
}

// voteOnCandidates groups the statements by the candidate they vote on and turns the winning vote of every
// candidate into a recommendation. The lost votings are added to lostVotingsPerInstance.
func voteOnCandidates[Statement models.Voter, Recommendation any](statements []Statement, eligibleInstances map[uuid.UUID]models.Instance, lostVotingsPerInstance map[uuid.UUID]int, recommend func(winningVote Statement, confidenceScore float64) Recommendation) []Recommendation {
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

func filterEligibleInstances(instances []models.Instance, now time.Time) map[uuid.UUID]models.Instance {
	eligible := make(map[uuid.UUID]models.Instance)
	for _, instance := range instances {
		if instance.Status == models.InstanceStatusBlocked || now.Sub(instance.CreatedAt) < constants.MinimumInstanceAge {
			continue
		}
		eligible[instance.ID] = instance
	}
	return eligible
}

func vote[Statement models.Voter](statementGroup []Statement, eligibleInstances map[uuid.UUID]models.Instance) (Statement, float64, []uuid.UUID, bool) {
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
		weightPerStatus[statement.Vote().Status] += instance.VotingWeight()
		totalWeight += instance.VotingWeight()
		if instance.VotingWeight() > 0 {
			weightedVoters++
		}
	}

	if weightedVoters < constants.MinimumVotersForRecommendation || totalWeight == 0 {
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
	if winnerShare-runnerUpShare < constants.MinimumShareDifferenceForRecommendation {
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
	return min(supportingWeight*winnerShare*constants.ConfidenceScorePerTrustUnit, 1)
}
