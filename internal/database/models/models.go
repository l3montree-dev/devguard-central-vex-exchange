package models

import (
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/constants"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/utils"
	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
)

type InstanceStatus string

const (
	InstanceStatusPending  InstanceStatus = "pending"
	InstanceStatusApproved InstanceStatus = "approved"
	InstanceStatusBlocked  InstanceStatus = "blocked"
)

type Instance struct {
	ID                uuid.UUID `gorm:"primarykey;type:uuid;default:gen_random_uuid()"`
	CreatedAt         time.Time
	UpdatedAt         time.Time
	Fingerprint       string         `gorm:"uniqueIndex;not null"`
	PublicKey         string         `gorm:"not null"`
	Status            InstanceStatus `gorm:"type:text;not null;default:'pending'"`
	TrustScore        float64        `gorm:"not null;default:0.01"`
	DynamicTrustScore float64        `gorm:"not null;default:1"`
}

func (instance Instance) VotingWeight() float64 {
	if instance.Status == InstanceStatusApproved {
		return instance.TrustScore * instance.DynamicTrustScore * constants.ApprovedVotingWeightFactor
	}
	return instance.TrustScore * instance.DynamicTrustScore
}

// Vote is what the voting needs of a statement, independent of its kind.
type Vote struct {
	InstanceID uuid.UUID
	Signature  uuid.UUID
	Status     schemas.Status
}

// Voter is implemented by every kind of statement, so the voting does not depend on the kind.
type Voter interface {
	Vote() Vote
}

// PathPatternStatement is a path pattern statement an instance submitted.
type PathPatternStatement struct {
	ID         uuid.UUID `gorm:"type:uuid;primaryKey"`
	InstanceID uuid.UUID `gorm:"not null;index"`
	Instance   Instance  `gorm:"foreignKey:InstanceID;constraint:OnUpdate:CASCADE,OnDelete:CASCADE"`
	// statements with the same signature vote on the same candidate
	Signature uuid.UUID `gorm:"type:uuid;not null;index"`

	schemas.PathPatternVEXStatement

	UpdatedAt time.Time
}

// NewPathPatternStatement expects a normalized statement, so that equivalent statements get the same signature.
func NewPathPatternStatement(instanceID uuid.UUID, statement schemas.PathPatternVEXStatement) PathPatternStatement {
	signature := PathPatternSignature(statement)
	return PathPatternStatement{
		ID:                      utils.HashToUUID(fmt.Sprintf("%s/%s", instanceID, signature)),
		InstanceID:              instanceID,
		Signature:               signature,
		PathPatternVEXStatement: statement,
	}
}

func PathPatternSignature(statement schemas.PathPatternVEXStatement) uuid.UUID {
	pathPattern, _ := statement.PathPattern.Value()
	return utils.HashToUUID(fmt.Sprintf("path_pattern/%s/%s", statement.Vulnerability, pathPattern))
}

func (statement PathPatternStatement) Vote() Vote {
	return Vote{InstanceID: statement.InstanceID, Signature: statement.Signature, Status: statement.Status}
}

// CELStatement is a CEL statement an instance submitted.
type CELStatement struct {
	ID         uuid.UUID `gorm:"type:uuid;primaryKey"`
	InstanceID uuid.UUID `gorm:"not null;index"`
	Instance   Instance  `gorm:"foreignKey:InstanceID;constraint:OnUpdate:CASCADE,OnDelete:CASCADE"`
	// statements with the same signature vote on the same candidate
	Signature uuid.UUID `gorm:"type:uuid;not null;index"`

	schemas.CELVEXStatement

	UpdatedAt time.Time
}

// NewCELStatement expects a normalized statement, so that equivalent statements get the same signature.
func NewCELStatement(instanceID uuid.UUID, statement schemas.CELVEXStatement) CELStatement {
	signature := CELSignature(statement)
	return CELStatement{
		ID:              utils.HashToUUID(fmt.Sprintf("%s/%s", instanceID, signature)),
		InstanceID:      instanceID,
		Signature:       signature,
		CELVEXStatement: statement,
	}
}

func CELSignature(statement schemas.CELVEXStatement) uuid.UUID {
	return utils.HashToUUID("cel/" + statement.CELExpression)
}

func (statement CELStatement) Vote() Vote {
	return Vote{InstanceID: statement.InstanceID, Signature: statement.Signature, Status: statement.Status}
}

// PathPatternRecommendation is the path pattern statement that won the voting on a candidate.
type PathPatternRecommendation struct {
	Signature uuid.UUID `gorm:"type:uuid;primaryKey"`

	schemas.PathPatternVEXStatement

	ConfidenceScore float64 `gorm:"not null"`
	UpdatedAt       time.Time
}

func (recommendation PathPatternRecommendation) ToSchema() schemas.VEXRecommendation {
	return schemas.VEXRecommendation{
		PathPatternStatement: &recommendation.PathPatternVEXStatement,
		ConfidenceScore:      recommendation.ConfidenceScore,
	}
}

// CELRecommendation is the CEL statement that won the voting on a candidate.
type CELRecommendation struct {
	Signature uuid.UUID `gorm:"type:uuid;primaryKey"`

	schemas.CELVEXStatement

	ConfidenceScore float64 `gorm:"not null"`
	UpdatedAt       time.Time
}

func (recommendation CELRecommendation) ToSchema() schemas.VEXRecommendation {
	return schemas.VEXRecommendation{
		CELStatement:    &recommendation.CELVEXStatement,
		ConfidenceScore: recommendation.ConfidenceScore,
	}
}
