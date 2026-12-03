package database

import (
	"crypto/sha256"
	"fmt"
	"time"

	"github.com/google/uuid"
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

type Vote struct {
	InstanceID uuid.UUID
	Signature  uuid.UUID
	Status     schemas.Status
}

type Voter interface {
	Vote() Vote
}

type CrowdsourcedPathPatternStatement struct {
	ID         uuid.UUID `gorm:"type:uuid;primaryKey"`
	InstanceID uuid.UUID `gorm:"not null;index"`
	Instance   Instance  `gorm:"foreignKey:InstanceID;constraint:OnUpdate:CASCADE,OnDelete:CASCADE"`
	// statements with the same signature vote on the same candidate
	Signature uuid.UUID `gorm:"type:uuid;not null;index"`

	schemas.PathPatternVEXStatement

	UpdatedAt time.Time
}

// the statement has to be normalized, so equivalent statements get the same signature
func NewCrowdsourcedPathPatternStatement(instanceID uuid.UUID, statement schemas.PathPatternVEXStatement) CrowdsourcedPathPatternStatement {
	signature := PathPatternSignature(statement)
	return CrowdsourcedPathPatternStatement{
		ID:                      hashToUUID(fmt.Sprintf("%s/%s", instanceID, signature)),
		InstanceID:              instanceID,
		Signature:               signature,
		PathPatternVEXStatement: statement,
	}
}

func PathPatternSignature(statement schemas.PathPatternVEXStatement) uuid.UUID {
	pathPattern, _ := statement.PathPattern.Value()
	return hashToUUID(fmt.Sprintf("path_pattern/%s/%s", statement.Vulnerability, pathPattern))
}

func (statement CrowdsourcedPathPatternStatement) Vote() Vote {
	return Vote{InstanceID: statement.InstanceID, Signature: statement.Signature, Status: statement.Status}
}

type CrowdsourcedCELStatement struct {
	ID         uuid.UUID `gorm:"type:uuid;primaryKey"`
	InstanceID uuid.UUID `gorm:"not null;index"`
	Instance   Instance  `gorm:"foreignKey:InstanceID;constraint:OnUpdate:CASCADE,OnDelete:CASCADE"`
	// statements with the same signature vote on the same candidate
	Signature uuid.UUID `gorm:"type:uuid;not null;index"`

	schemas.CELVEXStatement

	UpdatedAt time.Time
}

// the statement has to be normalized, so equivalent statements get the same signature
func NewCrowdsourcedCELStatement(instanceID uuid.UUID, statement schemas.CELVEXStatement) CrowdsourcedCELStatement {
	signature := CELSignature(statement)
	return CrowdsourcedCELStatement{
		ID:              hashToUUID(fmt.Sprintf("%s/%s", instanceID, signature)),
		InstanceID:      instanceID,
		Signature:       signature,
		CELVEXStatement: statement,
	}
}

func CELSignature(statement schemas.CELVEXStatement) uuid.UUID {
	return hashToUUID("cel/" + statement.CELExpression)
}

func (statement CrowdsourcedCELStatement) Vote() Vote {
	return Vote{InstanceID: statement.InstanceID, Signature: statement.Signature, Status: statement.Status}
}

type PathPatternRecommendation struct {
	Signature uuid.UUID `gorm:"type:uuid;primaryKey"`
	PurlIndex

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

func hashToUUID(s string) uuid.UUID {
	hash := sha256.Sum256([]byte(s))
	id, err := uuid.FromBytes(hash[:16])
	if err != nil {
		panic(fmt.Sprintf("failed to create UUID from hash bytes: %v", err))
	}
	return id
}

type DatasetPathPatternStatement struct {
	ID        uuid.UUID `gorm:"type:uuid;primaryKey"`
	Signature uuid.UUID `gorm:"type:uuid;not null"`
	PurlIndex

	schemas.PathPatternVEXStatement

	UpdatedAt time.Time
}

// the last purl of a path pattern, split so statements and recommendations can be looked up by purl or ecosystem
type PurlIndex struct {
	Ecosystem          string `gorm:"type:text;index"`
	PurlWithoutVersion string `gorm:"type:text;index"`
	Version            string `gorm:"type:text"`
}

func NewPurlIndex(pathPattern schemas.PathPattern) (PurlIndex, bool) {
	for i := len(pathPattern) - 1; i >= 0; i-- {
		if ecosystem, purlWithoutVersion, version, ok := pathPattern[i].Split(); ok {
			return PurlIndex{Ecosystem: ecosystem, PurlWithoutVersion: purlWithoutVersion, Version: version}, true
		}
	}
	return PurlIndex{}, false
}

// the statement has to be normalized and have its dataset set. A pattern without purl could never be looked up.
func NewDatasetPathPatternStatement(statement schemas.PathPatternVEXStatement) (DatasetPathPatternStatement, bool) {
	purlIndex, ok := NewPurlIndex(statement.PathPattern)
	if !ok {
		return DatasetPathPatternStatement{}, false
	}
	signature := PathPatternSignature(statement)
	return DatasetPathPatternStatement{
		ID:                      hashToUUID(fmt.Sprintf("%s/%s", *statement.Dataset, signature)),
		Signature:               signature,
		PurlIndex:               purlIndex,
		PathPatternVEXStatement: statement,
	}, true
}

func (CrowdsourcedPathPatternStatement) TableName() string {
	return "crowdsourced_path_pattern_vex_statements"
}

func (CrowdsourcedCELStatement) TableName() string { return "crowdsourced_cel_vex_statements" }

func (DatasetPathPatternStatement) TableName() string { return "dataset_path_pattern_vex_statements" }

func (PathPatternRecommendation) TableName() string { return "path_pattern_vex_recommendations" }

func (CELRecommendation) TableName() string { return "cel_vex_recommendations" }
