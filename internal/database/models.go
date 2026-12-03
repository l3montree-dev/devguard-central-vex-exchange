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

// CrowdsourcedPathPatternStatement is a path pattern statement an instance submitted.
type CrowdsourcedPathPatternStatement struct {
	ID         uuid.UUID `gorm:"type:uuid;primaryKey"`
	InstanceID uuid.UUID `gorm:"not null;index"`
	Instance   Instance  `gorm:"foreignKey:InstanceID;constraint:OnUpdate:CASCADE,OnDelete:CASCADE"`
	// statements with the same signature vote on the same candidate
	Signature uuid.UUID `gorm:"type:uuid;not null;index"`

	schemas.PathPatternVEXStatement

	UpdatedAt time.Time
}

// NewCrowdsourcedPathPatternStatement expects a normalized statement, so that equivalent statements get the same signature.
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

// CrowdsourcedCELStatement is a CEL statement an instance submitted.
type CrowdsourcedCELStatement struct {
	ID         uuid.UUID `gorm:"type:uuid;primaryKey"`
	InstanceID uuid.UUID `gorm:"not null;index"`
	Instance   Instance  `gorm:"foreignKey:InstanceID;constraint:OnUpdate:CASCADE,OnDelete:CASCADE"`
	// statements with the same signature vote on the same candidate
	Signature uuid.UUID `gorm:"type:uuid;not null;index"`

	schemas.CELVEXStatement

	UpdatedAt time.Time
}

// NewCrowdsourcedCELStatement expects a normalized statement, so that equivalent statements get the same signature.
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

// hashToUUID derives a stable ID from the first 16 bytes of the SHA-256 hash.
func hashToUUID(s string) uuid.UUID {
	hash := sha256.Sum256([]byte(s))
	id, err := uuid.FromBytes(hash[:16])
	if err != nil {
		panic(fmt.Sprintf("failed to create UUID from hash bytes: %v", err))
	}
	return id
}

// DatasetPathPatternStatement is a path pattern statement of an upstream dataset. Its indexed purl, the last purl of the path
// pattern, is split into columns, so instances can look the statements up by the purls they know.
type DatasetPathPatternStatement struct {
	ID        uuid.UUID `gorm:"type:uuid;primaryKey"`
	Signature uuid.UUID `gorm:"type:uuid;not null"`

	Ecosystem          string `gorm:"type:text;not null"`
	PurlWithoutVersion string `gorm:"type:text;not null;index"`
	Version            string `gorm:"type:text;not null"`

	schemas.PathPatternVEXStatement

	UpdatedAt time.Time
}

// NewDatasetPathPatternStatement expects a normalized statement with its dataset set. It returns false for a path pattern
// without a purl, nothing could look such a statement up.
func NewDatasetPathPatternStatement(statement schemas.PathPatternVEXStatement) (DatasetPathPatternStatement, bool) {
	for i := len(statement.PathPattern) - 1; i >= 0; i-- {
		ecosystem, purlWithoutVersion, version, ok := statement.PathPattern[i].Split()
		if !ok {
			continue
		}
		signature := PathPatternSignature(statement)
		return DatasetPathPatternStatement{
			ID:                      hashToUUID(fmt.Sprintf("%s/%s", *statement.Dataset, signature)),
			Signature:               signature,
			Ecosystem:               ecosystem,
			PurlWithoutVersion:      purlWithoutVersion,
			Version:                 version,
			PathPatternVEXStatement: statement,
		}, true
	}
	return DatasetPathPatternStatement{}, false
}

func (CrowdsourcedPathPatternStatement) TableName() string {
	return "crowdsourced_path_pattern_vex_statements"
}

func (CrowdsourcedCELStatement) TableName() string { return "crowdsourced_cel_vex_statements" }

func (DatasetPathPatternStatement) TableName() string { return "dataset_path_pattern_vex_statements" }

func (PathPatternRecommendation) TableName() string { return "path_pattern_vex_recommendations" }

func (CELRecommendation) TableName() string { return "cel_vex_recommendations" }
