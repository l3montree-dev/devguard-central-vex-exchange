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

// statements with the same signature are the same statement, they vote on the same candidate
func Signature(statement schemas.VEXStatement) uuid.UUID {
	if statement.IsPathPattern() {
		pathPattern, _ := statement.PathPattern.Value()
		return hashToUUID(fmt.Sprintf("path_pattern/%s/%s", *statement.Vulnerability, pathPattern))
	}
	return hashToUUID("cel/" + *statement.CELExpression)
}

type CrowdsourcedStatement struct {
	ID         uuid.UUID `gorm:"type:uuid;primaryKey"`
	InstanceID uuid.UUID `gorm:"not null;index"`
	Instance   Instance  `gorm:"foreignKey:InstanceID;constraint:OnUpdate:CASCADE,OnDelete:CASCADE"`
	Signature  uuid.UUID `gorm:"type:uuid;not null;index"`

	schemas.VEXStatement

	UpdatedAt time.Time
}

// the statement has to be normalized, so equivalent statements get the same signature
func NewCrowdsourcedStatement(instanceID uuid.UUID, statement schemas.VEXStatement) CrowdsourcedStatement {
	signature := Signature(statement)
	return CrowdsourcedStatement{
		ID:           hashToUUID(fmt.Sprintf("%s/%s", instanceID, signature)),
		InstanceID:   instanceID,
		Signature:    signature,
		VEXStatement: statement,
	}
}

func (statement CrowdsourcedStatement) Vote() Vote {
	return Vote{InstanceID: statement.InstanceID, Signature: statement.Signature, Status: statement.Status}
}

func hashToUUID(s string) uuid.UUID {
	hash := sha256.Sum256([]byte(s))
	id, err := uuid.FromBytes(hash[:16])
	if err != nil {
		panic(fmt.Sprintf("failed to create UUID from hash bytes: %v", err))
	}
	return id
}

// A path pattern is looked up by its last purl. The dataset column comes from the statement.
type DatasetStatement struct {
	ID uuid.UUID `gorm:"type:uuid;primaryKey"`
	schemas.PurlIndex

	schemas.VEXStatement

	UpdatedAt time.Time
}

// the statement has to be normalized and have its dataset set. A path pattern without purl could never be looked up.
func NewDatasetStatement(statement schemas.VEXStatement) (DatasetStatement, bool) {
	var purlIndex schemas.PurlIndex
	if statement.IsPathPattern() {
		var ok bool
		if purlIndex, ok = schemas.NewPurlIndex(statement.PathPattern); !ok {
			return DatasetStatement{}, false
		}
	}
	return DatasetStatement{
		ID:           hashToUUID(fmt.Sprintf("%s/%s", *statement.Dataset, Signature(statement))),
		PurlIndex:    purlIndex,
		VEXStatement: statement,
	}, true
}

func (CrowdsourcedStatement) TableName() string { return "crowdsourced_vex_statements" }

func (DatasetStatement) TableName() string { return "dataset_vex_statements" }
