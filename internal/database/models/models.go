package models

import (
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/constants"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/utils"
	"gorm.io/gorm"
)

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

type InstanceStatus string

const (
	InstanceStatusPending  InstanceStatus = "pending"
	InstanceStatusApproved InstanceStatus = "approved"
	InstanceStatusBlocked  InstanceStatus = "blocked"
)

type MechanicalJustificationType string

const (
	ComponentNotPresent                         MechanicalJustificationType = "component_not_present"
	VulnerableCodeNotPresent                    MechanicalJustificationType = "vulnerable_code_not_present"
	VulnerableCodeNotInExecutePath              MechanicalJustificationType = "vulnerable_code_not_in_execute_path"
	VulnerableCodeCannotBeControlledByAdversary MechanicalJustificationType = "vulnerable_code_cannot_be_controlled_by_adversary"
	InlineMitigationsAlreadyExist               MechanicalJustificationType = "inline_mitigations_already_exist"
)

type VulnEventType string

const (
	EventTypeAccepted      VulnEventType = "accepted"
	EventTypeFalsePositive VulnEventType = "falsePositive"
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

type VEXRule struct {
	ID         uuid.UUID `gorm:"type:uuid;primaryKey"`
	InstanceID uuid.UUID `gorm:"not null;index"`
	Instance   Instance  `gorm:"foreignKey:InstanceID;constraint:OnUpdate:CASCADE,OnDelete:CASCADE"`

	VexRuleSignature string `gorm:"type:text;not null"`

	CVEScope      *string `gorm:"type:text"`
	CELExpression string  `gorm:"type:text;not null"`

	Title                   string                      `gorm:"type:text"`
	Justification           string                      `gorm:"type:text"`
	MechanicalJustification MechanicalJustificationType `json:"mechanicalJustification" gorm:"type:text;"`
	EventType               VulnEventType               `json:"eventType" gorm:"type:text;not null;"`

	UpdatedAt time.Time
}

// the CVE scope is not part of the hashes: it is derived from the normalized CEL expression,
// so the expression alone identifies the condition of a rule
func (vexRule *VEXRule) CalculateHash() uuid.UUID {
	return utils.HashToUUID(fmt.Sprintf("%s/%s", vexRule.InstanceID, vexRule.CELExpression))
}

func (vexRule *VEXRule) GenerateSignature() string {
	return utils.HashToUUID(vexRule.CELExpression).String()
}

func (vexRule *VEXRule) BeforeCreate(tx *gorm.DB) error {
	vexRule.ID = vexRule.CalculateHash()
	vexRule.VexRuleSignature = vexRule.GenerateSignature()
	return nil
}

type Recommendation struct {
	ID uuid.UUID `gorm:"type:uuid;primaryKey"`

	CVEScope      *string `gorm:"type:text"`
	CELExpression string  `gorm:"type:text;not null"`

	Title                   string                      `gorm:"type:text"`
	Justification           string                      `gorm:"type:text"`
	MechanicalJustification MechanicalJustificationType `json:"mechanicalJustification" gorm:"type:text;"`
	EventType               VulnEventType               `json:"eventType" gorm:"type:text;not null;"`

	ConfidenceScore float64 `gorm:"not null"`

	UpdatedAt time.Time
}

func (recommendation *Recommendation) CalculateHash() uuid.UUID {
	return utils.HashToUUID(recommendation.CELExpression)
}

func (recommendation *Recommendation) BeforeCreate(tx *gorm.DB) error {
	recommendation.ID = recommendation.CalculateHash()
	return nil
}
