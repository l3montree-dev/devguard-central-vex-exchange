package models

import (
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/constants"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/utils"
	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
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

// VEXStatement is a statement an instance submitted. It is either a path pattern statement or a CEL statement.
type VEXStatement struct {
	ID         uuid.UUID `gorm:"type:uuid;primaryKey"`
	InstanceID uuid.UUID `gorm:"not null;index"`
	Instance   Instance  `gorm:"foreignKey:InstanceID;constraint:OnUpdate:CASCADE,OnDelete:CASCADE"`

	// statements with the same signature are votes on the same candidate
	Signature string `gorm:"type:text;not null"`

	PathPatternStatement *schemas.PathPatternVEXStatement `gorm:"type:jsonb;serializer:json"`
	CELStatement         *schemas.CELVEXStatement         `gorm:"type:jsonb;serializer:json"`

	UpdatedAt time.Time
}

// Signature identifies the candidate a statement votes on: the vulnerability and path pattern of a path pattern
// statement, or the normalized expression of a CEL statement. The CEL expression has to be normalized already.
func Signature(pathPatternStatement *schemas.PathPatternVEXStatement, celStatement *schemas.CELVEXStatement) string {
	if pathPatternStatement != nil {
		elements := make([]string, len(pathPatternStatement.PathPattern))
		for i, element := range pathPatternStatement.PathPattern {
			elements[i] = string(element)
		}
		return utils.HashToUUID(fmt.Sprintf("path_pattern/%s/%s", pathPatternStatement.Vulnerability.Name, strings.Join(elements, ","))).String()
	}
	return utils.HashToUUID("cel/" + celStatement.CELExpression).String()
}

func (statement VEXStatement) Status() schemas.Status {
	if statement.PathPatternStatement != nil {
		return statement.PathPatternStatement.Status
	}
	return statement.CELStatement.Status
}

func (statement *VEXStatement) BeforeCreate(tx *gorm.DB) error {
	statement.Signature = Signature(statement.PathPatternStatement, statement.CELStatement)
	statement.ID = utils.HashToUUID(fmt.Sprintf("%s/%s", statement.InstanceID, statement.Signature))
	return nil
}

// VEXRecommendation is the result of the voting on one candidate.
type VEXRecommendation struct {
	ID uuid.UUID `gorm:"type:uuid;primaryKey"`

	Recommendation schemas.VEXRecommendation `gorm:"type:jsonb;serializer:json;not null"`

	UpdatedAt time.Time
}

func (recommendation *VEXRecommendation) BeforeCreate(tx *gorm.DB) error {
	recommendation.ID = utils.HashToUUID(Signature(recommendation.Recommendation.PathPatternStatement, recommendation.Recommendation.CELStatement))
	return nil
}
