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

package recommendations

import (
	"log/slog"
	"net/http"

	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database/models"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database/repositories"
	"github.com/labstack/echo/v4"
)

type RecommendationController struct {
	recommendationRepository *repositories.RecommendationRepository
}

func NewRecommendationController(recommendationRepository *repositories.RecommendationRepository) *RecommendationController {
	return &RecommendationController{
		recommendationRepository: recommendationRepository,
	}
}

type recommendationDTO struct {
	CVEScope                *string                            `json:"cveScope"`
	CELExpression           string                             `json:"celExpression"`
	ConfidenceScore         float64                            `json:"confidenceScore"`
	Title                   string                             `json:"title"`
	Justification           string                             `json:"justification"`
	EventType               models.VulnEventType               `json:"eventType"`
	MechanicalJustification models.MechanicalJustificationType `json:"mechanicalJustification"`
}

func (controller *RecommendationController) GetAll(ctx echo.Context) error {
	recommendations, err := controller.recommendationRepository.GetAll(nil)
	if err != nil {
		slog.Error("could not load recommendations", "err", err)
		return echo.NewHTTPError(http.StatusInternalServerError, "internal server error")
	}

	response := make([]recommendationDTO, 0, len(recommendations))
	for _, recommendation := range recommendations {
		response = append(response, recommendationDTO{
			CVEScope:                recommendation.CVEScope,
			CELExpression:           recommendation.CELExpression,
			EventType:               recommendation.EventType,
			Title:                   recommendation.Title,
			Justification:           recommendation.Justification,
			MechanicalJustification: recommendation.MechanicalJustification,
			ConfidenceScore:         recommendation.ConfidenceScore,
		})
	}
	return ctx.JSON(http.StatusOK, response)
}
