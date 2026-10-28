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

package vexRule

import (
	"log/slog"
	"net/http"

	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database/models"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/middlewares"
	"github.com/labstack/echo/v4"
)

type VEXRuleController struct {
	vexRuleService *VEXRuleService
}

func NewVEXRuleController(vexRuleService *VEXRuleService) *VEXRuleController {
	return &VEXRuleController{
		vexRuleService: vexRuleService,
	}
}

type vexRuleDTO struct {
	CVEScope                *string                            `json:"cveScope"`
	CELExpression           string                             `json:"celExpression"`
	Title                   string                             `json:"title"`
	Justification           string                             `json:"justification"`
	EventType               models.VulnEventType               `json:"eventType"`
	MechanicalJustification models.MechanicalJustificationType `json:"mechanicalJustification"`
}

type submitRequest struct {
	Rules []vexRuleDTO `json:"rules"`
}

func (controller *VEXRuleController) Submit(ctx echo.Context) error {
	instance := middlewares.GetInstance(ctx)

	var request submitRequest
	if err := ctx.Bind(&request); err != nil {
		return echo.NewHTTPError(http.StatusBadRequest, "invalid request body").WithInternal(err)
	}

	vexRules := make([]models.VEXRule, 0, len(request.Rules))
	for _, rule := range request.Rules {
		vexRules = append(vexRules, models.VEXRule{
			CVEScope:                rule.CVEScope,
			CELExpression:           rule.CELExpression,
			EventType:               rule.EventType,
			Title:                   rule.Title,
			Justification:           rule.Justification,
			MechanicalJustification: rule.MechanicalJustification,
		})
	}

	accepted, err := controller.vexRuleService.HandleAndReplace(instance.ID, vexRules)
	if err != nil {
		slog.Error("could not store submitted vex rules", "fingerprint", instance.Fingerprint, "err", err)
		return echo.NewHTTPError(http.StatusInternalServerError, "internal server error")
	}

	slog.Info("stored submitted vex rules", "fingerprint", instance.Fingerprint, "submitted", len(vexRules), "accepted", len(accepted))
	return ctx.NoContent(http.StatusNoContent)
}
