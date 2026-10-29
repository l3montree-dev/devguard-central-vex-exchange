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

	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/middlewares"
	"github.com/l3montree-dev/devguard/dtos"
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

func (controller *VEXRuleController) Submit(ctx echo.Context) error {
	instance := middlewares.GetInstance(ctx)

	// the request format is shared with DevGuard
	var request dtos.VEXExchangeSubmitRequest
	if err := ctx.Bind(&request); err != nil {
		return echo.NewHTTPError(http.StatusBadRequest, "invalid request body").WithInternal(err)
	}

	accepted, err := controller.vexRuleService.HandleAndReplace(instance.ID, request.Rules)
	if err != nil {
		slog.Error("could not store submitted vex rules", "fingerprint", instance.Fingerprint, "err", err)
		return echo.NewHTTPError(http.StatusInternalServerError, "internal server error")
	}

	slog.Info("stored submitted vex rules", "fingerprint", instance.Fingerprint, "submitted", len(request.Rules), "accepted", len(accepted))
	return ctx.NoContent(http.StatusNoContent)
}
