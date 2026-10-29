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

package instances

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/labstack/echo/v4"
)

type InstanceController struct {
	instanceService *InstanceService
}

func NewInstanceController(instanceService *InstanceService) *InstanceController {
	return &InstanceController{
		instanceService: instanceService,
	}
}

// the fingerprint is not part of the request, the server derives it from the public key
type registerRequest struct {
	PublicKey string `json:"publicKey"`
}

// Register handles POST /instances/register
func (controller *InstanceController) Register(ctx echo.Context) error {
	var request registerRequest
	if err := ctx.Bind(&request); err != nil {
		return echo.NewHTTPError(http.StatusBadRequest, "invalid request body").WithInternal(err)
	}

	instance, created, err := controller.instanceService.Register(request.PublicKey)
	if errors.Is(err, fmt.Errorf("instance is blocked")) {
		return echo.NewHTTPError(http.StatusForbidden, "instance is blocked")
	}
	if err != nil {
		// the reason is only logged, so that no internal details are returned to the client
		slog.Error("could not register instance", "err", err)
		return echo.NewHTTPError(http.StatusInternalServerError, "internal server error")
	}

	if !created {
		return ctx.NoContent(http.StatusOK)
	}
	slog.Info("registered new instance", "fingerprint", instance.Fingerprint)
	return ctx.NoContent(http.StatusCreated)
}
