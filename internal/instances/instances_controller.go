package instances

import (
	"log/slog"
	"net/http"

	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/utils"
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

	if err := controller.instanceService.Register(request.PublicKey); err != nil {
		// the reason is only logged, so that no internal details are returned to the client
		slog.Error("could not register instance", "err", err)
		return echo.NewHTTPError(http.StatusInternalServerError, "internal server error")
	}

	slog.Info("registered instance", "fingerprint", utils.FingerprintOfPublicKey(request.PublicKey))
	return ctx.NoContent(http.StatusCreated)
}
