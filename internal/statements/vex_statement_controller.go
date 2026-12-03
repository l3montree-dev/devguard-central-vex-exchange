package statements

import (
	"log/slog"
	"net/http"

	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/middlewares"
	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
	"github.com/labstack/echo/v4"
)

type VEXStatementController struct {
	vexStatementService *VEXStatementService
}

func NewVEXStatementController(vexStatementService *VEXStatementService) *VEXStatementController {
	return &VEXStatementController{
		vexStatementService: vexStatementService,
	}
}

func (controller *VEXStatementController) Submit(ctx echo.Context) error {
	instance := middlewares.GetInstance(ctx)

	var submission schemas.VEXSubmission
	if err := ctx.Bind(&submission); err != nil {
		return echo.NewHTTPError(http.StatusBadRequest, "invalid request body").WithInternal(err)
	}

	accepted, err := controller.vexStatementService.HandleAndReplace(instance.ID, submission)
	if err != nil {
		slog.Error("could not store submitted vex statements", "fingerprint", instance.Fingerprint, "err", err)
		return echo.NewHTTPError(http.StatusInternalServerError, "internal server error")
	}

	slog.Info("stored submitted vex statements", "fingerprint", instance.Fingerprint, "submitted", len(submission.PathPatternStatements)+len(submission.CELStatements), "accepted", len(accepted))
	return ctx.NoContent(http.StatusNoContent)
}
