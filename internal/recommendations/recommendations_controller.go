package recommendations

import (
	"log/slog"
	"net/http"

	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database/repositories"
	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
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

func (controller *RecommendationController) GetAll(ctx echo.Context) error {
	recommendations, err := controller.recommendationRepository.GetAll(nil)
	if err != nil {
		slog.Error("could not load recommendations", "err", err)
		return echo.NewHTTPError(http.StatusInternalServerError, "internal server error")
	}

	response := make([]schemas.VEXRecommendation, 0, len(recommendations))
	for _, recommendation := range recommendations {
		response = append(response, recommendation.Recommendation)
	}
	return ctx.JSON(http.StatusOK, response)
}
