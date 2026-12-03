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
	pathPatternRecommendations, err := controller.recommendationRepository.GetAllPathPatternRecommendations(nil)
	if err != nil {
		slog.Error("could not load path pattern recommendations", "err", err)
		return echo.NewHTTPError(http.StatusInternalServerError, "internal server error")
	}
	celRecommendations, err := controller.recommendationRepository.GetAllCELRecommendations(nil)
	if err != nil {
		slog.Error("could not load cel recommendations", "err", err)
		return echo.NewHTTPError(http.StatusInternalServerError, "internal server error")
	}

	response := make([]schemas.VEXRecommendation, 0, len(pathPatternRecommendations)+len(celRecommendations))
	for _, recommendation := range pathPatternRecommendations {
		response = append(response, recommendation.ToSchema())
	}
	for _, recommendation := range celRecommendations {
		response = append(response, recommendation.ToSchema())
	}
	return ctx.JSON(http.StatusOK, response)
}
