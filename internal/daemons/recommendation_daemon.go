package daemons

import (
	"log/slog"
	"time"

	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/constants"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/recommendations"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/statements"
)

func RunRecommendationDaemon(recommendationService *recommendations.RecommendationService, vexStatementService *statements.VEXStatementService) {
	ticker := time.NewTicker(constants.RecommendationDaemonInterval)
	defer ticker.Stop()

	for {
		if err := vexStatementService.DeleteExpired(constants.VEXStatementExpirationDuration); err != nil {
			slog.Error("could not delete expired vex statements", "err", err)
		}

		start := time.Now()
		if err := recommendationService.UpdateRecommendations(); err != nil {
			// the daemon keeps running and tries again in the next interval
			slog.Error("could not update recommendations", "err", err)
		} else {
			slog.Info("updated recommendations", "duration", time.Since(start))
		}
		<-ticker.C
	}
}
