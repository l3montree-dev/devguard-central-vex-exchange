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
