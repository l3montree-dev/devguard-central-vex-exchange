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

package middlewares

import (
	"bytes"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database/models"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database/repositories"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/utils"
	"github.com/labstack/echo/v4"
	"github.com/yaronf/httpsign"
	"gorm.io/gorm"
)

func InstanceAuthMiddleware(instanceRepository *repositories.InstanceRepository) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(ctx echo.Context) error {
			fingerprint := ctx.Request().Header.Get("X-Fingerprint")
			if fingerprint == "" {
				return echo.NewHTTPError(http.StatusUnauthorized, "missing X-Fingerprint header")
			}

			instance, err := instanceRepository.GetByFingerprint(nil, fingerprint)
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return echo.NewHTTPError(http.StatusUnauthorized, "unknown instance")
			}
			if err != nil {
				return err
			}
			if instance.Status == models.InstanceStatusBlocked {
				return echo.NewHTTPError(http.StatusForbidden, "instance is blocked")
			}

			publicKey, err := utils.ParsePublicKey(instance.PublicKey)
			if err != nil {
				return err
			}
			if err := verifyRequest(publicKey, ctx.Request()); err != nil {
				return echo.NewHTTPError(http.StatusUnauthorized, "invalid signature").WithInternal(err)
			}

			ctx.Set("instance", instance)
			return next(ctx)
		}
	}
}

func RegistrationAuthMiddleware() echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(ctx echo.Context) error {
			body, err := io.ReadAll(ctx.Request().Body)
			if err != nil {
				return echo.NewHTTPError(http.StatusBadRequest, "invalid request body").WithInternal(err)
			}
			// restore the body for the handler
			ctx.Request().Body = io.NopCloser(bytes.NewReader(body))

			var request struct {
				PublicKey string `json:"publicKey"`
			}
			if err := json.Unmarshal(body, &request); err != nil {
				return echo.NewHTTPError(http.StatusBadRequest, "invalid request body").WithInternal(err)
			}
			publicKey, err := utils.ParsePublicKey(request.PublicKey)
			if err != nil {
				return echo.NewHTTPError(http.StatusBadRequest, "invalid public key").WithInternal(err)
			}

			// the server derives the fingerprint itself, the header only has to match it,
			// so that the instance sends the same fingerprint with all later requests
			fingerprint := ctx.Request().Header.Get("X-Fingerprint")
			if fingerprint == "" {
				return echo.NewHTTPError(http.StatusUnauthorized, "missing X-Fingerprint header")
			}
			if fingerprint != utils.FingerprintOfPublicKey(request.PublicKey) {
				return echo.NewHTTPError(http.StatusUnauthorized, "fingerprint does not match the public key")
			}

			if err := verifyRequest(publicKey, ctx.Request()); err != nil {
				return echo.NewHTTPError(http.StatusUnauthorized, "invalid signature").WithInternal(err)
			}
			return next(ctx)
		}
	}
}

func verifyRequest(publicKey *ecdsa.PublicKey, req *http.Request) error {
	verifier, err := httpsign.NewP256Verifier(*publicKey, nil, httpsign.Headers("@method", "content-digest"))
	if err != nil {
		return fmt.Errorf("could not create verifier: %w", err)
	}
	if err := httpsign.VerifyRequest("sig77", *verifier, req); err != nil {
		return fmt.Errorf("could not verify request: %w", err)
	}

	digest := req.Header.Values("Content-Digest")
	if len(digest) == 0 {
		return fmt.Errorf("missing Content-Digest header")
	}
	if err := httpsign.ValidateContentDigestHeader(digest, &req.Body, []string{httpsign.DigestSha256}); err != nil {
		return fmt.Errorf("content digest does not match request body: %w", err)
	}
	return nil
}

func GetInstance(ctx echo.Context) models.Instance {
	return ctx.Get("instance").(models.Instance)
}
