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
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database/models"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database/repositories"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/testutils"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/utils"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// --- Test helpers ---

// echoBodyHandler returns the request body, so tests can check that the middleware restored it.
func echoBodyHandler(ctx echo.Context) error {
	body, err := io.ReadAll(ctx.Request().Body)
	if err != nil {
		return err
	}
	return ctx.String(http.StatusOK, string(body))
}

// instanceFingerprintHandler returns the fingerprint of the instance the middleware stored in the context.
func instanceFingerprintHandler(ctx echo.Context) error {
	return ctx.String(http.StatusOK, GetInstance(ctx).Fingerprint)
}

func newRequest(body string) *http.Request {
	request := httptest.NewRequest(http.MethodPost, "/test", strings.NewReader(body))
	request.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	return request
}

func serve(e *echo.Echo, request *http.Request) *httptest.ResponseRecorder {
	recorder := httptest.NewRecorder()
	e.ServeHTTP(recorder, request)
	return recorder
}

func registrationBody(publicKey string) string {
	return `{"publicKey":"` + publicKey + `"}`
}

// replaceBody swaps the body after signing, like an attacker modifying the request in transit.
func replaceBody(request *http.Request, body string) {
	request.Body = io.NopCloser(strings.NewReader(body))
	request.ContentLength = int64(len(body))
}

func setupInstanceAuth(t *testing.T) (*echo.Echo, *gorm.DB) {
	t.Helper()
	db, terminate := testutils.InitDatabaseContainer()
	t.Cleanup(terminate)

	instanceRepository := repositories.NewInstanceRepository(db)
	e := echo.New()
	e.POST("/test", instanceFingerprintHandler, InstanceAuthMiddleware(instanceRepository))
	return e, db
}

func createInstance(t *testing.T, db *gorm.DB, publicKey string, blocked bool) models.Instance {
	t.Helper()
	status := models.InstanceStatusPending
	if blocked {
		status = models.InstanceStatusBlocked
	}
	instance := models.Instance{
		Fingerprint: utils.FingerprintOfPublicKey(publicKey),
		PublicKey:   publicKey,
		TrustScore:  0.5,
		Status:      status,
	}
	require.NoError(t, db.Create(&instance).Error)
	return instance
}

// --- RegistrationAuthMiddleware tests ---

func TestRegistrationAuthMiddleware_AcceptsRequestSignedWithOwnKey(t *testing.T) {
	e := echo.New()
	e.POST("/test", echoBodyHandler, RegistrationAuthMiddleware())
	privateKey, publicKey := testutils.GenerateKey(t)
	body := registrationBody(publicKey)

	request := newRequest(body)
	testutils.SignRequest(t, privateKey, publicKey, request)
	response := serve(e, request)

	require.Equal(t, http.StatusOK, response.Code)
	assert.Equal(t, body, response.Body.String(), "the body must be restored for the handler")
}

func TestSecurity_RegistrationAuthMiddleware_RejectsInvalidRequests(t *testing.T) {
	e := echo.New()
	e.POST("/test", echoBodyHandler, RegistrationAuthMiddleware())
	privateKey, publicKey := testutils.GenerateKey(t)
	otherPrivateKey, otherPublicKey := testutils.GenerateKey(t)

	t.Run("unsigned request", func(t *testing.T) {
		response := serve(e, newRequest(registrationBody(publicKey)))
		assert.Equal(t, http.StatusUnauthorized, response.Code)
	})

	t.Run("signed with the key of someone else", func(t *testing.T) {
		// the attacker registers the public key of the victim, but can only sign with his own key
		request := newRequest(registrationBody(publicKey))
		testutils.SignRequest(t, otherPrivateKey, otherPublicKey, request)
		assert.Equal(t, http.StatusUnauthorized, serve(e, request).Code)
	})

	t.Run("body modified after signing", func(t *testing.T) {
		request := newRequest(registrationBody(publicKey))
		testutils.SignRequest(t, privateKey, publicKey, request)
		// same public key, so the signature still belongs to it, but the digest does not match anymore
		replaceBody(request, registrationBody(publicKey)+" ")
		assert.Equal(t, http.StatusUnauthorized, serve(e, request).Code)
	})

	t.Run("invalid json", func(t *testing.T) {
		request := newRequest("not json")
		testutils.SignRequest(t, privateKey, publicKey, request)
		assert.Equal(t, http.StatusBadRequest, serve(e, request).Code)
	})

	t.Run("invalid public key", func(t *testing.T) {
		request := newRequest(registrationBody("not a key"))
		testutils.SignRequest(t, privateKey, publicKey, request)
		assert.Equal(t, http.StatusBadRequest, serve(e, request).Code)
	})

	t.Run("missing fingerprint header", func(t *testing.T) {
		request := newRequest(registrationBody(publicKey))
		testutils.SignRequest(t, privateKey, publicKey, request)
		request.Header.Del("X-Fingerprint")
		assert.Equal(t, http.StatusUnauthorized, serve(e, request).Code)
	})

	t.Run("fingerprint does not match the public key", func(t *testing.T) {
		request := newRequest(registrationBody(publicKey))
		testutils.SignRequest(t, privateKey, publicKey, request)
		request.Header.Set("X-Fingerprint", utils.FingerprintOfPublicKey(otherPublicKey))
		assert.Equal(t, http.StatusUnauthorized, serve(e, request).Code)
	})
}

// --- InstanceAuthMiddleware tests ---

func TestInstanceAuthMiddleware_AcceptsRequestOfRegisteredInstance(t *testing.T) {
	e, db := setupInstanceAuth(t)
	privateKey, publicKey := testutils.GenerateKey(t)
	instance := createInstance(t, db, publicKey, false)

	request := newRequest(`{"rules":[]}`)
	testutils.SignRequest(t, privateKey, publicKey, request)
	response := serve(e, request)

	require.Equal(t, http.StatusOK, response.Code)
	assert.Equal(t, instance.Fingerprint, response.Body.String(), "the instance must be stored in the context")
}

func TestSecurity_InstanceAuthMiddleware_RejectsInvalidRequests(t *testing.T) {
	e, db := setupInstanceAuth(t)
	privateKey, publicKey := testutils.GenerateKey(t)
	createInstance(t, db, publicKey, false)

	t.Run("unsigned request", func(t *testing.T) {
		assert.Equal(t, http.StatusUnauthorized, serve(e, newRequest(`{}`)).Code)
	})

	t.Run("missing fingerprint header", func(t *testing.T) {
		request := newRequest(`{}`)
		testutils.SignRequest(t, privateKey, publicKey, request)
		request.Header.Del("X-Fingerprint")
		assert.Equal(t, http.StatusUnauthorized, serve(e, request).Code)
	})

	t.Run("unknown instance", func(t *testing.T) {
		unknownPrivateKey, unknownPublicKey := testutils.GenerateKey(t)
		request := newRequest(`{}`)
		testutils.SignRequest(t, unknownPrivateKey, unknownPublicKey, request)
		assert.Equal(t, http.StatusUnauthorized, serve(e, request).Code)
	})

	t.Run("fingerprint of another instance", func(t *testing.T) {
		// the attacker signs with his own key, but claims to be the registered instance
		attackerPrivateKey, attackerPublicKey := testutils.GenerateKey(t)
		request := newRequest(`{}`)
		testutils.SignRequest(t, attackerPrivateKey, attackerPublicKey, request)
		request.Header.Set("X-Fingerprint", utils.FingerprintOfPublicKey(publicKey))
		assert.Equal(t, http.StatusUnauthorized, serve(e, request).Code)
	})

	t.Run("body modified after signing", func(t *testing.T) {
		request := newRequest(`{"rules":[]}`)
		testutils.SignRequest(t, privateKey, publicKey, request)
		replaceBody(request, `{"rules":["injected"]}`)
		assert.Equal(t, http.StatusUnauthorized, serve(e, request).Code)
	})

	t.Run("method changed after signing", func(t *testing.T) {
		e.PUT("/test", instanceFingerprintHandler, InstanceAuthMiddleware(repositories.NewInstanceRepository(db)))
		request := newRequest(`{}`)
		testutils.SignRequest(t, privateKey, publicKey, request)
		request.Method = http.MethodPut
		assert.Equal(t, http.StatusUnauthorized, serve(e, request).Code)
	})
}

func TestSecurity_InstanceAuthMiddleware_RejectsBlockedInstance(t *testing.T) {
	e, db := setupInstanceAuth(t)
	privateKey, publicKey := testutils.GenerateKey(t)
	createInstance(t, db, publicKey, true)

	request := newRequest(`{}`)
	testutils.SignRequest(t, privateKey, publicKey, request)

	assert.Equal(t, http.StatusForbidden, serve(e, request).Code)
}
