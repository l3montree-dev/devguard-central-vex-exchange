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
	"crypto/ecdsa"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/constants"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database/models"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database/repositories"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/middlewares"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/testutils"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/utils"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// --- Test helpers ---

// setupRegisterEndpoint registers the route with the same middleware as in main.go.
func setupRegisterEndpoint(t *testing.T) (*echo.Echo, *gorm.DB) {
	t.Helper()
	db, terminate := testutils.InitDatabaseContainer()
	t.Cleanup(terminate)

	instanceRepository := repositories.NewInstanceRepository(db)
	instanceController := NewInstanceController(NewInstanceService(instanceRepository))

	e := echo.New()
	e.POST("/instances/register", instanceController.Register, middlewares.RegistrationAuthMiddleware())
	return e, db
}

func registerBody(publicKey, fingerprint string) string {
	return `{"publicKey":"` + publicKey + `","fingerprint":"` + fingerprint + `"}`
}

// postSignedRegister sends a registration request signed with the given private key.
func postSignedRegister(t *testing.T, e *echo.Echo, privateKey *ecdsa.PrivateKey, publicKey, body string) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(http.MethodPost, "/instances/register", strings.NewReader(body))
	request.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	testutils.SignRequest(t, privateKey, publicKey, request)
	recorder := httptest.NewRecorder()
	e.ServeHTTP(recorder, request)
	return recorder
}

func countInstances(t *testing.T, db *gorm.DB) int64 {
	t.Helper()
	var count int64
	require.NoError(t, db.Model(&models.Instance{}).Count(&count).Error)
	return count
}

// --- Register tests ---

func TestRegister_CreatesUnapprovedInstanceWithInitialTrust(t *testing.T) {
	e, db := setupRegisterEndpoint(t)
	privateKey, publicKey := testutils.GenerateKey(t)
	fingerprint := utils.FingerprintOfPublicKey(publicKey)

	response := postSignedRegister(t, e, privateKey, publicKey, registerBody(publicKey, fingerprint))

	require.Equal(t, http.StatusCreated, response.Code)
	assert.Empty(t, response.Body.String())
	var instance models.Instance
	require.NoError(t, db.Where("fingerprint = ?", fingerprint).First(&instance).Error)
	assert.Equal(t, publicKey, instance.PublicKey)
	assert.Equal(t, models.InstanceStatusPending, instance.Status)
	assert.InDelta(t, constants.InitialTrustScore, instance.TrustScore, 1e-9)
	assert.InDelta(t, 1.0, instance.DynamicTrustScore, 1e-9, "a new instance has not lost any voting yet")
	assert.False(t, instance.CreatedAt.IsZero(), "the registration date is needed for the minimum age")
}

func TestRegister_DifferentKeysCreateDifferentInstances(t *testing.T) {
	e, db := setupRegisterEndpoint(t)

	for range 3 {
		privateKey, publicKey := testutils.GenerateKey(t)
		response := postSignedRegister(t, e, privateKey, publicKey, registerBody(publicKey, utils.FingerprintOfPublicKey(publicKey)))
		require.Equal(t, http.StatusCreated, response.Code)
	}

	assert.Equal(t, int64(3), countInstances(t, db))
}

func TestSecurity_Register_RejectsAlreadyRegisteredKey(t *testing.T) {
	e, db := setupRegisterEndpoint(t)
	privateKey, publicKey := testutils.GenerateKey(t)
	fingerprint := utils.FingerprintOfPublicKey(publicKey)
	body := registerBody(publicKey, fingerprint)
	require.Equal(t, http.StatusCreated, postSignedRegister(t, e, privateKey, publicKey, body).Code)

	t.Run("second registration is rejected", func(t *testing.T) {
		response := postSignedRegister(t, e, privateKey, publicKey, body)
		assert.Equal(t, http.StatusInternalServerError, response.Code)
		assert.NotContains(t, response.Body.String(), "duplicate key", "database errors must not be returned to the client")
		assert.Equal(t, int64(1), countInstances(t, db))
	})

	t.Run("blocked key cannot be registered again", func(t *testing.T) {
		require.NoError(t, db.Model(&models.Instance{}).Where("fingerprint = ?", fingerprint).Update("status", models.InstanceStatusBlocked).Error)

		response := postSignedRegister(t, e, privateKey, publicKey, body)
		assert.Equal(t, http.StatusInternalServerError, response.Code)

		var instance models.Instance
		require.NoError(t, db.Where("fingerprint = ?", fingerprint).First(&instance).Error)
		assert.Equal(t, models.InstanceStatusBlocked, instance.Status, "the instance must stay blocked")
	})
}

func TestSecurity_Register_RejectsFingerprintMismatch(t *testing.T) {
	e, db := setupRegisterEndpoint(t)
	privateKey, publicKey := testutils.GenerateKey(t)
	_, otherPublicKey := testutils.GenerateKey(t)

	response := postSignedRegister(t, e, privateKey, publicKey, registerBody(publicKey, utils.FingerprintOfPublicKey(otherPublicKey)))

	assert.Equal(t, http.StatusInternalServerError, response.Code)
	assert.NotContains(t, response.Body.String(), "fingerprint", "the reason must not be returned to the client")
	assert.Equal(t, int64(0), countInstances(t, db))
}

func TestSecurity_Register_RejectsUnsignedRequest(t *testing.T) {
	e, db := setupRegisterEndpoint(t)
	_, publicKey := testutils.GenerateKey(t)

	request := httptest.NewRequest(http.MethodPost, "/instances/register", strings.NewReader(registerBody(publicKey, utils.FingerprintOfPublicKey(publicKey))))
	request.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	recorder := httptest.NewRecorder()
	e.ServeHTTP(recorder, request)

	assert.Equal(t, http.StatusUnauthorized, recorder.Code)
	assert.Equal(t, int64(0), countInstances(t, db))
}

func TestSecurity_Register_RejectsKeyOfSomeoneElse(t *testing.T) {
	e, db := setupRegisterEndpoint(t)
	_, victimPublicKey := testutils.GenerateKey(t)
	attackerPrivateKey, attackerPublicKey := testutils.GenerateKey(t)

	body := registerBody(victimPublicKey, utils.FingerprintOfPublicKey(victimPublicKey))
	response := postSignedRegister(t, e, attackerPrivateKey, attackerPublicKey, body)

	assert.Equal(t, http.StatusUnauthorized, response.Code)
	assert.Equal(t, int64(0), countInstances(t, db), "the key of the victim must not be registered")
}
