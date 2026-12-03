package exchange

import (
	"crypto/ecdsa"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// postSignedRegister sends a registration request signed with the given private key.
func postSignedRegister(t *testing.T, e *echo.Echo, privateKey *ecdsa.PrivateKey, publicKey, body string) *httptest.ResponseRecorder {
	t.Helper()
	request := newRequest(http.MethodPost, "/instances/register", body)
	signRequest(t, privateKey, publicKey, request)
	return serve(e, request)
}

func countInstances(t *testing.T, db *gorm.DB) int64 {
	t.Helper()
	var count int64
	require.NoError(t, db.Model(&database.Instance{}).Count(&count).Error)
	return count
}

// --- Register tests ---

func TestRegister_CreatesUnapprovedInstanceWithInitialTrust(t *testing.T) {
	e, db := setupRoutes(t)
	privateKey, publicKey := generateKey(t)
	fingerprint := fingerprintOfPublicKey(publicKey)

	response := postSignedRegister(t, e, privateKey, publicKey, registrationBody(publicKey))

	require.Equal(t, http.StatusCreated, response.Code)
	assert.Empty(t, response.Body.String())
	var instance database.Instance
	require.NoError(t, db.Where("fingerprint = ?", fingerprint).First(&instance).Error)
	assert.Equal(t, publicKey, instance.PublicKey)
	assert.Equal(t, database.InstanceStatusPending, instance.Status)
	assert.InDelta(t, InitialTrustScore, instance.TrustScore, 1e-9)
	assert.InDelta(t, 1.0, instance.DynamicTrustScore, 1e-9, "a new instance has not lost any voting yet")
	assert.False(t, instance.CreatedAt.IsZero(), "the registration date is needed for the minimum age")
}

func TestRegister_DifferentKeysCreateDifferentInstances(t *testing.T) {
	e, db := setupRoutes(t)

	for range 3 {
		privateKey, publicKey := generateKey(t)
		response := postSignedRegister(t, e, privateKey, publicKey, registrationBody(publicKey))
		require.Equal(t, http.StatusCreated, response.Code)
	}

	assert.Equal(t, int64(3), countInstances(t, db))
}

func TestSecurity_Register_IsIdempotentForTheSameKey(t *testing.T) {
	e, db := setupRoutes(t)
	privateKey, publicKey := generateKey(t)
	fingerprint := fingerprintOfPublicKey(publicKey)
	body := registrationBody(publicKey)
	require.Equal(t, http.StatusCreated, postSignedRegister(t, e, privateKey, publicKey, body).Code)

	t.Run("second registration succeeds without creating another instance", func(t *testing.T) {
		response := postSignedRegister(t, e, privateKey, publicKey, body)
		assert.Equal(t, http.StatusCreated, response.Code)
		assert.Equal(t, int64(1), countInstances(t, db))
	})

	t.Run("registering a blocked key again does not unblock it", func(t *testing.T) {
		require.NoError(t, db.Model(&database.Instance{}).Where("fingerprint = ?", fingerprint).Update("status", database.InstanceStatusBlocked).Error)

		response := postSignedRegister(t, e, privateKey, publicKey, body)
		assert.Equal(t, http.StatusCreated, response.Code)
		assert.Equal(t, int64(1), countInstances(t, db))

		var instance database.Instance
		require.NoError(t, db.Where("fingerprint = ?", fingerprint).First(&instance).Error)
		assert.Equal(t, database.InstanceStatusBlocked, instance.Status, "the instance must stay blocked")
	})
}

func TestSecurity_Register_DerivesFingerprintFromPublicKey(t *testing.T) {
	e, db := setupRoutes(t)
	privateKey, publicKey := generateKey(t)
	_, otherPublicKey := generateKey(t)

	// a fingerprint sent by the client is ignored, so it cannot claim the fingerprint of another key
	body := `{"publicKey":"` + publicKey + `","fingerprint":"` + fingerprintOfPublicKey(otherPublicKey) + `"}`
	response := postSignedRegister(t, e, privateKey, publicKey, body)

	require.Equal(t, http.StatusCreated, response.Code)
	var instance database.Instance
	require.NoError(t, db.Where("public_key = ?", publicKey).First(&instance).Error)
	assert.Equal(t, fingerprintOfPublicKey(publicKey), instance.Fingerprint)
}

func TestSecurity_Register_RejectsUnsignedRequest(t *testing.T) {
	e, db := setupRoutes(t)
	_, publicKey := generateKey(t)

	response := serve(e, newRequest(http.MethodPost, "/instances/register", registrationBody(publicKey)))

	assert.Equal(t, http.StatusUnauthorized, response.Code)
	assert.Equal(t, int64(0), countInstances(t, db))
}

func TestSecurity_Register_RejectsKeyOfSomeoneElse(t *testing.T) {
	e, db := setupRoutes(t)
	_, victimPublicKey := generateKey(t)
	attackerPrivateKey, attackerPublicKey := generateKey(t)

	body := registrationBody(victimPublicKey)
	response := postSignedRegister(t, e, attackerPrivateKey, attackerPublicKey, body)

	assert.Equal(t, http.StatusUnauthorized, response.Code)
	assert.Equal(t, int64(0), countInstances(t, db), "the key of the victim must not be registered")
}
