package exchange

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database"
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

func newTestRequest(body string) *http.Request {
	return newRequest(http.MethodPost, "/test", body)
}

func setupInstanceAuth(t *testing.T) (*echo.Echo, *gorm.DB) {
	t.Helper()
	server, db := setupServer(t)
	e := echo.New()
	e.POST("/test", instanceFingerprintHandler, server.InstanceAuthMiddleware())
	return e, db
}

func createRegisteredInstance(t *testing.T, db *gorm.DB, publicKey string, blocked bool) database.Instance {
	t.Helper()
	status := database.InstanceStatusPending
	if blocked {
		status = database.InstanceStatusBlocked
	}
	instance := database.Instance{
		Fingerprint: fingerprintOfPublicKey(publicKey),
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
	privateKey, publicKey := generateKey(t)
	body := registrationBody(publicKey)

	request := newTestRequest(body)
	signRequest(t, privateKey, publicKey, request)
	response := serve(e, request)

	require.Equal(t, http.StatusOK, response.Code)
	assert.Equal(t, body, response.Body.String(), "the body must be restored for the handler")
}

func TestSecurity_RegistrationAuthMiddleware_RejectsInvalidRequests(t *testing.T) {
	e := echo.New()
	e.POST("/test", echoBodyHandler, RegistrationAuthMiddleware())
	privateKey, publicKey := generateKey(t)
	otherPrivateKey, otherPublicKey := generateKey(t)

	t.Run("unsigned request", func(t *testing.T) {
		response := serve(e, newTestRequest(registrationBody(publicKey)))
		assert.Equal(t, http.StatusUnauthorized, response.Code)
	})

	t.Run("signed with the key of someone else", func(t *testing.T) {
		// the attacker registers the public key of the victim, but can only sign with his own key
		request := newTestRequest(registrationBody(publicKey))
		signRequest(t, otherPrivateKey, otherPublicKey, request)
		assert.Equal(t, http.StatusUnauthorized, serve(e, request).Code)
	})

	t.Run("body modified after signing", func(t *testing.T) {
		request := newTestRequest(registrationBody(publicKey))
		signRequest(t, privateKey, publicKey, request)
		// same public key, so the signature still belongs to it, but the digest does not match anymore
		replaceBody(request, registrationBody(publicKey)+" ")
		assert.Equal(t, http.StatusUnauthorized, serve(e, request).Code)
	})

	t.Run("invalid json", func(t *testing.T) {
		request := newTestRequest("not json")
		signRequest(t, privateKey, publicKey, request)
		assert.Equal(t, http.StatusBadRequest, serve(e, request).Code)
	})

	t.Run("invalid public key", func(t *testing.T) {
		request := newTestRequest(registrationBody("not a key"))
		signRequest(t, privateKey, publicKey, request)
		assert.Equal(t, http.StatusBadRequest, serve(e, request).Code)
	})

	t.Run("missing fingerprint header", func(t *testing.T) {
		request := newTestRequest(registrationBody(publicKey))
		signRequest(t, privateKey, publicKey, request)
		request.Header.Del("X-Fingerprint")
		assert.Equal(t, http.StatusUnauthorized, serve(e, request).Code)
	})

	t.Run("fingerprint does not match the public key", func(t *testing.T) {
		request := newTestRequest(registrationBody(publicKey))
		signRequest(t, privateKey, publicKey, request)
		request.Header.Set("X-Fingerprint", fingerprintOfPublicKey(otherPublicKey))
		assert.Equal(t, http.StatusUnauthorized, serve(e, request).Code)
	})
}

// --- InstanceAuthMiddleware tests ---

func TestInstanceAuthMiddleware_AcceptsRequestOfRegisteredInstance(t *testing.T) {
	e, db := setupInstanceAuth(t)
	privateKey, publicKey := generateKey(t)
	instance := createRegisteredInstance(t, db, publicKey, false)

	request := newTestRequest(`{"rules":[]}`)
	signRequest(t, privateKey, publicKey, request)
	response := serve(e, request)

	require.Equal(t, http.StatusOK, response.Code)
	assert.Equal(t, instance.Fingerprint, response.Body.String(), "the instance must be stored in the context")
}

func TestSecurity_InstanceAuthMiddleware_RejectsInvalidRequests(t *testing.T) {
	e, db := setupInstanceAuth(t)
	privateKey, publicKey := generateKey(t)
	createRegisteredInstance(t, db, publicKey, false)

	t.Run("unsigned request", func(t *testing.T) {
		assert.Equal(t, http.StatusUnauthorized, serve(e, newTestRequest(`{}`)).Code)
	})

	t.Run("missing fingerprint header", func(t *testing.T) {
		request := newTestRequest(`{}`)
		signRequest(t, privateKey, publicKey, request)
		request.Header.Del("X-Fingerprint")
		assert.Equal(t, http.StatusUnauthorized, serve(e, request).Code)
	})

	t.Run("unknown instance", func(t *testing.T) {
		unknownPrivateKey, unknownPublicKey := generateKey(t)
		request := newTestRequest(`{}`)
		signRequest(t, unknownPrivateKey, unknownPublicKey, request)
		assert.Equal(t, http.StatusUnauthorized, serve(e, request).Code)
	})

	t.Run("fingerprint of another instance", func(t *testing.T) {
		// the attacker signs with his own key, but claims to be the registered instance
		attackerPrivateKey, attackerPublicKey := generateKey(t)
		request := newTestRequest(`{}`)
		signRequest(t, attackerPrivateKey, attackerPublicKey, request)
		request.Header.Set("X-Fingerprint", fingerprintOfPublicKey(publicKey))
		assert.Equal(t, http.StatusUnauthorized, serve(e, request).Code)
	})

	t.Run("body modified after signing", func(t *testing.T) {
		request := newTestRequest(`{"rules":[]}`)
		signRequest(t, privateKey, publicKey, request)
		replaceBody(request, `{"rules":["injected"]}`)
		assert.Equal(t, http.StatusUnauthorized, serve(e, request).Code)
	})

	t.Run("method changed after signing", func(t *testing.T) {
		e.PUT("/test", instanceFingerprintHandler, NewServer(db, Config{}).InstanceAuthMiddleware())
		request := newTestRequest(`{}`)
		signRequest(t, privateKey, publicKey, request)
		request.Method = http.MethodPut
		assert.Equal(t, http.StatusUnauthorized, serve(e, request).Code)
	})
}

func TestSecurity_InstanceAuthMiddleware_RejectsBlockedInstance(t *testing.T) {
	e, db := setupInstanceAuth(t)
	privateKey, publicKey := generateKey(t)
	createRegisteredInstance(t, db, publicKey, true)

	request := newTestRequest(`{}`)
	signRequest(t, privateKey, publicKey, request)

	assert.Equal(t, http.StatusForbidden, serve(e, request).Code)
}

// --- ParsePublicKey tests ---

func TestParsePublicKey_ReturnsTheOriginalKey(t *testing.T) {
	privateKey, publicKey := generateKey(t)

	parsed, err := parsePublicKey(publicKey)

	require.NoError(t, err)
	assert.True(t, parsed.Equal(&privateKey.PublicKey))
}

func TestSecurity_ParsePublicKey_RejectsInvalidKeys(t *testing.T) {
	_, validKey := generateKey(t)

	cases := []struct {
		name      string
		publicKey string
	}{
		{"empty", ""},
		{"not hex", strings.Repeat("z", 128)},
		{"odd length", validKey[:127]},
		{"too short", validKey[:126]},
		{"too long", validKey + "00"},
		{"with 0x04 prefix", "04" + validKey},
		{"point not on the curve", strings.Repeat("01", 64)},
		{"all zeros", strings.Repeat("00", 64)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parsePublicKey(tc.publicKey)
			assert.Error(t, err)
		})
	}
}

// --- FingerprintOfPublicKey tests ---

func TestFingerprintOfPublicKey(t *testing.T) {
	_, publicKey := generateKey(t)
	expected := sha256.Sum256([]byte(publicKey))

	fingerprint := fingerprintOfPublicKey(publicKey)

	assert.Equal(t, hex.EncodeToString(expected[:]), fingerprint)
	assert.Len(t, fingerprint, 64)
	assert.Equal(t, fingerprint, fingerprintOfPublicKey(publicKey), "the fingerprint must be deterministic")
}

func TestFingerprintOfPublicKey_DifferentKeysHaveDifferentFingerprints(t *testing.T) {
	_, firstKey := generateKey(t)
	_, secondKey := generateKey(t)

	assert.NotEqual(t, fingerprintOfPublicKey(firstKey), fingerprintOfPublicKey(secondKey))
}
