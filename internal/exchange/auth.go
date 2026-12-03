package exchange

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database"
	"github.com/labstack/echo/v4"
	"github.com/yaronf/httpsign"
	"gorm.io/gorm"
)

// InstanceAuthMiddleware lets only requests through that a registered and not blocked instance signed.
func (server *Server) InstanceAuthMiddleware() echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(ctx echo.Context) error {
			fingerprint := ctx.Request().Header.Get("X-Fingerprint")
			if fingerprint == "" {
				return echo.NewHTTPError(http.StatusUnauthorized, "missing X-Fingerprint header")
			}

			instance, err := database.GetInstanceByFingerprint(server.db, fingerprint)
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return echo.NewHTTPError(http.StatusUnauthorized, "unknown instance")
			}
			if err != nil {
				return err
			}
			if instance.Status == database.InstanceStatusBlocked {
				return echo.NewHTTPError(http.StatusForbidden, "instance is blocked")
			}

			publicKey, err := parsePublicKey(instance.PublicKey)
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

// RegistrationAuthMiddleware lets only registrations through that are signed with the registered key.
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
			publicKey, err := parsePublicKey(request.PublicKey)
			if err != nil {
				return echo.NewHTTPError(http.StatusBadRequest, "invalid public key").WithInternal(err)
			}

			// the server derives the fingerprint itself, the header only has to match it,
			// so that the instance sends the same fingerprint with all later requests
			fingerprint := ctx.Request().Header.Get("X-Fingerprint")
			if fingerprint == "" {
				return echo.NewHTTPError(http.StatusUnauthorized, "missing X-Fingerprint header")
			}
			if fingerprint != fingerprintOfPublicKey(request.PublicKey) {
				return echo.NewHTTPError(http.StatusUnauthorized, "fingerprint does not match the public key")
			}

			if err := verifyRequest(publicKey, ctx.Request()); err != nil {
				return echo.NewHTTPError(http.StatusUnauthorized, "invalid signature").WithInternal(err)
			}
			return next(ctx)
		}
	}
}

// CollectorAuthMiddleware lets only requests through that carry the shared secret of a configured collector.
func (server *Server) CollectorAuthMiddleware() echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(ctx echo.Context) error {
			collector, ok := server.collectors[ctx.Request().Header.Get("X-Collector-ID")]
			secret, hasSecret := strings.CutPrefix(ctx.Request().Header.Get(echo.HeaderAuthorization), "Bearer ")
			// the secret is compared in constant time, so its content cannot be guessed from the response time
			if !ok || !hasSecret || subtle.ConstantTimeCompare([]byte(secret), []byte(collector.Secret)) != 1 {
				return echo.NewHTTPError(http.StatusUnauthorized, "invalid collector credentials")
			}

			ctx.Set("collector", collector)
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

func GetInstance(ctx echo.Context) database.Instance {
	return ctx.Get("instance").(database.Instance)
}

func parsePublicKey(publicKey string) (*ecdsa.PublicKey, error) {
	decoded, err := hex.DecodeString(publicKey)
	if err != nil {
		return nil, fmt.Errorf("public key must be hex-encoded: %w", err)
	}
	if len(decoded) != 64 {
		return nil, fmt.Errorf("public key must be 64 bytes (got %d)", len(decoded))
	}
	// 0x04 marks the uncompressed form; parsing also checks that the point is on the curve
	uncompressed := append([]byte{0x04}, decoded...)
	key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), uncompressed)
	if err != nil {
		return nil, fmt.Errorf("public key is not a valid P-256 point: %w", err)
	}
	return key, nil
}

func fingerprintOfPublicKey(publicKey string) string {
	sum := sha256.Sum256([]byte(publicKey))
	return hex.EncodeToString(sum[:])
}
