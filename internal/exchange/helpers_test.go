package exchange

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/hex"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/yaronf/httpsign"
	gormpostgres "gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// testDB is shared by all tests in this package; starting one container per test is too slow.
var testDB *gorm.DB

func TestMain(m *testing.M) {
	db, terminate := initDatabaseContainer()
	testDB = db
	code := m.Run()
	terminate()
	os.Exit(code)
}

func initDatabaseContainer() (*gorm.DB, func()) {
	ctx := context.Background()

	postgresC, err := postgres.Run(ctx,
		"postgres:16-alpine",
		postgres.WithDatabase("vex"),
		postgres.WithUsername("user"),
		postgres.WithPassword("password"),
		postgres.BasicWaitStrategies(),
	)

	terminate := func() {
		if err := testcontainers.TerminateContainer(postgresC); err != nil {
			log.Printf("failed to terminate container: %s", err)
		}
	}
	if err != nil {
		terminate()
		panic("could not start postgres container: " + err.Error())
	}

	dsn, err := postgresC.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		terminate()
		panic("could not get connection string: " + err.Error())
	}

	db, err := gorm.Open(gormpostgres.Open(dsn), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		terminate()
		panic("could not connect to postgres container: " + err.Error())
	}
	if err := database.Migrate(db); err != nil {
		terminate()
		panic("could not migrate the database: " + err.Error())
	}

	return db, terminate
}

// setupServer empties every table of the shared database, so each test starts clean.
func setupServer(t *testing.T) (*Server, *gorm.DB) {
	t.Helper()
	var tables []string
	require.NoError(t, testDB.Raw("SELECT tablename FROM pg_tables WHERE schemaname = 'public'").Scan(&tables).Error)
	quoted := make([]string, len(tables))
	for i, table := range tables {
		quoted[i] = `"` + table + `"`
	}
	require.NoError(t, testDB.Exec("TRUNCATE TABLE "+strings.Join(quoted, ", ")+" RESTART IDENTITY CASCADE").Error)
	return NewServer(testDB, Config{}), testDB
}

// setupRoutes serves the routes with the same middlewares as in production.
func setupRoutes(t *testing.T) (*echo.Echo, *gorm.DB) {
	t.Helper()
	server, db := setupServer(t)
	e := echo.New()
	server.RegisterRoutes(e)
	return e, db
}

// generateKey returns a new P-256 key pair and its public key in the DevGuard format (hex of X and Y).
func generateKey(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	uncompressed, err := privateKey.PublicKey.Bytes()
	require.NoError(t, err)
	// strip the 0x04 prefix of the uncompressed form
	return privateKey, hex.EncodeToString(uncompressed[1:])
}

func signRequest(t *testing.T, privateKey *ecdsa.PrivateKey, publicKey string, req *http.Request) {
	t.Helper()
	signer, err := httpsign.NewP256Signer(*privateKey, nil, httpsign.Headers("@method", "content-digest"))
	require.NoError(t, err)

	digest, err := httpsign.GenerateContentDigestHeader(&req.Body, []string{httpsign.DigestSha256})
	require.NoError(t, err)
	req.Header.Set("Content-Digest", digest)

	signatureInput, signature, err := httpsign.SignRequest("sig77", *signer, req)
	require.NoError(t, err)
	req.Header.Set("Signature-Input", signatureInput)
	req.Header.Set("Signature", signature)
	req.Header.Set("X-Fingerprint", fingerprintOfPublicKey(publicKey))
}

func newRequest(method, path, body string) *http.Request {
	request := httptest.NewRequest(method, path, strings.NewReader(body))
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
