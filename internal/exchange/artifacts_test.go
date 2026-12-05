package exchange

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/l3montree-dev/devguard-central-vex-exchange/artifact"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database"
	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func setupArtifactServer(t *testing.T, signingKey []byte) (*Server, *echo.Echo, *gorm.DB) {
	t.Helper()
	_, db := setupServer(t)
	server := NewServer(db, Config{
		Collectors:  []CollectorConfig{{ID: "collector", Secret: testCollectorSecret, Datasets: []string{"rancher"}}},
		ArtifactDir: t.TempDir(),
		SigningKey:  signingKey,
	})
	e := echo.New()
	server.RegisterRoutes(e)
	return server, e, db
}

func instanceGet(t *testing.T, e *echo.Echo, db *gorm.DB) func(path string, header http.Header) *http.Response {
	t.Helper()
	privateKey, publicKey := generateKey(t)
	createRegisteredInstance(t, db, publicKey, false)
	return func(path string, header http.Header) *http.Response {
		request := newRequest(http.MethodGet, path, "")
		for key, values := range header {
			request.Header[key] = values
		}
		signRequest(t, privateKey, publicKey, request)
		return serve(e, request).Result()
	}
}

func extractArchive(t *testing.T, path string) (string, artifact.Integrity) {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, artifact.UntarZst(path, dir))
	integrity, err := artifact.ReadIntegrity(dir)
	require.NoError(t, err)
	require.NoError(t, artifact.VerifyFiles(dir, integrity))
	return dir, integrity
}

func readGobFile[T any](t *testing.T, dir string, integrity artifact.Integrity, name string) []T {
	t.Helper()
	items, err := artifact.ReadAllGobItems[T](filepath.Join(dir, name))
	require.NoError(t, err)
	file, ok := integrity.File(name)
	require.True(t, ok, name)
	assert.Equal(t, len(items), file.Items)
	return items
}

func fileVersion(t *testing.T, path string) string {
	t.Helper()
	content, err := os.ReadFile(path)
	require.NoError(t, err)
	checksum := sha256.Sum256(content)
	return hex.EncodeToString(checksum[:])
}

func TestPublishArtifacts_DatasetArchiveRoundTrips(t *testing.T) {
	server, e, db := setupArtifactServer(t, nil)
	createDatasetStatement(t, e, "rancher", rancherStatement("CVE-2026-1001", "pkg:golang/lambda-time@*", "*", "pkg:golang/stdlib@v1.24.11"))
	createDatasetStatement(t, e, "rancher", rancherStatement("CVE-2026-1002", "pkg:npm/lib@1.0.0"))

	require.NoError(t, server.PublishArtifacts())

	dir, integrity := extractArchive(t, server.archivePath("datasets/rancher"))
	statements := readGobFile[schemas.PathPatternVEXStatement](t, dir, integrity, artifact.DatasetStatementsFile)
	var stored []schemas.PathPatternVEXStatement
	for _, statement := range storedDatasetStatements(t, db) {
		stored = append(stored, statement.PathPatternVEXStatement)
	}
	require.Len(t, statements, 2)
	assert.Equal(t, artifact.StatementsIntegrity(stored), artifact.StatementsIntegrity(statements))
	assert.Equal(t, []artifact.TableIntegrity{artifact.StatementsIntegrity(statements), artifact.CELStatementsIntegrity(nil)}, integrity.TableIntegrity)
	assert.NoFileExists(t, server.archivePath("datasets/rancher")+signatureExtension, "without key nothing is signed")
}

func TestPublishArtifacts_KeepsTheArchiveOfUnchangedContent(t *testing.T) {
	server, e, _ := setupArtifactServer(t, nil)
	createDatasetStatement(t, e, "rancher", rancherStatement("CVE-2026-1001", "pkg:npm/lib@1.0.0"))
	require.NoError(t, server.PublishArtifacts())
	before, err := os.Stat(server.archivePath("datasets/rancher"))
	require.NoError(t, err)
	version := fileVersion(t, server.archivePath("datasets/rancher"))

	// like a prune run, only the import time changes
	createDatasetStatement(t, e, "rancher", rancherStatement("CVE-2026-1001", "pkg:npm/lib@1.0.0"))
	require.NoError(t, server.PublishArtifacts())

	after, err := os.Stat(server.archivePath("datasets/rancher"))
	require.NoError(t, err)
	assert.Equal(t, before.ModTime(), after.ModTime())
	assert.Equal(t, version, fileVersion(t, server.archivePath("datasets/rancher")))
	assert.NoFileExists(t, server.diffPath("datasets/rancher"))
}

func TestPublishArtifacts_WritesTheDiffToThePreviousVersion(t *testing.T) {
	server, e, db := setupArtifactServer(t, nil)
	createDatasetStatement(t, e, "rancher", rancherStatement("CVE-2026-1001", "pkg:npm/lib@1.0.0"))
	createDatasetStatement(t, e, "rancher", rancherStatement("CVE-2026-1002", "pkg:npm/lib@1.0.0"))
	require.NoError(t, server.PublishArtifacts())
	previousVersion := fileVersion(t, server.archivePath("datasets/rancher"))

	require.NoError(t, db.Where("vulnerability = ?", "CVE-2026-1001").Delete(&database.DatasetPathPatternStatement{}).Error)
	added := createDatasetStatement(t, e, "rancher", rancherStatement("CVE-2026-1003", "pkg:npm/lib@1.0.0"))
	require.NoError(t, server.PublishArtifacts())

	dir, integrity := extractArchive(t, server.diffPath("datasets/rancher"))
	assert.Equal(t, previousVersion, integrity.FromVersion)
	upserted := readGobFile[schemas.PathPatternVEXStatement](t, dir, integrity, artifact.UpsertedFile)
	deleted := readGobFile[artifact.StatementKey](t, dir, integrity, artifact.DeletedFile)
	require.Len(t, upserted, 1)
	assert.Equal(t, added.Statement.Vulnerability, upserted[0].Vulnerability)
	assert.Equal(t, []artifact.StatementKey{{Vulnerability: "CVE-2026-1001", PathPattern: "pkg:npm/lib@1.0.0"}}, deleted)

	fullDir, full := extractArchive(t, server.archivePath("datasets/rancher"))
	current := readGobFile[schemas.PathPatternVEXStatement](t, fullDir, full, artifact.DatasetStatementsFile)
	assert.Equal(t, []artifact.TableIntegrity{artifact.StatementsIntegrity(current), artifact.CELStatementsIntegrity(nil)}, integrity.TableIntegrity, "the diff covers the complete current version")
}

func TestPublishArtifacts_PublishesTheCELStatementsOfADataset(t *testing.T) {
	server, _, db := setupArtifactServer(t, nil)
	statement := rancherStatement("CVE-2026-1001", "pkg:npm/lib@1.0.0")
	statement.Dataset = new(artifact.GlobalCrowdsourcedVexingDataset)
	statement.Confidence = new(0.5)
	pathPatternStatement, ok := database.NewDatasetPathPatternStatement(statement)
	require.True(t, ok)
	require.NoError(t, db.Create(&pathPatternStatement).Error)
	celStatement := database.NewDatasetCELStatement(artifact.GlobalCrowdsourcedVexingDataset, schemas.CELVEXStatement{CELExpression: testExpression("CVE-2026-1002"), Status: schemas.StatusAffected, ActionStatement: new("update"), Confidence: new(0.25)})
	require.NoError(t, db.Create(&celStatement).Error)

	require.NoError(t, server.PublishArtifacts())

	dir, integrity := extractArchive(t, server.archivePath("datasets/"+artifact.GlobalCrowdsourcedVexingDataset))
	statements := readGobFile[schemas.PathPatternVEXStatement](t, dir, integrity, artifact.DatasetStatementsFile)
	require.Len(t, statements, 1)
	assert.Equal(t, artifact.GlobalCrowdsourcedVexingDataset, *statements[0].Dataset)
	assert.InDelta(t, 0.5, *statements[0].Confidence, 1e-9)
	celStatements := readGobFile[schemas.CELVEXStatement](t, dir, integrity, artifact.CELStatementsFile)
	require.Len(t, celStatements, 1)
	assert.InDelta(t, 0.25, *celStatements[0].Confidence, 1e-9)
	assert.Equal(t, []artifact.TableIntegrity{artifact.StatementsIntegrity(statements), artifact.CELStatementsIntegrity(celStatements)}, integrity.TableIntegrity)

	require.NoError(t, db.Model(&celStatement).Update("confidence", 0.75).Error)
	require.NoError(t, server.PublishArtifacts())

	dir, integrity = extractArchive(t, server.diffPath("datasets/"+artifact.GlobalCrowdsourcedVexingDataset))
	assert.Empty(t, readGobFile[schemas.PathPatternVEXStatement](t, dir, integrity, artifact.UpsertedFile))
	upsertedCEL := readGobFile[schemas.CELVEXStatement](t, dir, integrity, artifact.UpsertedCELFile)
	require.Len(t, upsertedCEL, 1)
	assert.InDelta(t, 0.75, *upsertedCEL[0].Confidence, 1e-9)
	assert.Empty(t, readGobFile[artifact.StatementKey](t, dir, integrity, artifact.DeletedFile))
}

func TestPublishArtifacts_RemovesTheArchiveOfADatasetWithoutStatements(t *testing.T) {
	server, e, db := setupArtifactServer(t, nil)
	createDatasetStatement(t, e, "rancher", rancherStatement("CVE-2026-1001", "pkg:npm/lib@1.0.0"))
	require.NoError(t, server.PublishArtifacts())
	require.NoError(t, db.Where("dataset = ?", "rancher").Delete(&database.DatasetPathPatternStatement{}).Error)

	require.NoError(t, server.PublishArtifacts())

	assert.NoFileExists(t, server.archivePath("datasets/rancher"))
	response := instanceGet(t, e, db)("/artifacts/datasets/rancher", nil)
	assert.Equal(t, http.StatusNotFound, response.StatusCode)
}

func TestPublishArtifacts_SignsTheArchives(t *testing.T) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	privateDER, err := x509.MarshalECPrivateKey(privateKey)
	require.NoError(t, err)
	publicDER, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	require.NoError(t, err)
	publicKey := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicDER})
	server, e, db := setupArtifactServer(t, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: privateDER}))
	createDatasetStatement(t, e, "rancher", rancherStatement("CVE-2026-1001", "pkg:npm/lib@1.0.0"))

	require.NoError(t, server.PublishArtifacts())

	archive, err := os.ReadFile(server.archivePath("datasets/rancher"))
	require.NoError(t, err)
	signature, err := os.ReadFile(server.archivePath("datasets/rancher") + signatureExtension)
	require.NoError(t, err)
	assert.NoError(t, artifact.Verify(publicKey, archive, string(signature)))
	response := instanceGet(t, e, db)("/artifacts/datasets/rancher", nil)
	assert.NoError(t, artifact.Verify(publicKey, archive, response.Header.Get(artifact.SignatureHeader)))
}

func TestGetDatasetArchive(t *testing.T) {
	server, e, db := setupArtifactServer(t, nil)
	createDatasetStatement(t, e, "rancher", rancherStatement("CVE-2026-1001", "pkg:npm/lib@1.0.0"))
	require.NoError(t, server.PublishArtifacts())
	get := instanceGet(t, e, db)
	etag := `"` + fileVersion(t, server.archivePath("datasets/rancher")) + `"`

	response := get("/artifacts/datasets", nil)
	require.Equal(t, http.StatusOK, response.StatusCode)
	var list schemas.DatasetList
	require.NoError(t, json.NewDecoder(response.Body).Decode(&list))
	assert.Equal(t, []string{"rancher"}, list.Datasets)

	response = get("/artifacts/datasets/rancher", nil)
	require.Equal(t, http.StatusOK, response.StatusCode)
	assert.Equal(t, etag, response.Header.Get("ETag"))
	assert.Equal(t, "application/zstd", response.Header.Get(echo.HeaderContentType))
	assert.Empty(t, response.Header.Get(artifact.SignatureHeader))

	response = get("/artifacts/datasets/rancher", http.Header{"If-None-Match": {etag}})
	assert.Equal(t, http.StatusNotModified, response.StatusCode)

	assert.Equal(t, http.StatusNotFound, get("/artifacts/datasets/nodejs", nil).StatusCode)
}

func TestSecurity_GetDatasetArchive_RejectsPathTraversal(t *testing.T) {
	server, e, db := setupArtifactServer(t, nil)
	createDatasetStatement(t, e, "rancher", rancherStatement("CVE-2026-1001", "pkg:npm/lib@1.0.0"))
	require.NoError(t, server.PublishArtifacts())
	get := instanceGet(t, e, db)

	for _, path := range []string{
		"/artifacts/datasets/..%2Frecommendations",
		"/artifacts/datasets/..%2F..%2Fartifacts%2Frecommendations",
		"/artifacts/datasets/rancher.tar.zst",
		"/artifacts/datasets/..",
		"/artifacts/datasets/%2E%2E",
	} {
		response := get(path, nil)
		assert.Equal(t, http.StatusNotFound, response.StatusCode, path)
	}
}

func TestGetDatasetDiff(t *testing.T) {
	server, e, db := setupArtifactServer(t, nil)
	createDatasetStatement(t, e, "rancher", rancherStatement("CVE-2026-1001", "pkg:npm/lib@1.0.0"))
	require.NoError(t, server.PublishArtifacts())
	get := instanceGet(t, e, db)
	previousVersion := fileVersion(t, server.archivePath("datasets/rancher"))
	assert.Equal(t, http.StatusNotFound, get("/artifacts/datasets/rancher/diff?from="+previousVersion, nil).StatusCode, "the first version has no diff")

	createDatasetStatement(t, e, "rancher", rancherStatement("CVE-2026-1002", "pkg:npm/lib@1.0.0"))
	require.NoError(t, server.PublishArtifacts())

	response := get("/artifacts/datasets/rancher/diff?from="+previousVersion, nil)
	require.Equal(t, http.StatusOK, response.StatusCode)
	assert.Equal(t, `"`+fileVersion(t, server.archivePath("datasets/rancher"))+`"`, response.Header.Get("ETag"), "the version the instance reaches")

	for _, path := range []string{"/artifacts/datasets/rancher/diff?from=other", "/artifacts/datasets/rancher/diff", "/artifacts/datasets/"+artifact.GlobalCrowdsourcedVexingDataset+"/diff?from=" + previousVersion} {
		assert.Equal(t, http.StatusNotFound, get(path, nil).StatusCode, path)
	}
}

func TestSecurity_ArtifactsRequireSignedInstance(t *testing.T) {
	server, e, _ := setupArtifactServer(t, nil)
	createDatasetStatement(t, e, "rancher", rancherStatement("CVE-2026-1001", "pkg:npm/lib@1.0.0"))
	require.NoError(t, server.PublishArtifacts())

	for _, path := range []string{"/artifacts/datasets", "/artifacts/datasets/rancher", "/artifacts/datasets/rancher/diff?from=x"} {
		response := serve(e, newRequest(http.MethodGet, path, ""))
		assert.Equal(t, http.StatusUnauthorized, response.Code, path)
	}
}

func TestLoadArtifacts_ServesTheArchivesOfAPreviousRun(t *testing.T) {
	server, e, db := setupArtifactServer(t, nil)
	createDatasetStatement(t, e, "rancher", rancherStatement("CVE-2026-1001", "pkg:npm/lib@1.0.0"))
	require.NoError(t, server.PublishArtifacts())
	previousVersion := fileVersion(t, server.archivePath("datasets/rancher"))
	createDatasetStatement(t, e, "rancher", rancherStatement("CVE-2026-1002", "pkg:npm/lib@1.0.0"))
	require.NoError(t, server.PublishArtifacts())

	restarted := NewServer(db, Config{ArtifactDir: server.artifactDir})
	require.NoError(t, restarted.LoadArtifacts())
	assert.Equal(t, server.archives, restarted.archives)
	assert.Equal(t, previousVersion, restarted.archives["datasets/rancher"].diff.fromVersion)
}
