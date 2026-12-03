package exchange

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database"
	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

const testCollectorSecret = "0123456789abcdef0123456789abcdef"

func setupDatasetRoutes(t *testing.T) (*echo.Echo, *gorm.DB) {
	t.Helper()
	_, db := setupServer(t)
	server := NewServer(db, Config{Collectors: []CollectorConfig{{ID: "collector", Secret: testCollectorSecret, Datasets: []string{"rancher"}}}})
	e := echo.New()
	server.RegisterRoutes(e)
	return e, db
}

func publishRequest(dataset, collectorID, secret string, statements []schemas.PathPatternVEXStatement) *http.Request {
	body, _ := json.Marshal(statements)
	request := newRequest(http.MethodPut, "/datasets/"+dataset+"/statements", string(body))
	request.Header.Set("X-Collector-ID", collectorID)
	request.Header.Set(echo.HeaderAuthorization, "Bearer "+secret)
	return request
}

func rancherStatement(vulnerability string, pathPattern ...schemas.PathElement) schemas.PathPatternVEXStatement {
	return schemas.PathPatternVEXStatement{
		Vulnerability: vulnerability,
		PathPattern:   pathPattern,
		Status:        schemas.StatusNotAffected,
		Justification: new(schemas.JustificationVulnerableCodeNotInExecutePath),
	}
}

func TestPublishDataset_StoresValidStatementsOnce(t *testing.T) {
	e, db := setupDatasetRoutes(t)
	statement := rancherStatement("CVE-2026-1001", "pkg:golang/lambda-time@*", "*", "pkg:golang/stdlib@v1.24.11")

	response := serve(e, publishRequest("rancher", "collector", testCollectorSecret, []schemas.PathPatternVEXStatement{
		statement,
		statement,
		rancherStatement("CVE-2026-1002", "pkg:golang/lambda-time", "*", "pkg:golang/stdlib@v1.24.11"),
		rancherStatement("CVE-2026-1003", "*"),
	}))

	require.Equal(t, http.StatusNoContent, response.Code)
	stored, err := database.GetAll[database.DatasetPathPatternStatement](db)
	require.NoError(t, err)
	require.Len(t, stored, 1, "the duplicate, the purl without version and the pattern without purl are dropped")
	assert.Equal(t, "golang", stored[0].Ecosystem)
	assert.Equal(t, "pkg:golang/stdlib", stored[0].PurlWithoutVersion)
	assert.Equal(t, "v1.24.11", stored[0].Version)
	assert.Equal(t, new("rancher"), stored[0].Dataset)
}

func TestPublishDataset_ReplacesThePreviousStatements(t *testing.T) {
	e, db := setupDatasetRoutes(t)
	require.Equal(t, http.StatusNoContent, serve(e, publishRequest("rancher", "collector", testCollectorSecret, []schemas.PathPatternVEXStatement{
		rancherStatement("CVE-2026-1001", "pkg:golang/stdlib@v1.24.11"),
	})).Code)

	require.Equal(t, http.StatusNoContent, serve(e, publishRequest("rancher", "collector", testCollectorSecret, []schemas.PathPatternVEXStatement{
		rancherStatement("CVE-2026-1002", "pkg:golang/stdlib@v1.24.11"),
	})).Code)

	stored, err := database.GetAll[database.DatasetPathPatternStatement](db)
	require.NoError(t, err)
	require.Len(t, stored, 1)
	assert.Equal(t, "CVE-2026-1002", stored[0].Vulnerability)
}

func TestSecurity_PublishDataset_RequiresCollectorOfTheDataset(t *testing.T) {
	e, db := setupDatasetRoutes(t)
	statements := []schemas.PathPatternVEXStatement{rancherStatement("CVE-2026-1001", "pkg:golang/stdlib@v1.24.11")}

	assert.Equal(t, http.StatusUnauthorized, serve(e, publishRequest("rancher", "collector", strings.Repeat("x", 32), statements)).Code, "wrong secret")
	assert.Equal(t, http.StatusUnauthorized, serve(e, publishRequest("rancher", "unknown", testCollectorSecret, statements)).Code, "unknown collector")
	assert.Equal(t, http.StatusUnauthorized, serve(e, publishRequest("rancher", "collector", "", statements)).Code, "missing secret")
	assert.Equal(t, http.StatusForbidden, serve(e, publishRequest("nodejs", "collector", testCollectorSecret, statements)).Code, "dataset of another collector")

	stored, err := database.GetAll[database.DatasetPathPatternStatement](db)
	require.NoError(t, err)
	assert.Empty(t, stored)
}

func TestQueryDatasets_FindsStatementsByPurlInEveryVersion(t *testing.T) {
	e, db := setupDatasetRoutes(t)
	require.Equal(t, http.StatusNoContent, serve(e, publishRequest("rancher", "collector", testCollectorSecret, []schemas.PathPatternVEXStatement{
		rancherStatement("CVE-2026-1001", "pkg:golang/lambda-time@*", "*", "pkg:golang/stdlib@v1.24.11"),
		rancherStatement("CVE-2026-1002", "pkg:golang/lambda-time@*", "*"),
		rancherStatement("CVE-2026-1003", "pkg:npm/lib@1.0.0"),
	})).Code)
	privateKey, publicKey := generateKey(t)
	createRegisteredInstance(t, db, publicKey, false)

	query := func(query schemas.DatasetQuery) []schemas.PathPatternVEXStatement {
		body, _ := json.Marshal(query)
		request := newRequest(http.MethodPost, "/datasets/statements/query", string(body))
		signRequest(t, privateKey, publicKey, request)
		response := serve(e, request)
		require.Equal(t, http.StatusOK, response.Code)
		var statements []schemas.PathPatternVEXStatement
		require.NoError(t, json.Unmarshal(response.Body.Bytes(), &statements))
		return statements
	}

	statements := query(schemas.DatasetQuery{Purls: []string{"pkg:golang/stdlib@v1.22.0", "pkg:golang/lambda-time@v2.0.0"}})
	vulnerabilities := make([]string, 0, len(statements))
	for _, statement := range statements {
		vulnerabilities = append(vulnerabilities, statement.Vulnerability)
	}
	assert.ElementsMatch(t, []string{"CVE-2026-1001", "CVE-2026-1002"}, vulnerabilities, "the version is checked by the instance")

	assert.Empty(t, query(schemas.DatasetQuery{Purls: []string{"pkg:golang/stdlib@v1.22.0"}, Datasets: []string{"nodejs"}}))
	assert.Empty(t, query(schemas.DatasetQuery{Purls: []string{"pkg:golang/other@v1.0.0"}}))
}

func TestSecurity_QueryDatasets_RequiresSignedInstance(t *testing.T) {
	e, _ := setupDatasetRoutes(t)
	response := serve(e, newRequest(http.MethodPost, "/datasets/statements/query", `{"purls":["pkg:npm/lib@1.0.0"]}`))
	assert.Equal(t, http.StatusUnauthorized, response.Code)
}

func TestLoadConfig(t *testing.T) {
	writeConfig := func(t *testing.T, content string) string {
		path := filepath.Join(t.TempDir(), "config.yaml")
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
		return path
	}

	t.Run("expands environment variables", func(t *testing.T) {
		t.Setenv("TEST_COLLECTOR_SECRET", testCollectorSecret)
		config, err := LoadConfig(writeConfig(t, "collectors:\n  - id: collector\n    secret: ${TEST_COLLECTOR_SECRET}\n    datasets: [rancher]\n"))
		require.NoError(t, err)
		assert.Equal(t, []CollectorConfig{{ID: "collector", Secret: testCollectorSecret, Datasets: []string{"rancher"}}}, config.Collectors)
	})

	t.Run("missing file configures no collector", func(t *testing.T) {
		config, err := LoadConfig(filepath.Join(t.TempDir(), "missing.yaml"))
		require.NoError(t, err)
		assert.Empty(t, config.Collectors)
	})

	invalid := map[string]string{
		"short secret":         "collectors:\n  - id: collector\n    secret: short\n    datasets: [rancher]\n",
		"unset secret":         "collectors:\n  - id: collector\n    secret: ${UNSET_TEST_COLLECTOR_SECRET}\n    datasets: [rancher]\n",
		"no datasets":          "collectors:\n  - id: collector\n    secret: " + testCollectorSecret + "\n",
		"duplicate id":         "collectors:\n  - {id: a, secret: " + testCollectorSecret + ", datasets: [x]}\n  - {id: a, secret: " + testCollectorSecret + ", datasets: [y]}\n",
		"collector without id": "collectors:\n  - secret: " + testCollectorSecret + "\n    datasets: [rancher]\n",
	}
	for name, content := range invalid {
		t.Run(name, func(t *testing.T) {
			_, err := LoadConfig(writeConfig(t, content))
			assert.Error(t, err)
		})
	}
}
