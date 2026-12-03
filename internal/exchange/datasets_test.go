package exchange

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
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

func collectorRequest(method, path, body, collectorID, secret string) *http.Request {
	request := newRequest(method, path, body)
	request.Header.Set("X-Collector-ID", collectorID)
	request.Header.Set(echo.HeaderAuthorization, "Bearer "+secret)
	return request
}

// createDatasetStatement adds the statement to the dataset as the test collector and returns the stored one.
func createDatasetStatement(t *testing.T, e *echo.Echo, dataset string, statement schemas.PathPatternVEXStatement) schemas.DatasetStatement {
	t.Helper()
	body, err := json.Marshal(statement)
	require.NoError(t, err)
	response := serve(e, collectorRequest(http.MethodPost, "/datasets/"+dataset+"/statements", string(body), "collector", testCollectorSecret))
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	var created schemas.DatasetStatement
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &created))
	return created
}

func listDatasetStatements(t *testing.T, e *echo.Echo, query string) schemas.DatasetStatementPage {
	t.Helper()
	response := serve(e, collectorRequest(http.MethodGet, "/datasets/rancher/statements"+query, "", "collector", testCollectorSecret))
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	var page schemas.DatasetStatementPage
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &page))
	return page
}

func rancherStatement(vulnerability string, pathPattern ...schemas.PathElement) schemas.PathPatternVEXStatement {
	return schemas.PathPatternVEXStatement{
		Vulnerability: vulnerability,
		PathPattern:   pathPattern,
		Status:        schemas.StatusNotAffected,
		Justification: new(schemas.JustificationVulnerableCodeNotInExecutePath),
	}
}

func TestCreateDatasetStatement_UpdatesTheStatementWithTheSameVulnerabilityAndPattern(t *testing.T) {
	e, db := setupDatasetRoutes(t)
	statement := rancherStatement("CVE-2026-1001", "pkg:golang/lambda-time@*", "*", "*", "pkg:golang/stdlib@v1.24.11")

	created := createDatasetStatement(t, e, "rancher", statement)
	assert.Equal(t, schemas.PathPattern{"pkg:golang/lambda-time@*", "*", "pkg:golang/stdlib@v1.24.11"}, created.Statement.PathPattern, "the statement is normalized")
	assert.Equal(t, new("rancher"), created.Statement.Dataset)

	statement.Status = schemas.StatusAffected
	statement.Justification = nil
	statement.ActionStatement = new("upgrade")
	updated := createDatasetStatement(t, e, "rancher", statement)
	assert.Equal(t, created.ID, updated.ID)

	stored, err := database.GetAll[database.DatasetPathPatternStatement](db)
	require.NoError(t, err)
	require.Len(t, stored, 1)
	assert.Equal(t, "golang", stored[0].Ecosystem)
	assert.Equal(t, "pkg:golang/stdlib", stored[0].PurlWithoutVersion)
	assert.Equal(t, "v1.24.11", stored[0].Version)
	assert.Equal(t, schemas.StatusAffected, stored[0].Status)
}

func TestCreateDatasetStatement_RejectsInvalidStatements(t *testing.T) {
	e, _ := setupDatasetRoutes(t)
	for name, statement := range map[string]schemas.PathPatternVEXStatement{
		"purl without version":  rancherStatement("CVE-2026-1001", "pkg:golang/lambda-time", "*"),
		"pattern without purl":  rancherStatement("CVE-2026-1001", "*"),
		"missing justification": {Vulnerability: "CVE-2026-1001", PathPattern: schemas.PathPattern{"pkg:npm/lib@1.0.0"}, Status: schemas.StatusNotAffected},
	} {
		t.Run(name, func(t *testing.T) {
			body, _ := json.Marshal(statement)
			response := serve(e, collectorRequest(http.MethodPost, "/datasets/rancher/statements", string(body), "collector", testCollectorSecret))
			assert.Equal(t, http.StatusBadRequest, response.Code)
		})
	}
}

func TestListDatasetStatements_Pages(t *testing.T) {
	e, _ := setupDatasetRoutes(t)
	var ids []string
	for _, vulnerability := range []string{"CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1003"} {
		ids = append(ids, createDatasetStatement(t, e, "rancher", rancherStatement(vulnerability, "pkg:npm/lib@1.0.0")).ID)
	}

	first := listDatasetStatements(t, e, "?limit=2")
	require.Len(t, first.Statements, 2)
	require.NotEmpty(t, first.NextCursor)
	second := listDatasetStatements(t, e, "?limit=2&cursor="+first.NextCursor)
	require.Len(t, second.Statements, 1)
	assert.Empty(t, second.NextCursor)

	var listed []string
	for _, statement := range append(first.Statements, second.Statements...) {
		listed = append(listed, statement.ID)
	}
	assert.ElementsMatch(t, ids, listed)
}

func TestDeleteDatasetStatement(t *testing.T) {
	e, _ := setupDatasetRoutes(t)
	created := createDatasetStatement(t, e, "rancher", rancherStatement("CVE-2026-1001", "pkg:npm/lib@1.0.0"))
	deleteStatement := func() int {
		return serve(e, collectorRequest(http.MethodDelete, "/datasets/rancher/statements/"+created.ID, "", "collector", testCollectorSecret)).Code
	}

	assert.Equal(t, http.StatusNoContent, deleteStatement())
	assert.Equal(t, http.StatusNotFound, deleteStatement())
	assert.Empty(t, listDatasetStatements(t, e, "").Statements)
}

func TestSecurity_DatasetStatements_RequireCollectorOfTheDataset(t *testing.T) {
	e, db := setupDatasetRoutes(t)
	body, _ := json.Marshal(rancherStatement("CVE-2026-1001", "pkg:npm/lib@1.0.0"))

	for name, tc := range map[string]struct {
		dataset, collectorID, secret string
		status                       int
	}{
		"wrong secret":                 {"rancher", "collector", strings.Repeat("x", 32), http.StatusUnauthorized},
		"missing secret":               {"rancher", "collector", "", http.StatusUnauthorized},
		"unknown collector":            {"rancher", "unknown", testCollectorSecret, http.StatusUnauthorized},
		"dataset of another collector": {"nodejs", "collector", testCollectorSecret, http.StatusForbidden},
	} {
		t.Run(name, func(t *testing.T) {
			path := "/datasets/" + tc.dataset + "/statements"
			assert.Equal(t, tc.status, serve(e, collectorRequest(http.MethodPost, path, string(body), tc.collectorID, tc.secret)).Code)
			assert.Equal(t, tc.status, serve(e, collectorRequest(http.MethodGet, path, "", tc.collectorID, tc.secret)).Code)
			assert.Equal(t, tc.status, serve(e, collectorRequest(http.MethodDelete, path+"/"+uuid.NewString(), "", tc.collectorID, tc.secret)).Code)
		})
	}

	stored, err := database.GetAll[database.DatasetPathPatternStatement](db)
	require.NoError(t, err)
	assert.Empty(t, stored)
}

func TestQueryDatasets_FindsStatementsByPurlInEveryVersion(t *testing.T) {
	e, db := setupDatasetRoutes(t)
	createDatasetStatement(t, e, "rancher", rancherStatement("CVE-2026-1001", "pkg:golang/lambda-time@*", "*", "pkg:golang/stdlib@v1.24.11"))
	createDatasetStatement(t, e, "rancher", rancherStatement("CVE-2026-1002", "pkg:golang/lambda-time@*", "*"))
	createDatasetStatement(t, e, "rancher", rancherStatement("CVE-2026-1003", "pkg:npm/lib@1.0.0"))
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

func TestGetLatestDatasetTimestamp(t *testing.T) {
	e, _ := setupDatasetRoutes(t)
	latest := func() schemas.DatasetTimestamp {
		response := serve(e, collectorRequest(http.MethodGet, "/datasets/rancher/statements/latest-timestamp", "", "collector", testCollectorSecret))
		require.Equal(t, http.StatusOK, response.Code)
		var timestamp schemas.DatasetTimestamp
		require.NoError(t, json.Unmarshal(response.Body.Bytes(), &timestamp))
		return timestamp
	}
	assert.Nil(t, latest().Timestamp, "an empty dataset has no timestamp")

	newest := time.Date(2026, 12, 2, 13, 0, 0, 0, time.UTC)
	for i, timestamp := range []*time.Time{new(newest.Add(-time.Hour)), new(newest), nil} {
		statement := rancherStatement(fmt.Sprintf("CVE-2026-100%d", i), "pkg:npm/lib@1.0.0")
		statement.Timestamp = timestamp
		createDatasetStatement(t, e, "rancher", statement)
	}

	require.NotNil(t, latest().Timestamp)
	assert.True(t, newest.Equal(*latest().Timestamp))
}
