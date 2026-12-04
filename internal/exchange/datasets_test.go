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

func createDatasetStatements(t *testing.T, e *echo.Echo, dataset string, statements ...schemas.PathPatternVEXStatement) []schemas.DatasetStatement {
	t.Helper()
	body, err := json.Marshal(statements)
	require.NoError(t, err)
	response := serve(e, collectorRequest(http.MethodPost, "/datasets/"+dataset+"/statements", string(body), "collector", testCollectorSecret))
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	var created []schemas.DatasetStatement
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &created))
	return created
}

func createDatasetStatement(t *testing.T, e *echo.Echo, dataset string, statement schemas.PathPatternVEXStatement) schemas.DatasetStatement {
	t.Helper()
	created := createDatasetStatements(t, e, dataset, statement)
	require.Len(t, created, 1)
	return created[0]
}

func storedDatasetStatements(t *testing.T, db *gorm.DB) []database.DatasetPathPatternStatement {
	t.Helper()
	stored, err := database.GetAll[database.DatasetPathPatternStatement](db)
	require.NoError(t, err)
	return stored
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
	e, db := setupDatasetRoutes(t)
	tooConfident := rancherStatement("CVE-2026-1001", "pkg:npm/lib@1.0.0")
	tooConfident.Confidence = new(1.5)
	for name, statement := range map[string]schemas.PathPatternVEXStatement{
		"purl without version":  rancherStatement("CVE-2026-1001", "pkg:golang/lambda-time", "*"),
		"pattern without purl":  rancherStatement("CVE-2026-1001", "*"),
		"missing justification": {Vulnerability: "CVE-2026-1001", PathPattern: schemas.PathPattern{"pkg:npm/lib@1.0.0"}, Status: schemas.StatusNotAffected},
		"confidence above 1":    tooConfident,
	} {
		t.Run(name, func(t *testing.T) {
			body, _ := json.Marshal([]schemas.PathPatternVEXStatement{rancherStatement("CVE-2026-1002", "pkg:npm/lib@1.0.0"), statement})
			response := serve(e, collectorRequest(http.MethodPost, "/datasets/rancher/statements", string(body), "collector", testCollectorSecret))
			assert.Equal(t, http.StatusBadRequest, response.Code)
			assert.Empty(t, storedDatasetStatements(t, db), "a request with an invalid statement stores nothing")
		})
	}
}

func TestCreateDatasetStatements_KeepsTheConfidenceOfTheStatement(t *testing.T) {
	e, db := setupDatasetRoutes(t)
	statement := rancherStatement("CVE-2026-1001", "pkg:npm/lib@1.0.0")
	statement.Confidence = new(0.8)

	created := createDatasetStatement(t, e, "rancher", statement)

	assert.Equal(t, new(0.8), created.Statement.Confidence)
	assert.Equal(t, new(0.8), storedDatasetStatements(t, db)[0].Confidence)
}

func TestCreateDatasetStatements_StatementsThatAreEqualAfterTheNormalizationAreStoredOnce(t *testing.T) {
	e, _ := setupDatasetRoutes(t)
	encoded := rancherStatement("CVE-2026-1001", "pkg:golang/app@*", "*", "pkg:golang/golang.org%2Fx%2Fcrypto@v0.48.0")
	decoded := rancherStatement("CVE-2026-1001", "pkg:golang/app@*", "*", "*", "pkg:golang/golang.org/x/crypto@v0.48.0")
	decoded.Status = schemas.StatusAffected
	decoded.Justification = nil
	decoded.ActionStatement = new("upgrade")

	created := createDatasetStatements(t, e, "rancher", encoded, decoded)

	require.Len(t, created, 1)
	assert.Equal(t, schemas.PathPattern{"pkg:golang/app@*", "*", "pkg:golang/golang.org/x/crypto@v0.48.0"}, created[0].Statement.PathPattern)
	assert.Equal(t, schemas.StatusAffected, created[0].Statement.Status, "the last statement wins")
}

func TestPruneDatasetStatements_DeletesTheStatementsNotImportedSinceTheFirstBatch(t *testing.T) {
	e, db := setupDatasetRoutes(t)
	createDatasetStatements(t, e, "rancher",
		rancherStatement("CVE-2026-1001", "pkg:npm/lib@1.0.0"),
		rancherStatement("CVE-2026-1002", "pkg:npm/lib@1.0.0"),
	)
	firstBatch := createDatasetStatements(t, e, "rancher", rancherStatement("CVE-2026-1002", "pkg:npm/lib@1.0.0"))
	createDatasetStatements(t, e, "rancher", rancherStatement("CVE-2026-1003", "pkg:npm/lib@1.0.0"))

	body, _ := json.Marshal(PruneRequest{ImportedBefore: firstBatch[0].Statement.ImportTime})
	response := serve(e, collectorRequest(http.MethodPost, "/datasets/rancher/statements/prune", string(body), "collector", testCollectorSecret))

	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	var result PruneResult
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &result))
	assert.Equal(t, int64(1), result.Deleted)
	var remaining []string
	for _, statement := range storedDatasetStatements(t, db) {
		remaining = append(remaining, statement.Vulnerability)
	}
	assert.ElementsMatch(t, []string{"CVE-2026-1002", "CVE-2026-1003"}, remaining, "the statements of the first batch are kept, the import time survives the round trip")
}

func TestPruneDatasetStatements_RequiresImportedBefore(t *testing.T) {
	e, db := setupDatasetRoutes(t)
	createDatasetStatement(t, e, "rancher", rancherStatement("CVE-2026-1001", "pkg:npm/lib@1.0.0"))

	response := serve(e, collectorRequest(http.MethodPost, "/datasets/rancher/statements/prune", `{}`, "collector", testCollectorSecret))

	assert.Equal(t, http.StatusBadRequest, response.Code)
	assert.Len(t, storedDatasetStatements(t, db), 1)
}

func TestDeleteDatasetStatements(t *testing.T) {
	e, db := setupDatasetRoutes(t)
	created := createDatasetStatements(t, e, "rancher",
		rancherStatement("CVE-2026-1001", "pkg:npm/lib@1.0.0"),
		rancherStatement("CVE-2026-1002", "pkg:npm/lib@1.0.0"),
		rancherStatement("CVE-2026-1003", "pkg:npm/lib@1.0.0"),
	)
	deleteStatements := func(ids ...string) (int, DeletedDatasetStatements) {
		body, _ := json.Marshal(ids)
		response := serve(e, collectorRequest(http.MethodPost, "/datasets/rancher/statements/delete", string(body), "collector", testCollectorSecret))
		var deleted DeletedDatasetStatements
		_ = json.Unmarshal(response.Body.Bytes(), &deleted)
		return response.Code, deleted
	}

	code, deleted := deleteStatements(created[0].ID, created[1].ID, uuid.NewString())
	assert.Equal(t, http.StatusOK, code)
	assert.Equal(t, int64(2), deleted.Deleted, "unknown ids are ignored")

	code, _ = deleteStatements("not-a-uuid")
	assert.Equal(t, http.StatusBadRequest, code)

	remaining := storedDatasetStatements(t, db)
	require.Len(t, remaining, 1)
	assert.Equal(t, created[2].ID, remaining[0].ID.String())
}

func TestSecurity_DatasetStatements_RequireCollectorOfTheDataset(t *testing.T) {
	e, db := setupDatasetRoutes(t)
	body, _ := json.Marshal([]schemas.PathPatternVEXStatement{rancherStatement("CVE-2026-1001", "pkg:npm/lib@1.0.0")})
	ids, _ := json.Marshal([]string{uuid.NewString()})
	prune, _ := json.Marshal(PruneRequest{ImportedBefore: time.Now().Add(time.Hour)})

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
			assert.Equal(t, tc.status, serve(e, collectorRequest(http.MethodGet, path+"/latest-timestamp", "", tc.collectorID, tc.secret)).Code)
			assert.Equal(t, tc.status, serve(e, collectorRequest(http.MethodPost, path+"/prune", string(prune), tc.collectorID, tc.secret)).Code)
			assert.Equal(t, tc.status, serve(e, collectorRequest(http.MethodPost, path+"/delete", string(ids), tc.collectorID, tc.secret)).Code)
		})
	}

	stored, err := database.GetAll[database.DatasetPathPatternStatement](db)
	require.NoError(t, err)
	assert.Empty(t, stored)
}

// signedQuery posts the query as a registered instance and decodes the page
func signedQuery[Page any](t *testing.T, e *echo.Echo, db *gorm.DB, path string, query any) Page {
	t.Helper()
	privateKey, publicKey := generateKey(t)
	createRegisteredInstance(t, db, publicKey, false)
	body, err := json.Marshal(query)
	require.NoError(t, err)
	request := newRequest(http.MethodPost, path, string(body))
	signRequest(t, privateKey, publicKey, request)
	response := serve(e, request)
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	var page Page
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &page))
	return page
}

func TestQueryDatasets_FindsStatementsByPurlInEveryVersionOrByEcosystem(t *testing.T) {
	e, db := setupDatasetRoutes(t)
	createDatasetStatement(t, e, "rancher", rancherStatement("CVE-2026-1001", "pkg:golang/lambda-time@*", "*", "pkg:golang/stdlib@v1.24.11"))
	createDatasetStatement(t, e, "rancher", rancherStatement("CVE-2026-1002", "pkg:golang/lambda-time@*", "*"))
	createDatasetStatement(t, e, "rancher", rancherStatement("CVE-2026-1003", "pkg:npm/lib@1.0.0"))
	query := func(query schemas.DatasetQuery) []string {
		page := signedQuery[schemas.DatasetStatementPage](t, e, db, "/datasets/statements/query", query)
		var vulnerabilities []string
		for _, statement := range page.Statements {
			vulnerabilities = append(vulnerabilities, statement.Statement.Vulnerability)
		}
		return vulnerabilities
	}

	assert.ElementsMatch(t, []string{"CVE-2026-1001", "CVE-2026-1002"}, query(schemas.DatasetQuery{Query: schemas.Query{Purls: []string{"pkg:golang/stdlib@v1.22.0", "pkg:golang/lambda-time@v2.0.0"}}}), "the version is checked by the instance")
	assert.ElementsMatch(t, []string{"CVE-2026-1003"}, query(schemas.DatasetQuery{Query: schemas.Query{Ecosystems: []string{"npm"}}}))
	assert.ElementsMatch(t, []string{"CVE-2026-1003"}, query(schemas.DatasetQuery{Query: schemas.Query{Purls: []string{"pkg:golang/other@v1.0.0"}, Ecosystems: []string{"npm"}}}))
	assert.Empty(t, query(schemas.DatasetQuery{Query: schemas.Query{Ecosystems: []string{"golang"}}, Datasets: []string{"nodejs"}}))
}

func TestQueryDatasets_Pages(t *testing.T) {
	e, db := setupDatasetRoutes(t)
	for _, vulnerability := range []string{"CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1003"} {
		createDatasetStatement(t, e, "rancher", rancherStatement(vulnerability, "pkg:npm/lib@1.0.0"))
	}

	first := signedQuery[schemas.DatasetStatementPage](t, e, db, "/datasets/statements/query", schemas.DatasetQuery{Query: schemas.Query{Ecosystems: []string{"npm"}, Limit: 2}})
	require.Len(t, first.Statements, 2)
	second := signedQuery[schemas.DatasetStatementPage](t, e, db, "/datasets/statements/query", schemas.DatasetQuery{Query: schemas.Query{Ecosystems: []string{"npm"}, Limit: 2, Cursor: first.NextCursor}})
	require.Len(t, second.Statements, 1)
	assert.Empty(t, second.NextCursor)
}

func TestQueryRecommendations_FindsPathPatternsByPurlOrEcosystemAndEveryCELRecommendation(t *testing.T) {
	server, db := setupServer(t)
	e := echo.New()
	server.RegisterRoutes(e)
	celExpression := testExpression("CVE-2026-2001")
	createVoters(t, db, 3, "cel", celExpression, schemas.StatusNotAffected, 0.5, oldInstance())
	for i, pattern := range []schemas.PathPattern{{"pkg:golang/lambda-time@*", "*", "pkg:golang/stdlib@v1.24.11"}, {"pkg:npm/lib@1.0.0"}, {"pkg:npm/other@1.0.0"}} {
		for j := range 3 {
			instance := createInstance(t, db, fmt.Sprintf("voter-%d-%d", i, j), 0.5, oldInstance())
			statement := database.NewCrowdsourcedPathPatternStatement(instance.ID, rancherStatement(fmt.Sprintf("CVE-2026-100%d", i), pattern...))
			require.NoError(t, db.Create(&statement).Error)
		}
	}
	require.NoError(t, server.UpdateRecommendations())
	query := func(query schemas.Query) schemas.RecommendationPage {
		return signedQuery[schemas.RecommendationPage](t, e, db, "/recommendations/query", query)
	}
	found := func(page schemas.RecommendationPage) []string {
		var found []string
		for _, recommendation := range page.Recommendations {
			if recommendation.PathPatternStatement != nil {
				found = append(found, recommendation.PathPatternStatement.Vulnerability)
			} else {
				found = append(found, recommendation.CELStatement.CELExpression)
			}
		}
		return found
	}

	assert.ElementsMatch(t, []string{"CVE-2026-1000", celExpression}, found(query(schemas.Query{Purls: []string{"pkg:golang/stdlib@v1.22.0"}})))
	assert.ElementsMatch(t, []string{"CVE-2026-1001", "CVE-2026-1002", celExpression}, found(query(schemas.Query{Ecosystems: []string{"npm"}})))

	first := query(schemas.Query{Ecosystems: []string{"npm"}, Limit: 1})
	require.Len(t, first.Recommendations, 2, "one path pattern recommendation and the CEL recommendation")
	second := query(schemas.Query{Ecosystems: []string{"npm"}, Limit: 1, Cursor: first.NextCursor})
	assert.Len(t, found(second), 1, "the CEL recommendations are only on the first page")
	assert.NotContains(t, found(second), celExpression)
}

func TestSecurity_QueriesRequireSignedInstance(t *testing.T) {
	e, _ := setupDatasetRoutes(t)
	for _, path := range []string{"/datasets/statements/query", "/recommendations/query"} {
		response := serve(e, newRequest(http.MethodPost, path, `{"purls":["pkg:npm/lib@1.0.0"]}`))
		assert.Equal(t, http.StatusUnauthorized, response.Code, path)
	}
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
