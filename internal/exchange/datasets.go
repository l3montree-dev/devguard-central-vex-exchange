package exchange

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database"
	"github.com/l3montree-dev/devguard-central-vex-exchange/normalize"
	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
	"github.com/labstack/echo/v4"
)

const (
	MaximumPurlsPerQuery = 100_000
	defaultPageSize      = 1000
	maximumPageSize      = 10_000
)

func datasetOfCollector(ctx echo.Context) (string, error) {
	collector := ctx.Get("collector").(CollectorConfig)
	dataset := ctx.Param("dataset")
	if !slices.Contains(collector.Datasets, dataset) {
		return "", echo.NewHTTPError(http.StatusForbidden, "collector may not publish this dataset")
	}
	return dataset, nil
}

func toDatasetStatement(statement database.DatasetPathPatternStatement) schemas.DatasetStatement {
	return schemas.DatasetStatement{ID: statement.ID.String(), Statement: statement.PathPatternVEXStatement}
}

// CreateDatasetStatements godoc
//
//	@ID				createDatasetStatements
//	@Summary		Add statements to a dataset
//	@Description	Normalizes the statements and stores them in one transaction. A statement with the same vulnerability and path pattern as a stored one updates it. If one statement is invalid, none is stored.
//	@Tags			datasets
//	@Accept			json
//	@Produce		json
//	@Param			dataset			path		string								true	"dataset"
//	@Param			X-Collector-ID	header		string								true	"id of the collector"
//	@Param			statements		body		[]schemas.PathPatternVEXStatement	true	"at most 10000 statements, dataset and import_time are set by the exchange"
//	@Success		200				{array}		schemas.DatasetStatement
//	@Failure		400				{object}	ErrorResponse
//	@Failure		401				{object}	ErrorResponse
//	@Failure		403				{object}	ErrorResponse
//	@Security		CollectorSecret
//	@Router			/datasets/{dataset}/statements [post]
func (server *Server) CreateDatasetStatements(ctx echo.Context) error {
	dataset, err := datasetOfCollector(ctx)
	if err != nil {
		return err
	}

	var statements []schemas.PathPatternVEXStatement
	if err := ctx.Bind(&statements); err != nil {
		return echo.NewHTTPError(http.StatusBadRequest, "invalid request body").WithInternal(err)
	}
	if len(statements) > maximumPageSize {
		return echo.NewHTTPError(http.StatusBadRequest, fmt.Sprintf("at most %d statements per request", maximumPageSize))
	}

	// postgres stores microseconds, the import time a collector prunes with has to match the stored one
	importTime := time.Now().Truncate(time.Microsecond)
	datasetStatements := make([]database.DatasetPathPatternStatement, 0, len(statements))
	indexOfID := make(map[uuid.UUID]int, len(statements))
	for i, statement := range statements {
		datasetStatement, err := validDatasetStatement(dataset, statement, importTime)
		if err != nil {
			return echo.NewHTTPError(http.StatusBadRequest, fmt.Sprintf("statement %d: %s", i, err))
		}
		// statements that only differ before the normalization are the same statement, the last one wins
		if index, ok := indexOfID[datasetStatement.ID]; ok {
			datasetStatements[index] = datasetStatement
			continue
		}
		indexOfID[datasetStatement.ID] = len(datasetStatements)
		datasetStatements = append(datasetStatements, datasetStatement)
	}

	if err := database.UpsertDatasetPathPatternStatements(server.db, datasetStatements); err != nil {
		slog.Error("could not store dataset statements", "dataset", dataset, "err", err)
		return echo.NewHTTPError(http.StatusInternalServerError, "internal server error")
	}
	stored := make([]schemas.DatasetStatement, len(datasetStatements))
	for i, statement := range datasetStatements {
		stored[i] = toDatasetStatement(statement)
	}
	return ctx.JSON(http.StatusOK, stored)
}

// GetLatestDatasetTimestamp godoc
//
//	@ID				getLatestDatasetTimestamp
//	@Summary		Get the latest timestamp of a dataset
//	@Description	Returns the latest timestamp of the statements of a dataset. A collector only has to send the statements that are not older.
//	@Tags			datasets
//	@Produce		json
//	@Param			dataset			path		string	true	"dataset"
//	@Param			X-Collector-ID	header		string	true	"id of the collector"
//	@Success		200				{object}	schemas.DatasetTimestamp
//	@Failure		401				{object}	ErrorResponse
//	@Failure		403				{object}	ErrorResponse
//	@Security		CollectorSecret
//	@Router			/datasets/{dataset}/statements/latest-timestamp [get]
func (server *Server) GetLatestDatasetTimestamp(ctx echo.Context) error {
	dataset, err := datasetOfCollector(ctx)
	if err != nil {
		return err
	}
	latest, err := database.LatestDatasetTimestamp(server.db, dataset)
	if err != nil {
		slog.Error("could not get the latest dataset timestamp", "dataset", dataset, "err", err)
		return echo.NewHTTPError(http.StatusInternalServerError, "internal server error")
	}
	return ctx.JSON(http.StatusOK, schemas.DatasetTimestamp{Timestamp: latest})
}

type DeletedDatasetStatements struct {
	Deleted int64 `json:"deleted" validate:"required"`
}

// DeleteDatasetStatements godoc
//
//	@ID				deleteDatasetStatements
//	@Summary		Delete statements of a dataset
//	@Description	Deletes the statements with the ids in one transaction. Ids that are not in the dataset are ignored, they may have been deleted in the meantime.
//	@Tags			datasets
//	@Accept			json
//	@Produce		json
//	@Param			dataset			path		string		true	"dataset"
//	@Param			X-Collector-ID	header		string		true	"id of the collector"
//	@Param			ids				body		[]string	true	"at most 10000 statement ids"
//	@Success		200				{object}	DeletedDatasetStatements
//	@Failure		400				{object}	ErrorResponse
//	@Failure		401				{object}	ErrorResponse
//	@Failure		403				{object}	ErrorResponse
//	@Security		CollectorSecret
//	@Router			/datasets/{dataset}/statements/delete [post]
func (server *Server) DeleteDatasetStatements(ctx echo.Context) error {
	dataset, err := datasetOfCollector(ctx)
	if err != nil {
		return err
	}

	var values []string
	if err := ctx.Bind(&values); err != nil {
		return echo.NewHTTPError(http.StatusBadRequest, "invalid request body").WithInternal(err)
	}
	if len(values) > maximumPageSize {
		return echo.NewHTTPError(http.StatusBadRequest, fmt.Sprintf("at most %d ids per request", maximumPageSize))
	}
	ids := make([]uuid.UUID, len(values))
	for i, value := range values {
		if ids[i], err = uuid.Parse(value); err != nil {
			return echo.NewHTTPError(http.StatusBadRequest, fmt.Sprintf("invalid id %q", value))
		}
	}

	deleted, err := database.DeleteDatasetPathPatternStatements(server.db, dataset, ids)
	if err != nil {
		slog.Error("could not delete dataset statements", "dataset", dataset, "err", err)
		return echo.NewHTTPError(http.StatusInternalServerError, "internal server error")
	}
	return ctx.JSON(http.StatusOK, DeletedDatasetStatements{Deleted: deleted})
}

type PruneRequest struct {
	ImportedBefore time.Time `json:"imported_before" validate:"required" format:"date-time"`
}

type PruneResult struct {
	Deleted int64 `json:"deleted" validate:"required"`
}

// PruneDatasetStatements godoc
//
//	@ID				pruneDatasetStatements
//	@Summary		Delete the statements of a dataset that were not imported since a point in time
//	@Description	A collector that wants to remove the statements its sources no longer contain sends all statements again and then prunes the ones imported before the import_time of its first batch. The dataset stays complete in the meantime, and a run that fails before the prune deletes nothing.
//	@Tags			datasets
//	@Accept			json
//	@Produce		json
//	@Param			dataset			path		string			true	"dataset"
//	@Param			X-Collector-ID	header		string			true	"id of the collector"
//	@Param			request			body		PruneRequest	true	"use an import_time returned by the exchange, the clocks of collector and exchange may differ"
//	@Success		200				{object}	PruneResult
//	@Failure		400				{object}	ErrorResponse
//	@Failure		401				{object}	ErrorResponse
//	@Failure		403				{object}	ErrorResponse
//	@Security		CollectorSecret
//	@Router			/datasets/{dataset}/statements/prune [post]
func (server *Server) PruneDatasetStatements(ctx echo.Context) error {
	dataset, err := datasetOfCollector(ctx)
	if err != nil {
		return err
	}

	var request PruneRequest
	if err := ctx.Bind(&request); err != nil {
		return echo.NewHTTPError(http.StatusBadRequest, "invalid request body").WithInternal(err)
	}
	if request.ImportedBefore.IsZero() {
		return echo.NewHTTPError(http.StatusBadRequest, "imported_before is required")
	}

	deleted, err := database.DeleteDatasetPathPatternStatementsImportedBefore(server.db, dataset, request.ImportedBefore)
	if err != nil {
		slog.Error("could not prune dataset statements", "dataset", dataset, "err", err)
		return echo.NewHTTPError(http.StatusInternalServerError, "internal server error")
	}
	slog.Info("pruned dataset", "dataset", dataset, "imported_before", request.ImportedBefore, "deleted", deleted)
	return ctx.JSON(http.StatusOK, PruneResult{Deleted: deleted})
}

func validDatasetStatement(dataset string, statement schemas.PathPatternVEXStatement, importTime time.Time) (database.DatasetPathPatternStatement, error) {
	statement = normalize.PathPatternStatement(statement)
	statement.Dataset = &dataset
	statement.ImportTime = importTime
	if err := schemas.ValidatePathPatternVEXStatement(statement); err != nil {
		return database.DatasetPathPatternStatement{}, err
	}
	datasetStatement, ok := database.NewDatasetPathPatternStatement(statement)
	if !ok {
		return database.DatasetPathPatternStatement{}, errors.New("the path pattern contains no purl")
	}
	return datasetStatement, nil
}

type parsedQuery struct {
	purlsWithoutVersion []string
	ecosystems          []string
	after               uuid.UUID
	limit               int
}

func parseQuery(query schemas.Query) (parsedQuery, error) {
	if len(query.Purls) > MaximumPurlsPerQuery {
		return parsedQuery{}, echo.NewHTTPError(http.StatusBadRequest, "too many purls")
	}
	parsed := parsedQuery{ecosystems: query.Ecosystems, limit: defaultPageSize}
	if query.Limit != 0 {
		if query.Limit < 0 || query.Limit > maximumPageSize {
			return parsedQuery{}, echo.NewHTTPError(http.StatusBadRequest, "invalid limit")
		}
		parsed.limit = query.Limit
	}
	if query.Cursor != "" {
		after, err := uuid.Parse(query.Cursor)
		if err != nil {
			return parsedQuery{}, echo.NewHTTPError(http.StatusBadRequest, "invalid cursor")
		}
		parsed.after = after
	}

	seen := make(map[string]struct{}, len(query.Purls))
	for _, purl := range query.Purls {
		_, purlWithoutVersion, _, ok := schemas.PathElement(purl).Split()
		if _, duplicate := seen[purlWithoutVersion]; !ok || duplicate {
			continue
		}
		seen[purlWithoutVersion] = struct{}{}
		parsed.purlsWithoutVersion = append(parsed.purlsWithoutVersion, purlWithoutVersion)
	}
	return parsed, nil
}

// QueryDatasets godoc
//
//	@ID				queryDatasets
//	@Summary		Query the statements of the datasets about purls or ecosystems
//	@Description	Returns the dataset statements whose path pattern ends with one of the purls in any version, or with a purl of one of the ecosystems, one page at a time. The instance checks the version constraints of the path patterns itself.
//	@Tags			datasets
//	@Accept			json
//	@Produce		json
//	@Param			query	body		schemas.DatasetQuery	true	"at most 100000 purls, a page has at most 10000 statements"
//	@Success		200		{object}	schemas.DatasetStatementPage
//	@Failure		400		{object}	ErrorResponse
//	@Failure		401		{object}	ErrorResponse
//	@Security		InstanceSignature
//	@Router			/datasets/statements/query [post]
func (server *Server) QueryDatasets(ctx echo.Context) error {
	var query schemas.DatasetQuery
	if err := ctx.Bind(&query); err != nil {
		return echo.NewHTTPError(http.StatusBadRequest, "invalid request body").WithInternal(err)
	}
	parsed, err := parseQuery(query.Query)
	if err != nil {
		return err
	}

	statements, err := database.QueryDatasetStatements(server.db, parsed.purlsWithoutVersion, parsed.ecosystems, query.Datasets, parsed.after, parsed.limit)
	if err != nil {
		slog.Error("could not query dataset statements", "err", err)
		return echo.NewHTTPError(http.StatusInternalServerError, "internal server error")
	}

	page := schemas.DatasetStatementPage{Statements: make([]schemas.DatasetStatement, 0, len(statements))}
	for _, statement := range statements {
		page.Statements = append(page.Statements, toDatasetStatement(statement))
	}
	if len(statements) == parsed.limit {
		page.NextCursor = statements[len(statements)-1].ID.String()
	}
	return ctx.JSON(http.StatusOK, page)
}
