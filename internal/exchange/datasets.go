package exchange

import (
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database"
	"github.com/l3montree-dev/devguard-central-vex-exchange/normalize"
	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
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

// ListDatasetStatements godoc
//
//	@ID		listDatasetStatements
//	@Summary		List the statements of a dataset
//	@Description	Returns the statements ordered by id, one page at a time. Pass the next_cursor of a page as cursor to get the next one.
//	@Tags			datasets
//	@Produce		json
//	@Param			dataset	path		string	true	"dataset"
//	@Param			X-Collector-ID	header		string	true	"id of the collector"
//	@Param			cursor	query		string	false	"id the page starts after"
//	@Param			limit	query		int		false	"page size, at most 10000"	default(1000)
//	@Success		200		{object}	schemas.DatasetStatementPage
//	@Failure		400		{object}	ErrorResponse
//	@Failure		401		{object}	ErrorResponse
//	@Failure		403		{object}	ErrorResponse
//	@Security		CollectorSecret
//	@Router			/datasets/{dataset}/statements [get]
func (server *Server) ListDatasetStatements(ctx echo.Context) error {
	dataset, err := datasetOfCollector(ctx)
	if err != nil {
		return err
	}

	var after uuid.UUID
	if cursor := ctx.QueryParam("cursor"); cursor != "" {
		if after, err = uuid.Parse(cursor); err != nil {
			return echo.NewHTTPError(http.StatusBadRequest, "invalid cursor")
		}
	}
	limit := defaultPageSize
	if value := ctx.QueryParam("limit"); value != "" {
		if limit, err = strconv.Atoi(value); err != nil || limit < 1 || limit > maximumPageSize {
			return echo.NewHTTPError(http.StatusBadRequest, "invalid limit")
		}
	}

	statements, err := database.ListDatasetPathPatternStatements(server.db, dataset, after, limit)
	if err != nil {
		slog.Error("could not list dataset statements", "dataset", dataset, "err", err)
		return echo.NewHTTPError(http.StatusInternalServerError, "internal server error")
	}

	page := schemas.DatasetStatementPage{Statements: make([]schemas.DatasetStatement, 0, len(statements))}
	for _, statement := range statements {
		page.Statements = append(page.Statements, toDatasetStatement(statement))
	}
	if len(statements) == limit {
		page.NextCursor = statements[len(statements)-1].ID.String()
	}
	return ctx.JSON(http.StatusOK, page)
}

// CreateDatasetStatement godoc
//
//	@ID		createDatasetStatement
//	@Summary		Add a statement to a dataset
//	@Description	Normalizes the statement and stores it. A statement with the same vulnerability and path pattern is updated instead.
//	@Tags			datasets
//	@Accept			json
//	@Produce		json
//	@Param			dataset		path		string							true	"dataset"
//	@Param			X-Collector-ID		header		string							true	"id of the collector"
//	@Param			statement	body		schemas.PathPatternVEXStatement	true	"statement, dataset and import_time are set by the exchange"
//	@Success		200			{object}	schemas.DatasetStatement
//	@Failure		400			{object}	ErrorResponse
//	@Failure		401			{object}	ErrorResponse
//	@Failure		403			{object}	ErrorResponse
//	@Security		CollectorSecret
//	@Router			/datasets/{dataset}/statements [post]
func (server *Server) CreateDatasetStatement(ctx echo.Context) error {
	dataset, err := datasetOfCollector(ctx)
	if err != nil {
		return err
	}

	var statement schemas.PathPatternVEXStatement
	if err := ctx.Bind(&statement); err != nil {
		return echo.NewHTTPError(http.StatusBadRequest, "invalid request body").WithInternal(err)
	}
	datasetStatement, err := validDatasetStatement(dataset, statement, time.Now())
	if err != nil {
		return echo.NewHTTPError(http.StatusBadRequest, err.Error())
	}

	if err := database.UpsertDatasetPathPatternStatement(server.db, &datasetStatement); err != nil {
		slog.Error("could not store dataset statement", "dataset", dataset, "err", err)
		return echo.NewHTTPError(http.StatusInternalServerError, "internal server error")
	}
	return ctx.JSON(http.StatusOK, toDatasetStatement(datasetStatement))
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

// DeleteDatasetStatement godoc
//
//	@ID	deleteDatasetStatement
//	@Summary	Delete a statement of a dataset
//	@Tags		datasets
//	@Param		dataset	path	string	true	"dataset"
//	@Param		X-Collector-ID	header	string	true	"id of the collector"
//	@Param		id		path	string	true	"statement id"
//	@Success	204
//	@Failure	401	{object}	ErrorResponse
//	@Failure	403	{object}	ErrorResponse
//	@Failure	404	{object}	ErrorResponse
//	@Security	CollectorSecret
//	@Router		/datasets/{dataset}/statements/{id} [delete]
func (server *Server) DeleteDatasetStatement(ctx echo.Context) error {
	dataset, err := datasetOfCollector(ctx)
	if err != nil {
		return err
	}
	id, err := uuid.Parse(ctx.Param("id"))
	if err != nil {
		return echo.NewHTTPError(http.StatusNotFound, "statement not found")
	}

	err = database.DeleteDatasetPathPatternStatement(server.db, dataset, id)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return echo.NewHTTPError(http.StatusNotFound, "statement not found")
	}
	if err != nil {
		slog.Error("could not delete dataset statement", "dataset", dataset, "err", err)
		return echo.NewHTTPError(http.StatusInternalServerError, "internal server error")
	}
	return ctx.NoContent(http.StatusNoContent)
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
