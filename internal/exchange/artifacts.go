package exchange

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/l3montree-dev/devguard-central-vex-exchange/artifact"
	"github.com/l3montree-dev/devguard-central-vex-exchange/internal/database"
	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
	"github.com/labstack/echo/v4"
)

const (
	ArtifactDaemonInterval = 12 * time.Hour

	recommendationsArchive = "recommendations"
	datasetArchivePrefix   = "datasets/"
	archiveExtension       = ".tar.zst"
	diffExtension          = ".diff" + archiveExtension
	signatureExtension     = ".sig"
)

// no dots, so the archive of a dataset can neither leave its directory nor be mistaken for the diff of another one
var validDatasetName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*$`)

type publishedArchive struct {
	version   string
	signature string
	diff      *publishedDiff
}

type publishedDiff struct {
	fromVersion string
	signature   string
}

func (server *Server) archivePath(name string) string {
	return filepath.Join(server.artifactDir, name+archiveExtension)
}

func (server *Server) diffPath(name string) string {
	return filepath.Join(server.artifactDir, name+diffExtension)
}

func (server *Server) RunArtifactDaemon() {
	ticker := time.NewTicker(ArtifactDaemonInterval)
	defer ticker.Stop()

	for {
		start := time.Now()
		if err := server.PublishArtifacts(); err != nil {
			// the daemon keeps running and tries again in the next interval
			slog.Error("could not publish artifacts", "err", err)
		} else {
			slog.Info("published artifacts", "duration", time.Since(start))
		}
		<-ticker.C
	}
}

// so the archives of a previous run are served before the daemon publishes again
func (server *Server) LoadArtifacts() error {
	names := []string{recommendationsArchive}
	entries, err := os.ReadDir(filepath.Join(server.artifactDir, datasetArchivePrefix))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("could not read the dataset archives: %w", err)
	}
	for _, entry := range entries {
		dataset, ok := strings.CutSuffix(entry.Name(), archiveExtension)
		if ok && validDatasetName.MatchString(dataset) {
			names = append(names, datasetArchivePrefix+dataset)
		}
	}

	archives := make(map[string]publishedArchive, len(names))
	for _, name := range names {
		archive, ok, err := server.loadArchive(name)
		if err != nil {
			return fmt.Errorf("could not load archive %s: %w", name, err)
		}
		if ok {
			archives[name] = archive
		}
	}

	server.artifactsMutex.Lock()
	defer server.artifactsMutex.Unlock()
	server.archives = archives
	return nil
}

func (server *Server) loadArchive(name string) (publishedArchive, bool, error) {
	version, err := archiveVersion(server.archivePath(name))
	if errors.Is(err, os.ErrNotExist) {
		return publishedArchive{}, false, nil
	}
	if err != nil {
		return publishedArchive{}, false, err
	}
	archive := publishedArchive{version: version}
	if archive.signature, err = readSignature(server.archivePath(name)); err != nil {
		return publishedArchive{}, false, err
	}

	diffPath := server.diffPath(name)
	if _, err := os.Stat(diffPath); errors.Is(err, os.ErrNotExist) {
		return archive, true, nil
	}
	dir, err := os.MkdirTemp("", "exchange-diff-")
	if err != nil {
		return publishedArchive{}, false, err
	}
	defer os.RemoveAll(dir)
	if err := artifact.UntarZst(diffPath, dir); err != nil {
		return publishedArchive{}, false, err
	}
	integrity, err := artifact.ReadIntegrity(dir)
	if err != nil {
		return publishedArchive{}, false, err
	}
	signature, err := readSignature(diffPath)
	if err != nil {
		return publishedArchive{}, false, err
	}
	archive.diff = &publishedDiff{fromVersion: integrity.FromVersion, signature: signature}
	return archive, true, nil
}

// an archive whose content did not change stays untouched, so the instances can skip the download
func (server *Server) PublishArtifacts() error {
	if err := os.MkdirAll(filepath.Join(server.artifactDir, datasetArchivePrefix), 0o755); err != nil {
		return fmt.Errorf("could not create the artifact directory: %w", err)
	}

	datasets, err := database.DatasetsWithStatements(server.db)
	if err != nil {
		return fmt.Errorf("could not list the datasets: %w", err)
	}
	var errs []error
	published := make(map[string]struct{}, len(datasets))
	for _, dataset := range datasets {
		if !validDatasetName.MatchString(dataset) {
			slog.Warn("dataset name cannot be published as a file", "dataset", dataset)
			continue
		}
		name := datasetArchivePrefix + dataset
		published[name] = struct{}{}
		if err := server.publishDataset(name, dataset); err != nil {
			errs = append(errs, fmt.Errorf("dataset %s: %w", dataset, err))
		}
	}
	if err := server.removeArchivesExcept(published); err != nil {
		errs = append(errs, err)
	}

	if err := server.publishRecommendations(); err != nil {
		errs = append(errs, fmt.Errorf("recommendations: %w", err))
	}
	return errors.Join(errs...)
}

// a prune run of a collector renews every import time, with it the archive and its diff would change completely
// although the data did not
func (server *Server) publishDataset(name, dataset string) error {
	statements, err := database.GetDatasetStatements(server.db, dataset)
	if err != nil {
		return fmt.Errorf("could not load the statements: %w", err)
	}
	for i := range statements {
		statements[i].ImportTime = time.Time{}
	}
	return publishArchive(server, name, artifact.DatasetStatementsFile, statements, artifact.StatementsIntegrity(statements), artifact.KeyOfStatement)
}

func (server *Server) publishRecommendations() error {
	pathPatternRecommendations, celRecommendations, err := database.GetRecommendations(server.db)
	if err != nil {
		return fmt.Errorf("could not load the recommendations: %w", err)
	}
	recommendations := make([]schemas.VEXRecommendation, 0, len(pathPatternRecommendations)+len(celRecommendations))
	for _, recommendation := range pathPatternRecommendations {
		recommendation.ImportTime = time.Time{}
		recommendations = append(recommendations, recommendation.ToSchema())
	}
	for _, recommendation := range celRecommendations {
		recommendation.ImportTime = time.Time{}
		recommendations = append(recommendations, recommendation.ToSchema())
	}
	return publishArchive(server, recommendationsArchive, artifact.RecommendationsFile, recommendations, artifact.RecommendationsIntegrity(recommendations), artifact.KeyOfRecommendation)
}

// the archives are built next to their destination, a rename within one file system is atomic
func publishArchive[T any](server *Server, name, itemsFile string, items []T, table artifact.TableIntegrity, key func(T) artifact.StatementKey) error {
	dir, err := os.MkdirTemp(server.artifactDir, ".publish-")
	if err != nil {
		return fmt.Errorf("could not create a temporary directory: %w", err)
	}
	defer os.RemoveAll(dir)

	// no import timestamp, an archive of the same content has to be the same
	archivePath, err := writeArchive(filepath.Join(dir, "archive"), artifact.Integrity{TableIntegrity: []artifact.TableIntegrity{table}}, gobFile(itemsFile, items))
	if err != nil {
		return err
	}
	version, err := archiveVersion(archivePath)
	if err != nil {
		return err
	}

	server.artifactsMutex.RLock()
	previous, hasPrevious := server.archives[name]
	server.artifactsMutex.RUnlock()
	if hasPrevious && previous.version == version {
		return server.resign(name, previous)
	}

	next := publishedArchive{version: version}
	var diffPath string
	if hasPrevious {
		previousItems, err := readArchiveItems[T](server.archivePath(name), filepath.Join(dir, "previous"), itemsFile)
		if err != nil {
			return fmt.Errorf("could not read the previous version: %w", err)
		}
		upserted, deleted := artifact.Diff(previousItems, items, key)
		integrity := artifact.Integrity{TableIntegrity: []artifact.TableIntegrity{table}, FromVersion: previous.version}
		if diffPath, err = writeArchive(filepath.Join(dir, "diff"), integrity, gobFile(artifact.UpsertedFile, upserted), gobFile(artifact.DeletedFile, deleted)); err != nil {
			return err
		}
		next.diff = &publishedDiff{fromVersion: previous.version}
	}

	if next.signature, err = server.sign(archivePath); err != nil {
		return err
	}
	if next.diff != nil {
		if next.diff.signature, err = server.sign(diffPath); err != nil {
			return err
		}
	}

	server.artifactsMutex.Lock()
	defer server.artifactsMutex.Unlock()
	if err := installArchive(diffPath, server.diffPath(name), next.diff.signatureOrEmpty()); err != nil {
		return err
	}
	if err := installArchive(archivePath, server.archivePath(name), next.signature); err != nil {
		return err
	}
	server.archives[name] = next
	return nil
}

func (diff *publishedDiff) signatureOrEmpty() string {
	if diff == nil {
		return ""
	}
	return diff.signature
}

// the content is unchanged, but a signing key may have been added or removed since
func (server *Server) resign(name string, archive publishedArchive) error {
	if (archive.signature != "") == (server.signingKey != nil) {
		return nil
	}
	var err error
	if archive.signature, err = server.sign(server.archivePath(name)); err != nil {
		return err
	}
	if archive.diff != nil {
		diff := *archive.diff
		if diff.signature, err = server.sign(server.diffPath(name)); err != nil {
			return err
		}
		archive.diff = &diff
	}

	server.artifactsMutex.Lock()
	defer server.artifactsMutex.Unlock()
	if err := writeSignature(server.archivePath(name), archive.signature); err != nil {
		return err
	}
	if archive.diff != nil {
		if err := writeSignature(server.diffPath(name), archive.diff.signature); err != nil {
			return err
		}
	}
	server.archives[name] = archive
	return nil
}

func (server *Server) removeArchivesExcept(published map[string]struct{}) error {
	server.artifactsMutex.Lock()
	defer server.artifactsMutex.Unlock()
	for name := range server.archives {
		if _, ok := published[name]; ok || !strings.HasPrefix(name, datasetArchivePrefix) {
			continue
		}
		if err := installArchive("", server.diffPath(name), ""); err != nil {
			return err
		}
		if err := installArchive("", server.archivePath(name), ""); err != nil {
			return err
		}
		delete(server.archives, name)
		slog.Info("removed the archive of a dataset without statements", "archive", name)
	}
	return nil
}

func (server *Server) sign(path string) (string, error) {
	if server.signingKey == nil {
		return "", nil
	}
	content, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return artifact.Sign(server.signingKey, content)
}

func installArchive(source, destination, signature string) error {
	if source == "" {
		if err := os.Remove(destination); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	} else if err := os.Rename(source, destination); err != nil {
		return fmt.Errorf("could not move the archive into place: %w", err)
	}
	return writeSignature(destination, signature)
}

func writeSignature(archivePath, signature string) error {
	path := archivePath + signatureExtension
	if signature == "" {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	temporary := path + ".tmp"
	if err := os.WriteFile(temporary, []byte(signature), 0o644); err != nil {
		return fmt.Errorf("could not write the signature: %w", err)
	}
	return os.Rename(temporary, path)
}

func readSignature(archivePath string) (string, error) {
	content, err := os.ReadFile(archivePath + signatureExtension)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	return strings.TrimSpace(string(content)), err
}

type archiveFile struct {
	name  string
	items int
	write func(path string) error
}

func gobFile[T any](name string, items []T) archiveFile {
	return archiveFile{name: name, items: len(items), write: func(path string) error { return artifact.WriteGobItems(path, items) }}
}

func writeArchive(dir string, integrity artifact.Integrity, files ...archiveFile) (string, error) {
	if err := os.Mkdir(dir, 0o755); err != nil {
		return "", err
	}
	paths := make([]string, 0, len(files)+1)
	for _, file := range files {
		path := filepath.Join(dir, file.name)
		if err := file.write(path); err != nil {
			return "", err
		}
		fileIntegrity, err := artifact.NewFileIntegrity(path, file.items)
		if err != nil {
			return "", err
		}
		integrity.Files = append(integrity.Files, fileIntegrity)
		paths = append(paths, path)
	}
	integrityPath, err := artifact.WriteIntegrity(dir, integrity)
	if err != nil {
		return "", err
	}
	archivePath := dir + archiveExtension
	if err := artifact.WriteTarZst(archivePath, append(paths, integrityPath)); err != nil {
		return "", err
	}
	return archivePath, nil
}

func readArchiveItems[T any](archivePath, dir, itemsFile string) ([]T, error) {
	if err := artifact.UntarZst(archivePath, dir); err != nil {
		return nil, err
	}
	return artifact.ReadAllGobItems[T](filepath.Join(dir, itemsFile))
}

func archiveVersion(path string) (string, error) {
	integrity, err := artifact.NewFileIntegrity(path, 0)
	return integrity.SHA256, err
}

// ListDatasetArchives godoc
//
//	@ID				listDatasetArchives
//	@Summary		List the datasets with an archive
//	@Description	Returns the datasets the exchange publishes an archive of. The archives are updated every 12 hours.
//	@Tags			artifacts
//	@Produce		json
//	@Success		200	{object}	schemas.DatasetList
//	@Failure		401	{object}	ErrorResponse
//	@Security		InstanceSignature
//	@Router			/artifacts/datasets [get]
func (server *Server) ListDatasetArchives(ctx echo.Context) error {
	server.artifactsMutex.RLock()
	datasets := make([]string, 0, len(server.archives))
	for name := range server.archives {
		if dataset, ok := strings.CutPrefix(name, datasetArchivePrefix); ok {
			datasets = append(datasets, dataset)
		}
	}
	server.artifactsMutex.RUnlock()
	slices.Sort(datasets)
	return ctx.JSON(http.StatusOK, schemas.DatasetList{Datasets: datasets})
}

// GetDatasetArchive godoc
//
//	@ID				getDatasetArchive
//	@Summary		Download the archive of a dataset
//	@Description	A tar.zst archive with the statements of the dataset as gob stream and an integrity file. The ETag is the sha256 of the archive, it only changes with the content. If the exchange signs its archives, the signature is in the X-Artifact-Signature header.
//	@Tags			artifacts
//	@Produce		application/zstd
//	@Param			dataset			path		string	true	"dataset"
//	@Param			If-None-Match	header		string	false	"ETag of the archive the instance has"
//	@Success		200				{string}	string	"the archive"
//	@Header			200				{string}	ETag					"quoted sha256 of the archive"
//	@Header			200				{string}	X-Artifact-Signature	"base64 ECDSA signature of the archive"
//	@Success		304
//	@Failure		401	"unknown instance or invalid signature"
//	@Failure		404	"no archive of the dataset"
//	@Security		InstanceSignature
//	@Router			/artifacts/datasets/{dataset} [get]
func (server *Server) GetDatasetArchive(ctx echo.Context) error {
	return server.serveArchive(ctx, datasetArchivePrefix+ctx.Param("dataset"))
}

// GetDatasetDiff godoc
//
//	@ID				getDatasetDiff
//	@Summary		Download the changes of a dataset since its previous archive
//	@Description	A tar.zst archive with the upserted statements and the keys of the deleted ones as gob streams and an integrity file covering the complete current version. It only exists for the previous version, for any other version the instance downloads the complete archive. The ETag is the version the instance reaches by applying it.
//	@Tags			artifacts
//	@Produce		application/zstd
//	@Param			dataset	path		string	true	"dataset"
//	@Param			from	query		string	true	"ETag of the archive the instance has, without quotes"
//	@Success		200		{string}	string	"the archive"
//	@Header			200		{string}	ETag					"quoted sha256 of the current archive"
//	@Header			200		{string}	X-Artifact-Signature	"base64 ECDSA signature of the diff"
//	@Failure		401		"unknown instance or invalid signature"
//	@Failure		404		"no diff from this version, download the complete archive"
//	@Security		InstanceSignature
//	@Router			/artifacts/datasets/{dataset}/diff [get]
func (server *Server) GetDatasetDiff(ctx echo.Context) error {
	return server.serveDiff(ctx, datasetArchivePrefix+ctx.Param("dataset"))
}

// GetRecommendationsArchive godoc
//
//	@ID				getRecommendationsArchive
//	@Summary		Download the archive of the recommendations
//	@Description	A tar.zst archive with all recommendations as gob stream and an integrity file. The ETag is the sha256 of the archive, it only changes with the content. If the exchange signs its archives, the signature is in the X-Artifact-Signature header.
//	@Tags			artifacts
//	@Produce		application/zstd
//	@Param			If-None-Match	header		string	false	"ETag of the archive the instance has"
//	@Success		200				{string}	string	"the archive"
//	@Header			200				{string}	ETag					"quoted sha256 of the archive"
//	@Header			200				{string}	X-Artifact-Signature	"base64 ECDSA signature of the archive"
//	@Success		304
//	@Failure		401	"unknown instance or invalid signature"
//	@Failure		404	"no archive published yet"
//	@Security		InstanceSignature
//	@Router			/artifacts/recommendations [get]
func (server *Server) GetRecommendationsArchive(ctx echo.Context) error {
	return server.serveArchive(ctx, recommendationsArchive)
}

// GetRecommendationsDiff godoc
//
//	@ID				getRecommendationsDiff
//	@Summary		Download the changes of the recommendations since their previous archive
//	@Description	A tar.zst archive with the upserted recommendations and the keys of the deleted ones as gob streams and an integrity file covering the complete current version. It only exists for the previous version, for any other version the instance downloads the complete archive. The ETag is the version the instance reaches by applying it.
//	@Tags			artifacts
//	@Produce		application/zstd
//	@Param			from	query		string	true	"ETag of the archive the instance has, without quotes"
//	@Success		200		{string}	string	"the archive"
//	@Header			200		{string}	ETag					"quoted sha256 of the current archive"
//	@Header			200		{string}	X-Artifact-Signature	"base64 ECDSA signature of the diff"
//	@Failure		401		"unknown instance or invalid signature"
//	@Failure		404		"no diff from this version, download the complete archive"
//	@Security		InstanceSignature
//	@Router			/artifacts/recommendations/diff [get]
func (server *Server) GetRecommendationsDiff(ctx echo.Context) error {
	return server.serveDiff(ctx, recommendationsArchive)
}

func (server *Server) serveArchive(ctx echo.Context, name string) error {
	server.artifactsMutex.RLock()
	archive, ok := server.archives[name]
	file, err := openArchive(ok, server.archivePath(name))
	server.artifactsMutex.RUnlock()
	if err != nil {
		return err
	}
	defer file.Close()
	return serveFile(ctx, file, archive.version, archive.signature)
}

func (server *Server) serveDiff(ctx echo.Context, name string) error {
	from := ctx.QueryParam("from")
	server.artifactsMutex.RLock()
	archive, ok := server.archives[name]
	ok = ok && archive.diff != nil && from != "" && archive.diff.fromVersion == from
	file, err := openArchive(ok, server.diffPath(name))
	server.artifactsMutex.RUnlock()
	if err != nil {
		return err
	}
	defer file.Close()
	return serveFile(ctx, file, archive.version, archive.diff.signature)
}

// the map holds only the published archives, a name from the request never reaches the file system unchecked
func openArchive(published bool, path string) (*os.File, error) {
	if !published {
		return nil, echo.NewHTTPError(http.StatusNotFound, "no such archive")
	}
	file, err := os.Open(path)
	if err != nil {
		slog.Error("could not open published archive", "path", path, "err", err)
		return nil, echo.NewHTTPError(http.StatusInternalServerError, "internal server error")
	}
	return file, nil
}

func serveFile(ctx echo.Context, file *os.File, version, signature string) error {
	info, err := file.Stat()
	if err != nil {
		slog.Error("could not stat published archive", "err", err)
		return echo.NewHTTPError(http.StatusInternalServerError, "internal server error")
	}
	header := ctx.Response().Header()
	header.Set(echo.HeaderContentType, "application/zstd")
	header.Set("ETag", `"`+version+`"`)
	if signature != "" {
		header.Set(artifact.SignatureHeader, signature)
	}
	http.ServeContent(ctx.Response(), ctx.Request(), "", info.ModTime(), file)
	return nil
}
