package artifact

import (
	"archive/tar"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type item struct {
	Name  string
	Count int
}

func TestRoundTrip(t *testing.T) {
	dir := t.TempDir()
	items := []item{{"a", 1}, {"b", 2}, {"c", 3}}
	require.NoError(t, WriteGobItems(filepath.Join(dir, "items.gob"), items))
	require.NoError(t, WriteGob(filepath.Join(dir, "object.gob"), map[string]int{"x": 1}))
	archive := filepath.Join(dir, "archive.tar.zst")
	require.NoError(t, WriteTarZst(archive, []string{filepath.Join(dir, "items.gob"), filepath.Join(dir, "object.gob")}))

	out := t.TempDir()
	require.NoError(t, UntarZst(archive, out))

	read, err := ReadAllGobItems[item](filepath.Join(out, "items.gob"))
	require.NoError(t, err)
	assert.Equal(t, items, read)
	var object map[string]int
	require.NoError(t, ReadGob(filepath.Join(out, "object.gob"), &object))
	assert.Equal(t, map[string]int{"x": 1}, object)

	var batches [][]item
	require.NoError(t, ReadGobStream(context.Background(), filepath.Join(out, "items.gob"), 2, func(batch []item) error {
		batches = append(batches, batch)
		return nil
	}))
	assert.Equal(t, [][]item{{{"a", 1}, {"b", 2}}, {{"c", 3}}}, batches)
}

func TestWriteTarZst_SameContentSameArchive(t *testing.T) {
	checksum := func() [32]byte {
		dir := t.TempDir()
		require.NoError(t, WriteGobItems(filepath.Join(dir, "items.gob"), []item{{"a", 1}}))
		archive := filepath.Join(dir, "archive.tar.zst")
		require.NoError(t, WriteTarZst(archive, []string{filepath.Join(dir, "items.gob")}))
		content, err := os.ReadFile(archive)
		require.NoError(t, err)
		return sha256.Sum256(content)
	}
	assert.Equal(t, checksum(), checksum())
}

func TestUntarZst_RejectsEntriesOutsideOfTheDestination(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "evil.tar.zst")
	file, err := os.Create(archive)
	require.NoError(t, err)
	zstdWriter, err := zstd.NewWriter(file)
	require.NoError(t, err)
	tarWriter := tar.NewWriter(zstdWriter)
	require.NoError(t, tarWriter.WriteHeader(&tar.Header{Name: "../evil", Mode: 0o644, Size: 4, Typeflag: tar.TypeReg}))
	_, err = tarWriter.Write([]byte("evil"))
	require.NoError(t, err)
	require.NoError(t, tarWriter.Close())
	require.NoError(t, zstdWriter.Close())
	require.NoError(t, file.Close())

	destination := filepath.Join(t.TempDir(), "out")
	assert.Error(t, UntarZst(archive, destination))
	assert.NoFileExists(t, filepath.Join(filepath.Dir(destination), "evil"))
}

func TestSignAndVerify(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	privateDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	publicDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	privatePEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: privateDER})
	publicPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicDER})

	signature, err := Sign(privatePEM, []byte("blob"))
	require.NoError(t, err)

	assert.NoError(t, Verify(publicPEM, []byte("blob"), signature+"\n"), "a trailing newline like cosign writes it")
	assert.Error(t, Verify(publicPEM, []byte("other blob"), signature))
}

func TestIntegrity(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "items.gob")
	require.NoError(t, WriteGobItems(path, []item{{"a", 1}}))
	file, err := NewFileIntegrity(path, 1)
	require.NoError(t, err)
	_, err = WriteIntegrity(dir, Integrity{Files: []FileIntegrity{file}})
	require.NoError(t, err)

	integrity, err := ReadIntegrity(dir)
	require.NoError(t, err)
	assert.NoError(t, VerifyFiles(dir, integrity))

	require.NoError(t, WriteGobItems(path, []item{{"b", 2}}))
	assert.Error(t, VerifyFiles(dir, integrity), "a changed file")
}

func TestValidateTableIntegrity(t *testing.T) {
	groundTruth := []TableIntegrity{{TableName: "a", Checksum: []byte{1}, TotalCount: 1}}

	_, ok := ValidateTableIntegrity(groundTruth, []TableIntegrity{{TableName: "a", Checksum: []byte{1}, TotalCount: 1}})
	assert.True(t, ok)
	failing, ok := ValidateTableIntegrity(groundTruth, []TableIntegrity{{TableName: "a", Checksum: []byte{2}, TotalCount: 1}, {TableName: "b"}})
	assert.False(t, ok)
	assert.Equal(t, []string{"a", "b"}, failing)
}

func TestStatementsIntegrity_SurvivesTheDatabaseRoundTrip(t *testing.T) {
	statement := schemas.VEXStatement{
		Vulnerability: new("CVE-2026-1001"),
		PathPattern:   schemas.PathPattern{"pkg:npm/lib@1.0.0"},
		Status:        schemas.StatusNotAffected,
		Confidence:    new(0.8),
		ImportTime:    time.Date(2026, 12, 4, 10, 0, 0, 123456789, time.FixedZone("CET", 3600)),
	}
	stored := statement
	stored.Confidence = new(float64(float32(0.8)))
	stored.ImportTime = statement.ImportTime.UTC().Truncate(time.Microsecond)
	other := statement
	other.Status = schemas.StatusAffected

	assert.Equal(t, StatementsIntegrity([]schemas.VEXStatement{statement, other}), StatementsIntegrity([]schemas.VEXStatement{other, stored}), "order, float32 and microseconds do not matter")
	assert.NotEqual(t, StatementsIntegrity([]schemas.VEXStatement{statement}), StatementsIntegrity([]schemas.VEXStatement{other}))
}

func TestDiff(t *testing.T) {
	statement := func(vulnerability string, status schemas.Status) schemas.VEXStatement {
		return schemas.VEXStatement{Vulnerability: new(vulnerability), PathPattern: schemas.PathPattern{"pkg:npm/lib@1.0.0"}, Status: status}
	}
	celStatement := func(expression string, status schemas.Status) schemas.VEXStatement {
		return schemas.VEXStatement{CELExpression: new(expression), Status: status}
	}
	previous := []schemas.VEXStatement{statement("CVE-1", schemas.StatusNotAffected), statement("CVE-2", schemas.StatusNotAffected), statement("CVE-3", schemas.StatusNotAffected), celStatement("a", schemas.StatusAffected), celStatement("b", schemas.StatusAffected)}
	current := []schemas.VEXStatement{statement("CVE-1", schemas.StatusNotAffected), statement("CVE-2", schemas.StatusAffected), statement("CVE-4", schemas.StatusNotAffected), celStatement("a", schemas.StatusNotAffected)}

	upserted, deleted := Diff(previous, current)

	assert.Equal(t, []schemas.VEXStatement{statement("CVE-2", schemas.StatusAffected), statement("CVE-4", schemas.StatusNotAffected), celStatement("a", schemas.StatusNotAffected)}, upserted, "changed and new")
	assert.Equal(t, []StatementKey{KeyOfStatement(statement("CVE-3", schemas.StatusNotAffected)), {CELExpression: "b"}}, deleted)
}
