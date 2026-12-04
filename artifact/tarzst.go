package artifact

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"
)

// WriteTarZst packs the files flat into the archive, under their base names.
func WriteTarZst(archivePath string, filePaths []string) error {
	out, err := os.Create(archivePath)
	if err != nil {
		return fmt.Errorf("could not create tar.zst file: %w", err)
	}
	defer out.Close()

	zstdWriter, err := zstd.NewWriter(out, zstd.WithEncoderLevel(zstd.EncoderLevelFromZstd(22)), zstd.WithWindowSize(zstd.MaxWindowSize))
	if err != nil {
		return fmt.Errorf("could not create zstd writer: %w", err)
	}
	defer zstdWriter.Close()
	tarWriter := tar.NewWriter(zstdWriter)
	defer tarWriter.Close()

	for _, filePath := range filePaths {
		if err := addToTar(tarWriter, filePath); err != nil {
			return err
		}
	}
	if err := tarWriter.Close(); err != nil {
		return fmt.Errorf("could not finalize tar file: %w", err)
	}
	if err := zstdWriter.Close(); err != nil {
		return fmt.Errorf("could not finalize zstd stream: %w", err)
	}
	return out.Close()
}

func addToTar(tarWriter *tar.Writer, filePath string) error {
	file, err := os.Open(filePath)
	if err != nil {
		return fmt.Errorf("could not open %s: %w", filePath, err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return fmt.Errorf("could not stat %s: %w", filePath, err)
	}
	// fixed metadata, the archive of the same content has to be the same, its checksum tells whether anything changed
	header := &tar.Header{Typeflag: tar.TypeReg, Name: filepath.Base(filePath), Mode: 0o644, Size: info.Size(), ModTime: time.Unix(0, 0).UTC(), Format: tar.FormatUSTAR}
	if err := tarWriter.WriteHeader(header); err != nil {
		return fmt.Errorf("could not create tar entry for %s: %w", filePath, err)
	}
	if _, err := io.Copy(tarWriter, file); err != nil {
		return fmt.Errorf("could not write %s to tar: %w", filePath, err)
	}
	return nil
}

// UntarZst rejects entries that would end up outside of the destination, the archive may come from elsewhere.
func UntarZst(archivePath, destination string) error {
	file, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer file.Close()

	zstdReader, err := zstd.NewReader(file)
	if err != nil {
		return fmt.Errorf("could not create zstd reader: %w", err)
	}
	defer zstdReader.Close()

	tarReader := tar.NewReader(zstdReader)
	for {
		header, err := tarReader.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}

		path := filepath.Join(destination, header.Name)
		if !strings.HasPrefix(path, filepath.Clean(destination)+string(os.PathSeparator)) {
			return fmt.Errorf("archive entry %s is outside of the destination", header.Name)
		}
		if header.FileInfo().IsDir() {
			if err := os.MkdirAll(path, os.ModePerm); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(path), os.ModePerm); err != nil {
			return err
		}
		if err := extractFile(tarReader, path, header.FileInfo().Mode()); err != nil {
			return err
		}
	}
}

func extractFile(reader io.Reader, path string, mode os.FileMode) error {
	out, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	defer out.Close()
	if _, err := io.Copy(out, reader); err != nil {
		return err
	}
	return out.Close()
}
