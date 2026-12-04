// Package artifact writes and reads the archives the exchange and devguard distribute their data in: gob files packed
// into a tar.zst archive, optionally signed like cosign sign-blob does.
package artifact

import (
	"context"
	"encoding/gob"
	"errors"
	"fmt"
	"io"
	"os"
)

// WriteGobItems encodes every item on its own, so ReadGobStream can decode the file without loading it at once.
func WriteGobItems[T any](path string, items []T) error {
	file, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("could not create gob file: %w", err)
	}
	defer file.Close()
	encoder := gob.NewEncoder(file)
	for i := range items {
		if err := encoder.Encode(items[i]); err != nil {
			return fmt.Errorf("could not encode item to gob file: %w", err)
		}
	}
	return file.Close()
}

func WriteGob(path string, object any) error {
	file, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("could not create gob file: %w", err)
	}
	defer file.Close()
	if err := gob.NewEncoder(file).Encode(object); err != nil {
		return fmt.Errorf("could not encode object to gob file: %w", err)
	}
	return file.Close()
}

func ReadAllGobItems[T any](path string) ([]T, error) {
	var items []T
	err := ReadGobStream(context.Background(), path, 10_000, func(batch []T) error {
		items = append(items, batch...)
		return nil
	})
	return items, err
}

func ReadGob(path string, out any) error {
	file, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("could not open gob file %s: %w", path, err)
	}
	defer file.Close()
	if err := gob.NewDecoder(file).Decode(out); err != nil {
		return fmt.Errorf("could not decode gob file %s: %w", path, err)
	}
	return nil
}

// ReadGobStream decodes a file written by WriteGobItems and hands the items over in batches.
func ReadGobStream[T any](ctx context.Context, path string, batchSize int, handleItems func([]T) error) error {
	file, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("could not open gob file %s: %w", path, err)
	}
	defer file.Close()
	decoder := gob.NewDecoder(file)
	batch := make([]T, 0, batchSize)
	for {
		var item T
		if err := decoder.Decode(&item); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return fmt.Errorf("could not decode gob file %s: %w", path, err)
		}
		batch = append(batch, item)
		if len(batch) == batchSize {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := handleItems(batch); err != nil {
				return fmt.Errorf("could not handle batch of items from gob file %s: %w", path, err)
			}
			batch = make([]T, 0, batchSize)
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(batch) > 0 {
		return handleItems(batch)
	}
	return nil
}
