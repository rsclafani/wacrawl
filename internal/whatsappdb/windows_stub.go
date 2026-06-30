//go:build !windows

package whatsappdb

import (
	"context"

	"github.com/openclaw/wacrawl/internal/store"
)

func winDefaultPath() string { return "" }

func winDiscover(_ context.Context, _ string) (Source, bool, error) {
	return Source{}, false, nil
}

func winImport(_ context.Context, _ *store.Store, _ string) (store.ImportStats, bool, error) {
	return store.ImportStats{}, false, nil
}
