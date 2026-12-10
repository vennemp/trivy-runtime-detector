//go:build !analyzer_only

package embedded

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/json"
	"fmt"
	"sync"

	"github.com/vennemp/trivy-runtime-detector/internal/advisories"
)

//go:embed data.json.gz
var bundleGzip []byte

var (
	loadOnce  sync.Once
	loaded    *advisories.Bundle
	loadedErr error
)

// Load decompresses and parses the bundled advisory snapshot once.
func Load() (*advisories.Bundle, error) {
	loadOnce.Do(func() {
		gr, err := gzip.NewReader(bytes.NewReader(bundleGzip))
		if err != nil {
			loadedErr = fmt.Errorf("open embedded advisories gzip: %w", err)
			return
		}
		defer gr.Close()

		var b advisories.Bundle
		if err := json.NewDecoder(gr).Decode(&b); err != nil {
			loadedErr = fmt.Errorf("decode embedded advisories: %w", err)
			return
		}
		loaded = &b
	})
	return loaded, loadedErr
}
