//go:build wasip1 && !analyzer_only

package main

import (
	"encoding/json"
	"fmt"

	"github.com/vennemp/trivy-runtime-detector/internal/advisories/embedded"
	"github.com/vennemp/trivy-runtime-detector/internal/matcher"
)

type postScanSpec struct {
	Action string   `json:"Action"`
	IDs    []string `json:"IDs,omitempty"`
}

//go:wasmexport is_post_scanner
func _isPostScanner() uint64 {
	return 1
}

//go:wasmexport post_scan_spec
func _postScanSpec() uint64 {
	return marshalJSON(postScanSpec{Action: "INSERT"})
}

//go:wasmexport post_scan
func _postScan(ptr, size uint32) uint64 {
	raw := ptrToString(ptr, size)
	var input []matcher.TrivyResult
	if err := json.Unmarshal([]byte(raw), &input); err != nil {
		logWarn(fmt.Sprintf("post_scan unmarshal: %v", err))
		return marshalJSON([]matcher.TrivyResult{})
	}

	bundle, err := embedded.Load()
	if err != nil {
		logWarn(fmt.Sprintf("load embedded advisories: %v", err))
		return marshalJSON([]matcher.TrivyResult{})
	}

	out := matcher.PostScan(input, bundle)
	if out == nil {
		out = []matcher.TrivyResult{}
	}
	return marshalJSON(out)
}
