//go:build wasip1 && analyzer_only

package main

//go:wasmexport is_post_scanner
func _isPostScanner() uint64 {
	return 0
}

//go:wasmexport post_scan_spec
func _postScanSpec() uint64 {
	return marshalJSON(struct{}{})
}

//go:wasmexport post_scan
func _postScan(_, _ uint32) uint64 {
	return marshalJSON([]any{})
}
