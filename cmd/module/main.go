//go:build wasip1

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path"
	"strings"
	"unsafe"

	"github.com/vennemp/trivy-runtime-detector/internal/parser"
)

const (
	// Non-colliding module name: avoids clashing with Trivy's built-in "jdk"
	// or "node" analyzer names once upstream PRs #11678/#10951/#11646 merge.
	moduleName    = "trivy-runtime-detector"
	moduleVersion = 1
	apiVersion    = 1

	resourceTypeJDK  = "jdk-release"
	resourceTypeNode = "node-runtime"
)

type analysisResult struct {
	CustomResources []customResource `json:"CustomResources,omitempty"`
}

type customResource struct {
	Type     string `json:"Type"`
	FilePath string `json:"FilePath"`
	Data     any    `json:"Data"`
}

var allocations = make(map[uint32][]byte)

func allocate(size uint32) uint32 {
	if size == 0 {
		return 0
	}
	buf := make([]byte, size)
	ptr := uint32(uintptr(unsafe.Pointer(&buf[0])))
	allocations[ptr] = buf
	return ptr
}

//go:wasmexport malloc
func _malloc(size uint32) uint32 {
	return allocate(size)
}

//go:wasmexport free
func _free(ptr uint32, _ uint32) {
	delete(allocations, ptr)
}

//go:wasmimport env debug
func _debug(ptr uint32, size uint32)

//go:wasmimport env warn
func _warn(ptr uint32, size uint32)

func logDebug(msg string) {
	p, n := allocBytes([]byte("Module " + moduleName + ": " + msg))
	defer delete(allocations, p)
	_debug(p, n)
}

func logWarn(msg string) {
	p, n := allocBytes([]byte("Module " + moduleName + ": " + msg))
	defer delete(allocations, p)
	_warn(p, n)
}

//go:wasmexport name
func _name() uint64 {
	ptr, size := allocBytes([]byte(moduleName))
	return packPtrSize(ptr, size)
}

//go:wasmexport api_version
func _apiVersion() uint32 {
	return apiVersion
}

//go:wasmexport version
func _version() uint32 {
	return moduleVersion
}

//go:wasmexport is_analyzer
func _isAnalyzer() uint64 {
	return 1
}

//go:wasmexport required
func _required() uint64 {
	return marshalJSON([]string{
		`(^|/)release$`,
		`(^|/)include/node/node_version\.h$`,
		`(^|/)bin/node$`,
		`(^|/)bin/nodejs$`,
	})
}

//go:wasmexport analyze
func _analyze(ptr, size uint32) uint64 {
	filePath := ptrToString(ptr, size)
	f, err := os.Open(filePath)
	if err != nil {
		logWarn(fmt.Sprintf("open %s: %v", filePath, err))
		return marshalJSON(analysisResult{})
	}
	defer f.Close()

	cleanPath := strings.TrimPrefix(filePath, "/")
	base := path.Base(cleanPath)

	switch {
	case base == "release":
		rel, err := parser.ParseJDKRelease(f)
		if err != nil {
			logDebug(fmt.Sprintf("skip %s: %v", filePath, err))
			return marshalJSON(analysisResult{})
		}
		if rel == nil {
			return marshalJSON(analysisResult{})
		}
		return marshalJSON(analysisResult{
			CustomResources: []customResource{{
				Type:     resourceTypeJDK,
				FilePath: cleanPath,
				Data:     rel,
			}},
		})

	case strings.HasSuffix(cleanPath, "include/node/node_version.h"):
		rt, err := parser.ParseNodeVersionHeader(f)
		if err != nil {
			logDebug(fmt.Sprintf("skip %s: %v", filePath, err))
			return marshalJSON(analysisResult{})
		}
		if rt == nil {
			return marshalJSON(analysisResult{})
		}
		return marshalJSON(analysisResult{
			CustomResources: []customResource{{
				Type:     resourceTypeNode,
				FilePath: cleanPath,
				Data:     rt,
			}},
		})

	case base == "node" || base == "nodejs":
		rt, err := parser.ParseNodeELFBinary(f)
		if err != nil {
			logDebug(fmt.Sprintf("skip %s: %v", filePath, err))
			return marshalJSON(analysisResult{})
		}
		if rt == nil {
			return marshalJSON(analysisResult{})
		}
		return marshalJSON(analysisResult{
			CustomResources: []customResource{{
				Type:     resourceTypeNode,
				FilePath: cleanPath,
				Data:     rt,
			}},
		})

	default:
		return marshalJSON(analysisResult{})
	}
}

func allocBytes(b []byte) (uint32, uint32) {
	if len(b) == 0 {
		return 0, 0
	}
	ptr := allocate(uint32(len(b)))
	copy(allocations[ptr], b)
	return ptr, uint32(len(b))
}

func packPtrSize(ptr, size uint32) uint64 {
	return (uint64(ptr) << 32) | uint64(size)
}

func marshalJSON(v any) uint64 {
	b, err := json.Marshal(v)
	if err != nil {
		return 0
	}
	ptr, size := allocBytes(b)
	return packPtrSize(ptr, size)
}

func ptrToString(ptr, size uint32) string {
	if ptr == 0 || size == 0 {
		return ""
	}
	b := unsafe.Slice((*byte)(unsafe.Pointer(uintptr(ptr))), size)
	return string(b)
}

func main() {}
