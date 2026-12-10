.PHONY: all advisories build build-standalone build-analyzer test clean

DIST := dist

all: test build

advisories:
	go run ./cmd/gen-advisories --output internal/advisories/embedded/data.json.gz

build: build-standalone build-analyzer

build-standalone:
	@mkdir -p $(DIST)
	GOOS=wasip1 GOARCH=wasm go build -trimpath -ldflags "-s -w" -buildmode=c-shared -o $(DIST)/trivy-runtime-detector.wasm ./cmd/module

build-analyzer:
	@mkdir -p $(DIST)
	GOOS=wasip1 GOARCH=wasm go build -tags analyzer_only -trimpath -ldflags "-s -w" -buildmode=c-shared -o $(DIST)/trivy-runtime-detector-analyzer.wasm ./cmd/module

test:
	go test -v ./...

clean:
	rm -rf $(DIST)
