package matcher

import (
	"encoding/json"
	"testing"

	"github.com/vennemp/trivy-runtime-detector/internal/advisories"
	"github.com/vennemp/trivy-runtime-detector/internal/parser"
)

func TestPostScanJDKAndNode(t *testing.T) {
	bundle := &advisories.Bundle{
		JDKByMajor: map[string][]advisories.JDKAdvisory{
			"17": {
				{
					ID:                 "CVE-2026-114938",
					FixedVersion:       "17.0.21.1+2",
					VulnerableVersions: []string{"<17.0.21.1+2"},
					PatchedVersions:    []string{"17.0.21.1+2"},
					DataSource:         &advisories.DataSource{ID: "debian", Name: "Debian Security Tracker"},
				},
			},
		},
		Node: []advisories.NodeAdvisory{
			{
				ID:                   "CVE-2026-111497",
				VulnerableVersions:   []string{"22.x", "24.x"},
				PatchedVersions:      []string{"^22.23.4", "^24.22.1"},
				AffectedEnvironments: []string{"all"},
				DataSource:           &advisories.DataSource{ID: "nodejs", Name: "Node.js Ecosystem Security Working Group"},
			},
			{
				ID:                   "CVE-2025-27210",
				VulnerableVersions:   []string{"22.x"},
				PatchedVersions:      []string{"^22.17.1"},
				AffectedEnvironments: []string{"win32"},
			},
		},
		Vulns: map[string]advisories.VulnDetail{
			"CVE-2026-114938": {Title: "Java4Shell", Severity: "CRITICAL", VendorSeverity: map[string]int{"nvd": 4}},
			"CVE-2026-111497": {Title: "Brotli RCE", Severity: "HIGH", VendorSeverity: map[string]int{"nvd": 3}},
		},
	}

	jdkRaw, _ := json.Marshal(parser.JDKRelease{Version: "17.0.21+11", Implementor: "Amazon.com Inc."})
	nodeHdrRaw, _ := json.Marshal(parser.NodeRuntime{Version: "22.14.0", Source: "header"})
	nodeBinRaw, _ := json.Marshal(parser.NodeRuntime{Version: "22.14.0", Source: "binary"})

	results := PostScan([]TrivyResult{{
		Class: "custom",
		CustomResources: []TrivyCustomResource{
			{Type: ResourceTypeJDK, FilePath: "usr/local/release", Data: jdkRaw},
			{Type: ResourceTypeNode, FilePath: "usr/local/bin/node", Data: nodeBinRaw},
			{Type: ResourceTypeNode, FilePath: "usr/local/include/node/node_version.h", Data: nodeHdrRaw},
		},
	}}, bundle)

	if len(results) != 2 {
		t.Fatalf("got %d results, want 2: %+v", len(results), results)
	}

	jdkRes, nodeRes := results[0], results[1]
	if jdkRes.Type != "jdk" || len(jdkRes.Packages) != 1 || jdkRes.Packages[0].Identifier.PURL != "pkg:generic/openjdk@17.0.21%2B11" {
		t.Fatalf("unexpected JDK result: %+v", jdkRes)
	}
	if len(jdkRes.Vulnerabilities) != 1 || jdkRes.Vulnerabilities[0].VulnerabilityID != "CVE-2026-114938" || jdkRes.Vulnerabilities[0].Severity != "CRITICAL" {
		t.Fatalf("unexpected JDK vulns: %+v", jdkRes.Vulnerabilities)
	}

	if nodeRes.Type != "node" || nodeRes.Target != "usr/local/include/node/node_version.h" {
		t.Fatalf("expected header deduplication for node, got: %+v", nodeRes)
	}
	if len(nodeRes.Vulnerabilities) != 1 || nodeRes.Vulnerabilities[0].VulnerabilityID != "CVE-2026-111497" || nodeRes.Vulnerabilities[0].FixedVersion != "22.23.4" {
		t.Fatalf("unexpected Node vulns (expected win32 CVE filtered): %+v", nodeRes.Vulnerabilities)
	}
}
