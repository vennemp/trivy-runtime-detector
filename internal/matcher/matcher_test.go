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

func TestParseCorrettoVersions(t *testing.T) {
	rpmCases := []struct {
		rpm  string
		want string
	}{
		{"1:1.8.0_452.b09-2.amzn2023", "8.0.452+9-2"},
		{"1:11.0.13+8-2.amzn2", "11.0.13+8-2"},
		{"1:17.0.1+12-3.amzn2.1", "17.0.1+12-3"},
		{"1:17.0.21.0.10-1.amzn2023.1", "17.0.21+10-1"},
		{"1:17.0.21.1.2-1.amzn2023.1", "17.0.21.1+2-1"},
		{"1:27.0.1.1.4-1.amzn2023.1", "27.0.1.1+4-1"},
	}
	for _, tc := range rpmCases {
		got, ok := ParseCorrettoRPMVersion(tc.rpm)
		if !ok {
			t.Fatalf("ParseCorrettoRPMVersion(%q) failed", tc.rpm)
		}
		if got.String() != tc.want {
			t.Errorf("ParseCorrettoRPMVersion(%q) = %q, want %q", tc.rpm, got.String(), tc.want)
		}
	}

	relCases := []struct {
		name string
		rel  parser.JDKRelease
		want string
		ok   bool
	}{
		{
			name: "corretto 8 rev 2",
			rel:  parser.JDKRelease{Version: "8.0.452+9", Implementor: "Amazon.com Inc.", ImplementorVersion: "Corretto-8.452.09.2"},
			want: "8.0.452+9-2",
			ok:   true,
		},
		{
			name: "classic corretto 17 rev 3",
			rel:  parser.JDKRelease{Version: "17.0.1+12", Implementor: "Amazon.com Inc.", ImplementorVersion: "Corretto-17.0.1.12.3"},
			want: "17.0.1+12-3",
			ok:   true,
		},
		{
			name: "oct-2026 corretto 17 build 11",
			rel:  parser.JDKRelease{Version: "17.0.21+11", Implementor: "Amazon.com Inc.", ImplementorVersion: "Corretto-17.0.21.0.11"},
			want: "17.0.21+11-1",
			ok:   true,
		},
		{
			name: "oct-2026 corretto 17 patch 1 build 2",
			rel:  parser.JDKRelease{Version: "17.0.21.1+2", Implementor: "Amazon.com Inc.", ImplementorVersion: "Corretto-17.0.21.1.2"},
			want: "17.0.21.1+2-1",
			ok:   true,
		},
		{
			name: "future 6-part corretto 17 rev 2",
			rel:  parser.JDKRelease{Version: "17.0.21.1+2", Implementor: "Amazon.com Inc.", ImplementorVersion: "Corretto-17.0.21.1.2.2"},
			want: "17.0.21.1+2-2",
			ok:   true,
		},
		{
			name: "non-corretto temurin",
			rel:  parser.JDKRelease{Version: "21.0.12.1+1", Implementor: "Eclipse Adoptium", ImplementorVersion: "Temurin-21.0.12.1+1"},
			ok:   false,
		},
	}
	for _, tc := range relCases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := ParseCorrettoRelease(tc.rel)
			if ok != tc.ok {
				t.Fatalf("ok = %v, want %v (got %v)", ok, tc.ok, got)
			}
			if ok && got.String() != tc.want {
				t.Errorf("got %q, want %q", got.String(), tc.want)
			}
		})
	}
}

func TestPostScanCorrettoRevisionAndJlinkModules(t *testing.T) {
	dsAmazon := &advisories.DataSource{ID: "amazon", Name: "Amazon Linux Security Center"}
	bundle := &advisories.Bundle{
		CorrettoByMajor: map[string][]advisories.JDKAdvisory{
			"8": {
				{ID: "CVE-2025-21587", FixedVersion: "8.0.452+9-2", DataSource: dsAmazon},
			},
			"17": {
				{ID: "CVE-2026-114938", FixedVersion: "17.0.21.1+2-1", DataSource: dsAmazon},
				{ID: "CVE-2026-91415", FixedVersion: "17.0.21+10-1", DataSource: dsAmazon},
				{ID: "CVE-2026-91453", FixedVersion: "17.0.21+10-1", DataSource: dsAmazon},
				{ID: "CVE-2026-21932", FixedVersion: "17.0.18+9-1", DataSource: dsAmazon},
			},
		},
		Vulns: map[string]advisories.VulnDetail{
			"CVE-2025-21587": {
				Title:       "OpenJDK: JSSE",
				Description: "Vulnerability in Oracle Java SE (component: JSSE).",
				Severity:    "HIGH",
			},
			"CVE-2026-114938": {
				Title:       "OpenJDK: Hotspot AVX-512",
				Description: "Vulnerability in Oracle Java SE (component: Hotspot).",
				Severity:    "CRITICAL",
			},
			"CVE-2026-91415": {
				Title:       "OpenJDK: 2D font rendering",
				Description: "Vulnerability in the Oracle Java SE product of Oracle Java SE (component: 2D).",
				Severity:    "HIGH",
			},
			"CVE-2026-91453": {
				Title:       "OpenJDK: HttpServer headers",
				Description: "Vulnerability in Oracle Java SE (component: Lightweight HTTP Server).",
				Severity:    "MEDIUM",
			},
			"CVE-2026-21932": {
				Title:       "OpenJDK: AWT/JavaFX URI handling",
				Description: "Vulnerability in Oracle Java SE (component: AWT, JavaFX).",
				Severity:    "MEDIUM",
			},
		},
	}

	// 1. Corretto 8 rev 1 is vulnerable to CVE-2025-21587, rev 2 is fixed!
	c8Rev1, _ := json.Marshal(parser.JDKRelease{
		Version: "8.0.452+9", Implementor: "Amazon.com Inc.", ImplementorVersion: "Corretto-8.452.09.1",
	})
	c8Rev2, _ := json.Marshal(parser.JDKRelease{
		Version: "8.0.452+9", Implementor: "Amazon.com Inc.", ImplementorVersion: "Corretto-8.452.09.2",
	})
	res8 := PostScan([]TrivyResult{{
		Class: "custom",
		CustomResources: []TrivyCustomResource{
			{Type: ResourceTypeJDK, FilePath: "opt/c8-rev1/release", Data: c8Rev1},
			{Type: ResourceTypeJDK, FilePath: "opt/c8-rev2/release", Data: c8Rev2},
		},
	}}, bundle)
	if len(res8) != 2 {
		t.Fatalf("got %d results, want 2", len(res8))
	}
	if len(res8[0].Vulnerabilities) != 1 || res8[0].Packages[0].Version != "8.0.452+9-1" {
		t.Fatalf("expected rev1 to be vulnerable with version 8.0.452+9-1, got %+v", res8[0])
	}
	if len(res8[1].Vulnerabilities) != 0 || res8[1].Packages[0].Version != "8.0.452+9-2" {
		t.Fatalf("expected rev2 to have 0 vulns with version 8.0.452+9-2, got %+v", res8[1])
	}

	// 2. jlink Corretto 17.0.13 omitting java.desktop and jdk.httpserver only keeps Hotspot CVE!
	jlinkRaw, _ := json.Marshal(parser.JDKRelease{
		Version:            "17.0.13+11",
		Implementor:        "Amazon.com Inc.",
		ImplementorVersion: "Corretto-17.0.13.11.1",
		Modules:            []string{"java.base", "java.logging", "java.net.http"},
	})
	fullRaw, _ := json.Marshal(parser.JDKRelease{
		Version:            "17.0.13+11",
		Implementor:        "Amazon.com Inc.",
		ImplementorVersion: "Corretto-17.0.13.11.1",
		Modules:            []string{"java.base", "java.desktop", "jdk.httpserver"},
	})
	res17 := PostScan([]TrivyResult{{
		Class: "custom",
		CustomResources: []TrivyCustomResource{
			{Type: ResourceTypeJDK, FilePath: "opt/jlink/release", Data: jlinkRaw},
			{Type: ResourceTypeJDK, FilePath: "opt/full/release", Data: fullRaw},
		},
	}}, bundle)
	if len(res17) != 2 {
		t.Fatalf("got %d results, want 2", len(res17))
	}
	if len(res17[0].Vulnerabilities) != 1 || res17[0].Vulnerabilities[0].VulnerabilityID != "CVE-2026-114938" {
		t.Fatalf("expected jlink runtime to only flag Hotspot CVE-2026-114938, got %+v", res17[0].Vulnerabilities)
	}
	if len(res17[1].Vulnerabilities) != 4 {
		t.Fatalf("expected full JDK runtime to flag all 4 CVEs, got %d: %+v", len(res17[1].Vulnerabilities), res17[1].Vulnerabilities)
	}
}

func TestRequiredJDKModulesFailOpen(t *testing.T) {
	// Mixed component including a core area must remain unscoped (nil).
	if mods := RequiredJDKModules("Vulnerability in Oracle Java SE (component: 2D, Libraries)."); mods != nil {
		t.Fatalf("expected nil for mixed core component, got %v", mods)
	}
	// Unknown component must remain unscoped (nil).
	if mods := RequiredJDKModules("Vulnerability in Oracle Java SE (component: FutureCore)."); mods != nil {
		t.Fatalf("expected nil for unknown component, got %v", mods)
	}
	// Empty installed modules (JDK 8) always matches.
	if !JDKModulesMatch(nil, []string{"java.desktop"}) {
		t.Fatalf("expected empty installed modules to match fail-open")
	}
}
