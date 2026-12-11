package advisories

import "time"

// Bundle is the compact embedded advisory dataset shipped inside the standalone
// PostScanner WASM module. It is regenerated nightly by GitHub Actions from
// Trivy DB (OpenJDK / Debian fallback) and nodejs/security-wg (Node.js core).
type Bundle struct {
	GeneratedAt     string                   `json:"generated_at"`
	JDKByMajor      map[string][]JDKAdvisory `json:"jdk_by_major"`
	CorrettoByMajor map[string][]JDKAdvisory `json:"corretto_by_major,omitempty"`
	JDKUpstream     []JDKAdvisory            `json:"jdk_upstream,omitempty"`
	Node            []NodeAdvisory           `json:"node"`
	Vulns           map[string]VulnDetail    `json:"vulns"`
}

type DataSource struct {
	ID   string `json:"ID,omitempty"`
	Name string `json:"Name,omitempty"`
	URL  string `json:"URL,omitempty"`
}

type JDKAdvisory struct {
	ID                 string      `json:"id"`
	VendorIDs          []string    `json:"vendor_ids,omitempty"`
	Severity           int         `json:"sev,omitempty"`
	Status             int         `json:"status,omitempty"`
	FixedVersion       string      `json:"fixed,omitempty"`
	VulnerableVersions []string    `json:"vuln,omitempty"`
	PatchedVersions    []string    `json:"patched,omitempty"`
	UnaffectedVersions []string    `json:"unaffected,omitempty"`
	DataSource         *DataSource `json:"ds,omitempty"`
}

type NodeAdvisory struct {
	ID                   string      `json:"id"`
	Severity             int         `json:"sev,omitempty"`
	VulnerableVersions   []string    `json:"vuln,omitempty"`
	PatchedVersions      []string    `json:"patched,omitempty"`
	UnaffectedVersions   []string    `json:"unaffected,omitempty"`
	AffectedEnvironments []string    `json:"envs,omitempty"`
	DataSource           *DataSource `json:"ds,omitempty"`
}

type CVSS struct {
	V2Vector  string  `json:"V2Vector,omitempty"`
	V3Vector  string  `json:"V3Vector,omitempty"`
	V40Vector string  `json:"V40Vector,omitempty"`
	V2Score   float64 `json:"V2Score,omitempty"`
	V3Score   float64 `json:"V3Score,omitempty"`
	V40Score  float64 `json:"V40Score,omitempty"`
}

type VulnDetail struct {
	Title            string          `json:"title,omitempty"`
	Description      string          `json:"desc,omitempty"`
	Severity         string          `json:"sev,omitempty"`
	CweIDs           []string        `json:"cwes,omitempty"`
	VendorSeverity   map[string]int  `json:"vsev,omitempty"`
	CVSS             map[string]CVSS `json:"cvss,omitempty"`
	References       []string        `json:"refs,omitempty"`
	PublishedDate    *time.Time      `json:"pub,omitempty"`
	LastModifiedDate *time.Time      `json:"mod,omitempty"`
}
