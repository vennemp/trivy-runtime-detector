package matcher

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/vennemp/trivy-runtime-detector/internal/advisories"
	"github.com/vennemp/trivy-runtime-detector/internal/parser"
)

const (
	ResourceTypeJDK  = "jdk-release"
	ResourceTypeNode = "node-runtime"
)

// Trivy wire types matching github.com/aquasecurity/trivy/pkg/types.Result JSON.

type TrivyLayer struct {
	Digest string `json:"Digest,omitempty"`
	DiffID string `json:"DiffID,omitempty"`
}

type TrivyCustomResource struct {
	Type     string          `json:"Type"`
	FilePath string          `json:"FilePath"`
	Layer    TrivyLayer      `json:"Layer"`
	Data     json.RawMessage `json:"Data"`
}

type TrivyPkgIdentifier struct {
	UID  string `json:"UID,omitempty"`
	PURL string `json:"PURL,omitempty"`
}

type TrivyPackage struct {
	ID         string             `json:"ID,omitempty"`
	Name       string             `json:"Name,omitempty"`
	Version    string             `json:"Version,omitempty"`
	FilePath   string             `json:"FilePath,omitempty"`
	Layer      TrivyLayer         `json:"Layer,omitempty"`
	Identifier TrivyPkgIdentifier `json:"Identifier,omitempty"`
}

type TrivyDetectedVulnerability struct {
	VulnerabilityID  string                     `json:"VulnerabilityID,omitempty"`
	VendorIDs        []string                   `json:"VendorIDs,omitempty"`
	PkgID            string                     `json:"PkgID,omitempty"`
	PkgName          string                     `json:"PkgName,omitempty"`
	PkgPath          string                     `json:"PkgPath,omitempty"`
	PkgIdentifier    TrivyPkgIdentifier         `json:"PkgIdentifier,omitempty"`
	InstalledVersion string                     `json:"InstalledVersion,omitempty"`
	FixedVersion     string                     `json:"FixedVersion,omitempty"`
	Status           string                     `json:"Status,omitempty"`
	Layer            TrivyLayer                 `json:"Layer,omitempty"`
	SeveritySource   string                     `json:"SeveritySource,omitempty"`
	PrimaryURL       string                     `json:"PrimaryURL,omitempty"`
	DataSource       *advisories.DataSource     `json:"DataSource,omitempty"`
	Title            string                     `json:"Title,omitempty"`
	Description      string                     `json:"Description,omitempty"`
	Severity         string                     `json:"Severity,omitempty"`
	CweIDs           []string                   `json:"CweIDs,omitempty"`
	VendorSeverity   map[string]int             `json:"VendorSeverity,omitempty"`
	CVSS             map[string]advisories.CVSS `json:"CVSS,omitempty"`
	References       []string                   `json:"References,omitempty"`
	PublishedDate    *time.Time                 `json:"PublishedDate,omitempty"`
	LastModifiedDate *time.Time                 `json:"LastModifiedDate,omitempty"`
}

type TrivyResult struct {
	Target          string                       `json:"Target"`
	Class           string                       `json:"Class,omitempty"`
	Type            string                       `json:"Type,omitempty"`
	Packages        []TrivyPackage               `json:"Packages,omitempty"`
	Vulnerabilities []TrivyDetectedVulnerability `json:"Vulnerabilities,omitempty"`
	CustomResources []TrivyCustomResource        `json:"CustomResources,omitempty"`
}

// PostScan converts Trivy's Class="custom" runtime CustomResources into standard
// lang-pkgs Results (Type="jdk" and Type="node") with Packages and Vulnerabilities.
func PostScan(input []TrivyResult, bundle *advisories.Bundle) []TrivyResult {
	if bundle == nil {
		return nil
	}

	var out []TrivyResult
	seenJDK := make(map[string]bool)

	type nodeCandidate struct {
		filePath string
		version  string
		source   string
		layer    TrivyLayer
	}
	var nodeCandidates []nodeCandidate

	for _, res := range input {
		if res.Class != "custom" {
			continue
		}
		for _, cr := range res.CustomResources {
			filePath := strings.TrimPrefix(cr.FilePath, "/")
			switch cr.Type {
			case ResourceTypeJDK:
				var rel parser.JDKRelease
				if err := json.Unmarshal(cr.Data, &rel); err != nil || rel.Version == "" {
					continue
				}
				key := filePath + "@" + rel.Version
				if rel.ImplementorVersion != "" {
					key += "@" + rel.ImplementorVersion
				}
				if seenJDK[key] {
					continue
				}
				seenJDK[key] = true
				out = append(out, buildJDKResult(filePath, rel, cr.Layer, bundle))

			case ResourceTypeNode:
				var rt parser.NodeRuntime
				if err := json.Unmarshal(cr.Data, &rt); err != nil || rt.Version == "" {
					continue
				}
				nodeCandidates = append(nodeCandidates, nodeCandidate{
					filePath: filePath,
					version:  rt.Version,
					source:   rt.Source,
					layer:    cr.Layer,
				})
			}
		}
	}

	// Deduplicate Node.js header + binary detections for the same version
	// within a single image (preferring include/node/node_version.h).
	sort.SliceStable(nodeCandidates, func(i, j int) bool {
		if nodeCandidates[i].version != nodeCandidates[j].version {
			return nodeCandidates[i].version < nodeCandidates[j].version
		}
		if nodeCandidates[i].source != nodeCandidates[j].source {
			return nodeCandidates[i].source == "header"
		}
		return nodeCandidates[i].filePath < nodeCandidates[j].filePath
	})
	seenNodeVer := make(map[string]bool)
	for _, cand := range nodeCandidates {
		if seenNodeVer[cand.version] {
			continue
		}
		seenNodeVer[cand.version] = true
		out = append(out, buildNodeResult(cand.filePath, cand.version, cand.layer, bundle))
	}

	return out
}

func buildJDKResult(filePath string, rel parser.JDKRelease, layer TrivyLayer, bundle *advisories.Bundle) TrivyResult {
	installedVer := rel.Version
	var advs []advisories.JDKAdvisory
	var correttoVer CorrettoVersion
	useCorretto := false

	if cv, ok := ParseCorrettoRelease(rel); ok {
		if cAdvs := bundle.CorrettoByMajor[strconv.Itoa(cv.Major)]; len(cAdvs) > 0 {
			useCorretto = true
			correttoVer = cv
			installedVer = cv.String()
			advs = cAdvs
		}
	}
	if !useCorretto {
		advs = bundle.JDKUpstream
		if len(advs) == 0 {
			advs = bundle.JDKByMajor[jdkMajorVersion(rel.Version)]
		}
	}

	pkgID := "openjdk@" + installedVer
	ident := makePkgIdentifier("jdk", "openjdk", filePath, installedVer)

	var vulns []TrivyDetectedVulnerability
	for _, adv := range advs {
		var vulnerable bool
		if useCorretto {
			vulnerable = IsCorrettoVulnerable(correttoVer, adv)
		} else {
			vulnerable = IsJDKVulnerable(rel.Version, adv)
		}
		if !vulnerable {
			continue
		}
		detail := bundle.Vulns[adv.ID]
		if !JDKModulesMatch(rel.Modules, RequiredJDKModules(detail.Description)) {
			continue
		}
		vulns = append(vulns, buildDetectedVuln(vulnParams{
			cveID:        adv.ID,
			vendorIDs:    adv.VendorIDs,
			pkgID:        pkgID,
			pkgName:      "openjdk",
			pkgPath:      filePath,
			ident:        ident,
			installedVer: installedVer,
			fixedVer:     adv.FixedVersion,
			advSeverity:  adv.Severity,
			advStatus:    adv.Status,
			layer:        layer,
			dataSource:   adv.DataSource,
		}, detail))
	}

	return TrivyResult{
		Target: filePath,
		Class:  "lang-pkgs",
		Type:   "jdk",
		Packages: []TrivyPackage{{
			ID:         pkgID,
			Name:       "openjdk",
			Version:    installedVer,
			FilePath:   filePath,
			Layer:      layer,
			Identifier: ident,
		}},
		Vulnerabilities: vulns,
	}
}

func buildNodeResult(filePath, version string, layer TrivyLayer, bundle *advisories.Bundle) TrivyResult {
	pkgID := "node@" + version
	ident := makePkgIdentifier("node", "node", filePath, version)

	var vulns []TrivyDetectedVulnerability
	seenCVE := make(map[string]bool)
	for _, adv := range bundle.Node {
		if !NodeEnvMatchesLinux(adv.AffectedEnvironments) {
			continue
		}
		if !IsNodeVulnerable(version, adv) {
			continue
		}
		if seenCVE[adv.ID] {
			continue
		}
		seenCVE[adv.ID] = true

		vulns = append(vulns, buildDetectedVuln(vulnParams{
			cveID:        adv.ID,
			pkgID:        pkgID,
			pkgName:      "node",
			pkgPath:      filePath,
			ident:        ident,
			installedVer: version,
			fixedVer:     ResolveNodeFixedVersion(version, adv.PatchedVersions),
			advSeverity:  adv.Severity,
			layer:        layer,
			dataSource:   adv.DataSource,
		}, bundle.Vulns[adv.ID]))
	}

	return TrivyResult{
		Target: filePath,
		Class:  "lang-pkgs",
		Type:   "node",
		Packages: []TrivyPackage{{
			ID:         pkgID,
			Name:       "node",
			Version:    version,
			FilePath:   filePath,
			Layer:      layer,
			Identifier: ident,
		}},
		Vulnerabilities: vulns,
	}
}

type vulnParams struct {
	cveID        string
	vendorIDs    []string
	pkgID        string
	pkgName      string
	pkgPath      string
	ident        TrivyPkgIdentifier
	installedVer string
	fixedVer     string
	advSeverity  int
	advStatus    int
	layer        TrivyLayer
	dataSource   *advisories.DataSource
}

func buildDetectedVuln(p vulnParams, detail advisories.VulnDetail) TrivyDetectedVulnerability {
	dsID := ""
	if p.dataSource != nil {
		dsID = p.dataSource.ID
	}
	sev, sevSrc := pickSeverity(p.cveID, detail, p.advSeverity, dsID)

	status := "affected"
	if p.fixedVer != "" {
		status = "fixed"
	} else {
		switch p.advStatus {
		case 5:
			status = "will_not_fix"
		case 6:
			status = "fix_deferred"
		case 7:
			status = "end_of_life"
		}
	}

	primaryURL := ""
	if strings.HasPrefix(p.cveID, "CVE-") {
		primaryURL = "https://avd.aquasec.com/nvd/" + strings.ToLower(p.cveID)
	}

	return TrivyDetectedVulnerability{
		VulnerabilityID:  p.cveID,
		VendorIDs:        p.vendorIDs,
		PkgID:            p.pkgID,
		PkgName:          p.pkgName,
		PkgPath:          p.pkgPath,
		PkgIdentifier:    p.ident,
		InstalledVersion: p.installedVer,
		FixedVersion:     p.fixedVer,
		Status:           status,
		Layer:            p.layer,
		SeveritySource:   sevSrc,
		PrimaryURL:       primaryURL,
		DataSource:       p.dataSource,
		Title:            detail.Title,
		Description:      detail.Description,
		Severity:         sev,
		CweIDs:           detail.CweIDs,
		VendorSeverity:   detail.VendorSeverity,
		CVSS:             detail.CVSS,
		References:       detail.References,
		PublishedDate:    detail.PublishedDate,
		LastModifiedDate: detail.LastModifiedDate,
	}
}

func makePkgIdentifier(targetType, pkgName, filePath, version string) TrivyPkgIdentifier {
	sum := sha256.Sum256([]byte(targetType + ":" + filePath + ":" + version))
	return TrivyPkgIdentifier{
		UID:  hex.EncodeToString(sum[:8]),
		PURL: fmt.Sprintf("pkg:generic/%s@%s", pkgName, url.QueryEscape(version)),
	}
}

func pickSeverity(vulnID string, detail advisories.VulnDetail, advSev int, dsID string) (string, string) {
	candidates := []string{dsID, "nvd"}
	if strings.HasPrefix(vulnID, "GHSA-") {
		candidates = []string{dsID, "ghsa", "nvd"}
	}
	for _, src := range candidates {
		if src == "" {
			continue
		}
		if sev, ok := detail.VendorSeverity[src]; ok && sev > 0 {
			return severityName(sev), src
		}
	}
	if detail.Severity != "" && detail.Severity != "UNKNOWN" {
		return detail.Severity, ""
	}
	if advSev > 0 {
		return severityName(advSev), dsID
	}
	if len(detail.VendorSeverity) > 0 {
		keys := make([]string, 0, len(detail.VendorSeverity))
		for k := range detail.VendorSeverity {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if sev := detail.VendorSeverity[k]; sev > 0 {
				return severityName(sev), k
			}
		}
	}
	return "UNKNOWN", ""
}

func severityName(v int) string {
	switch v {
	case 1:
		return "LOW"
	case 2:
		return "MEDIUM"
	case 3:
		return "HIGH"
	case 4:
		return "CRITICAL"
	default:
		return "UNKNOWN"
	}
}
