package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/vennemp/trivy-runtime-detector/internal/advisories"
	"github.com/vennemp/trivy-runtime-detector/internal/matcher"
	bolt "go.etcd.io/bbolt"
)

const defaultNodeFeedURL = "https://raw.githubusercontent.com/nodejs/security-wg/main/vuln/core/index.json"

type rawDBAdvisory struct {
	VendorIDs          []string `json:"VendorIDs"`
	Severity           int      `json:"Severity"`
	Status             int      `json:"Status"`
	FixedVersion       string   `json:"FixedVersion"`
	VulnerableVersions []string `json:"VulnerableVersions"`
	PatchedVersions    []string `json:"PatchedVersions"`
	UnaffectedVersions []string `json:"UnaffectedVersions"`
}

type rawDBVuln struct {
	Title            string                     `json:"Title"`
	Description      string                     `json:"Description"`
	Severity         string                     `json:"Severity"`
	CweIDs           []string                   `json:"CweIDs"`
	VendorSeverity   map[string]int             `json:"VendorSeverity"`
	CVSS             map[string]advisories.CVSS `json:"CVSS"`
	References       []string                   `json:"References"`
	PublishedDate    *time.Time                 `json:"PublishedDate"`
	LastModifiedDate *time.Time                 `json:"LastModifiedDate"`
}

type rawNodeEntry struct {
	CVE                  []string        `json:"cve"`
	Vulnerable           string          `json:"vulnerable"`
	Patched              string          `json:"patched"`
	Ref                  string          `json:"ref"`
	Description          string          `json:"description"`
	Overview             string          `json:"overview"`
	Severity             string          `json:"severity"`
	CVSSVector           string          `json:"cvss"`
	CVSSScore            json.RawMessage `json:"cvss_score"`
	AffectedEnvironments []string        `json:"affectedEnvironments"`
}

func main() {
	var (
		trivyDBPath = flag.String("trivy-db", "", "path to Trivy trivy.db BoltDB file")
		nodeFile    = flag.String("node-index", "", "optional local path to nodejs/security-wg vuln/core/index.json (fetches from GitHub if empty)")
		nodeURL     = flag.String("node-url", defaultNodeFeedURL, "URL for nodejs/security-wg vuln/core/index.json")
		outputPath  = flag.String("output", "internal/advisories/embedded/data.json.gz", "output path for gzipped advisory bundle")
	)
	flag.Parse()

	dbPath := *trivyDBPath
	if dbPath == "" {
		dbPath = findDefaultTrivyDB()
	}
	if dbPath == "" {
		fatalf("trivy.db not found; pass --trivy-db /path/to/trivy.db")
	}

	db, err := bolt.Open(dbPath, 0o400, &bolt.Options{ReadOnly: true, Timeout: 5 * time.Second})
	if err != nil {
		fatalf("open trivy.db: %v", err)
	}
	defer db.Close()

	bundle := advisories.Bundle{
		GeneratedAt:     time.Now().UTC().Format(time.RFC3339),
		JDKByMajor:      make(map[string][]advisories.JDKAdvisory),
		CorrettoByMajor: make(map[string][]advisories.JDKAdvisory),
		Vulns:           make(map[string]advisories.VulnDetail),
	}
	cveIDs := make(map[string]struct{})

	// 1. Read OpenJDK (upstream openjdk:: or Debian openjdk-* fallback) and optional node:: from trivy.db.
	if err := db.View(func(tx *bolt.Tx) error {
		dsBucket := tx.Bucket([]byte("data-source"))
		readDS := func(rootName string) *advisories.DataSource {
			if dsBucket == nil {
				return nil
			}
			raw := dsBucket.Get([]byte(rootName))
			if len(raw) == 0 {
				return nil
			}
			var ds advisories.DataSource
			if json.Unmarshal(raw, &ds) != nil {
				return nil
			}
			return &ds
		}

		forEachLangPrefix(tx, "openjdk::", "openjdk", func(rootName, cveID string, raw rawDBAdvisory) {
			bundle.JDKUpstream = append(bundle.JDKUpstream, advisories.JDKAdvisory{
				ID:                 cveID,
				VendorIDs:          raw.VendorIDs,
				Severity:           raw.Severity,
				Status:             raw.Status,
				FixedVersion:       raw.FixedVersion,
				VulnerableVersions: raw.VulnerableVersions,
				PatchedVersions:    raw.PatchedVersions,
				UnaffectedVersions: raw.UnaffectedVersions,
				DataSource:         readDS(rootName),
			})
			cveIDs[cveID] = struct{}{}
		})

		if len(bundle.JDKUpstream) == 0 {
			for _, line := range []struct {
				major, release, pkg string
			}{
				{"8", "10", "openjdk-8"},
				{"11", "11", "openjdk-11"},
				{"17", "12", "openjdk-17"},
				{"21", "13", "openjdk-21"},
				{"25", "13", "openjdk-25"},
			} {
				rootName := "debian " + line.release
				root := tx.Bucket([]byte(rootName))
				if root == nil {
					continue
				}
				pkgBkt := root.Bucket([]byte(line.pkg))
				if pkgBkt == nil {
					continue
				}
				ds := readDS(rootName)
				if ds == nil {
					ds = &advisories.DataSource{
						ID:   "debian",
						Name: "Debian Security Tracker",
						URL:  "https://salsa.debian.org/security-tracker-team/security-tracker",
					}
				}
				var list []advisories.JDKAdvisory
				_ = pkgBkt.ForEach(func(k, v []byte) error {
					if len(v) == 0 {
						return nil
					}
					var raw rawDBAdvisory
					if json.Unmarshal(v, &raw) != nil {
						return nil
					}
					cveID := string(k)
					adv := advisories.JDKAdvisory{
						ID:         cveID,
						VendorIDs:  raw.VendorIDs,
						Severity:   raw.Severity,
						Status:     raw.Status,
						DataSource: ds,
					}
					if raw.FixedVersion == "" {
						adv.VulnerableVersions = []string{">=0"}
					} else {
						upstream := matcher.StripDebianJDKRevision(raw.FixedVersion)
						adv.FixedVersion = upstream
						adv.VulnerableVersions = []string{"<" + upstream}
						adv.PatchedVersions = []string{upstream}
					}
					list = append(list, adv)
					cveIDs[cveID] = struct{}{}
					return nil
				})
				sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
				bundle.JDKByMajor[line.major] = list
			}
		}

		// 1b. Read Amazon Corretto vendor advisories from Amazon Linux ALAS buckets
		// (AL2023 preferred, supplemented with AL2 for older historical CVEs on 11/17).
		correttoLines := []struct {
			major string
			pkg   string
		}{
			{"8", "java-1.8.0-amazon-corretto"},
			{"11", "java-11-amazon-corretto"},
			{"17", "java-17-amazon-corretto"},
			{"21", "java-21-amazon-corretto"},
			{"22", "java-22-amazon-corretto"},
			{"23", "java-23-amazon-corretto"},
			{"24", "java-24-amazon-corretto"},
			{"25", "java-25-amazon-corretto"},
			{"26", "java-26-amazon-corretto"},
			{"27", "java-27-amazon-corretto"},
		}
		for _, line := range correttoLines {
			byCVE := make(map[string]advisories.JDKAdvisory)
			for _, osBucket := range []string{"amazon linux 2023", "amazon linux 2"} {
				root := tx.Bucket([]byte(osBucket))
				if root == nil {
					continue
				}
				pkgBkt := root.Bucket([]byte(line.pkg))
				if pkgBkt == nil {
					continue
				}
				ds := readDS(osBucket)
				if ds == nil {
					ds = &advisories.DataSource{
						ID:   "amazon",
						Name: "Amazon Linux Security Center",
						URL:  "https://alas.aws.amazon.com/",
					}
				}
				_ = pkgBkt.ForEach(func(k, v []byte) error {
					if len(v) == 0 {
						return nil
					}
					cveID := string(k)
					if _, exists := byCVE[cveID]; exists {
						return nil
					}
					var raw rawDBAdvisory
					if json.Unmarshal(v, &raw) != nil {
						return nil
					}
					if raw.FixedVersion == "" {
						return nil
					}
					cv, ok := matcher.ParseCorrettoRPMVersion(raw.FixedVersion)
					if !ok {
						return nil
					}
					fixed := cv.String()
					byCVE[cveID] = advisories.JDKAdvisory{
						ID:           cveID,
						VendorIDs:    raw.VendorIDs,
						Severity:     raw.Severity,
						Status:       raw.Status,
						FixedVersion: fixed,
						DataSource:   ds,
					}
					cveIDs[cveID] = struct{}{}
					return nil
				})
			}
			if len(byCVE) > 0 {
				list := make([]advisories.JDKAdvisory, 0, len(byCVE))
				for _, adv := range byCVE {
					list = append(list, adv)
				}
				sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
				bundle.CorrettoByMajor[line.major] = list
			}
		}

		forEachLangPrefix(tx, "node::", "node", func(rootName, cveID string, raw rawDBAdvisory) {
			bundle.Node = append(bundle.Node, advisories.NodeAdvisory{
				ID:                 cveID,
				Severity:           raw.Severity,
				VulnerableVersions: raw.VulnerableVersions,
				PatchedVersions:    raw.PatchedVersions,
				UnaffectedVersions: raw.UnaffectedVersions,
				DataSource:         readDS(rootName),
			})
			cveIDs[cveID] = struct{}{}
		})
		return nil
	}); err != nil {
		fatalf("read trivy.db: %v", err)
	}

	// 2. Load Node.js core advisories from nodejs/security-wg if node:: was empty.
	nodeFeedVulns := make(map[string]advisories.VulnDetail)
	if len(bundle.Node) == 0 {
		var rawNodeBytes []byte
		if *nodeFile != "" {
			rawNodeBytes, err = os.ReadFile(*nodeFile)
		} else {
			rawNodeBytes, err = fetchURL(*nodeURL)
		}
		if err != nil {
			fatalf("load nodejs/security-wg index: %v", err)
		}
		nodeAdvs, vulns, err := parseNodeFeed(rawNodeBytes)
		if err != nil {
			fatalf("parse nodejs/security-wg index: %v", err)
		}
		bundle.Node = nodeAdvs
		nodeFeedVulns = vulns
		for _, a := range nodeAdvs {
			cveIDs[a.ID] = struct{}{}
		}
	}

	// 3. Hydrate vulnerability details from trivy.db's vulnerability bucket.
	if err := db.View(func(tx *bolt.Tx) error {
		vulnBkt := tx.Bucket([]byte("vulnerability"))
		for cveID := range cveIDs {
			var d advisories.VulnDetail
			if vulnBkt != nil {
				if raw := vulnBkt.Get([]byte(cveID)); len(raw) > 0 {
					var rv rawDBVuln
					if json.Unmarshal(raw, &rv) == nil {
						d = advisories.VulnDetail{
							Title:            rv.Title,
							Description:      rv.Description,
							Severity:         rv.Severity,
							CweIDs:           rv.CweIDs,
							VendorSeverity:   rv.VendorSeverity,
							CVSS:             rv.CVSS,
							References:       rv.References,
							PublishedDate:    rv.PublishedDate,
							LastModifiedDate: rv.LastModifiedDate,
						}
					}
				}
			}
			if fv, ok := nodeFeedVulns[cveID]; ok {
				d = mergeVuln(d, fv)
			}
			// Keep bundle compact: cap very long reference lists to 5 URLs.
			if len(d.References) > 5 {
				d.References = d.References[:5]
			}
			bundle.Vulns[cveID] = d
		}
		return nil
	}); err != nil {
		fatalf("hydrate vulns from trivy.db: %v", err)
	}

	// Write gzipped JSON deterministically.
	jsonBytes, err := json.Marshal(&bundle)
	if err != nil {
		fatalf("marshal bundle: %v", err)
	}
	var gzBuf bytes.Buffer
	gw, err := gzip.NewWriterLevel(&gzBuf, gzip.BestCompression)
	if err != nil {
		fatalf("gzip init: %v", err)
	}
	if _, err := gw.Write(jsonBytes); err != nil {
		fatalf("gzip write: %v", err)
	}
	if err := gw.Close(); err != nil {
		fatalf("gzip close: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(*outputPath), 0o755); err != nil {
		fatalf("mkdir output dir: %v", err)
	}
	if err := os.WriteFile(*outputPath, gzBuf.Bytes(), 0o644); err != nil {
		fatalf("write output: %v", err)
	}

	jdkTotal := len(bundle.JDKUpstream)
	for _, list := range bundle.JDKByMajor {
		jdkTotal += len(list)
	}
	correttoTotal := 0
	for _, list := range bundle.CorrettoByMajor {
		correttoTotal += len(list)
	}
	fmt.Printf("wrote %s (%d bytes gz / %d bytes json): %d OpenJDK advisories, %d Corretto advisories, %d Node.js advisories, %d CVE details\n",
		*outputPath, gzBuf.Len(), len(jsonBytes), jdkTotal, correttoTotal, len(bundle.Node), len(bundle.Vulns))
}

func forEachLangPrefix(tx *bolt.Tx, prefixStr, pkgName string, fn func(rootName, cveID string, raw rawDBAdvisory)) {
	prefix := []byte(prefixStr)
	c := tx.Cursor()
	for k, _ := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, _ = c.Next() {
		root := tx.Bucket(k)
		if root == nil {
			continue
		}
		pkgBkt := root.Bucket([]byte(pkgName))
		if pkgBkt == nil {
			continue
		}
		_ = pkgBkt.ForEach(func(cveKey, val []byte) error {
			if len(val) == 0 {
				return nil
			}
			var raw rawDBAdvisory
			if json.Unmarshal(val, &raw) != nil {
				return nil
			}
			fn(string(k), string(cveKey), raw)
			return nil
		})
	}
}

func parseNodeFeed(raw []byte) ([]advisories.NodeAdvisory, map[string]advisories.VulnDetail, error) {
	var index map[string]rawNodeEntry
	if err := json.Unmarshal(raw, &index); err != nil {
		return nil, nil, err
	}
	keys := make([]string, 0, len(index))
	for k := range index {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	ds := advisories.DataSource{
		ID:   "nodejs",
		Name: "Node.js Ecosystem Security Working Group",
		URL:  "https://github.com/nodejs/security-wg",
	}
	var out []advisories.NodeAdvisory
	vulns := make(map[string]advisories.VulnDetail)
	seen := make(map[string]bool)

	for _, k := range keys {
		e := index[k]
		if len(e.CVE) == 0 {
			continue
		}
		vulnRanges := splitRanges(e.Vulnerable)
		patchRanges := splitRanges(e.Patched)
		sevInt := sevToInt(e.Severity)
		score := parseScore(e.CVSSScore)

		for _, cveID := range e.CVE {
			cveID = strings.TrimSpace(cveID)
			if cveID == "" {
				continue
			}
			dedupe := cveID + "|" + strings.Join(vulnRanges, "||") + "|" + strings.Join(patchRanges, "||")
			if seen[dedupe] {
				continue
			}
			seen[dedupe] = true

			out = append(out, advisories.NodeAdvisory{
				ID:                   cveID,
				Severity:             sevInt,
				VulnerableVersions:   vulnRanges,
				PatchedVersions:      patchRanges,
				AffectedEnvironments: e.AffectedEnvironments,
				DataSource:           &ds,
			})
			d := advisories.VulnDetail{
				Title:       strings.TrimSpace(e.Description),
				Description: strings.TrimSpace(e.Overview),
				Severity:    strings.ToUpper(strings.TrimSpace(e.Severity)),
			}
			if sevInt > 0 {
				d.VendorSeverity = map[string]int{ds.ID: sevInt}
			}
			if e.Ref != "" {
				d.References = []string{strings.TrimSpace(e.Ref)}
			}
			if e.CVSSVector != "" || score > 0 {
				cv := advisories.CVSS{}
				if strings.HasPrefix(e.CVSSVector, "CVSS:4.0/") {
					cv.V40Vector = e.CVSSVector
					cv.V40Score = score
				} else {
					cv.V3Vector = e.CVSSVector
					cv.V3Score = score
				}
				d.CVSS = map[string]advisories.CVSS{ds.ID: cv}
			}
			vulns[cveID] = d
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ID != out[j].ID {
			return out[i].ID < out[j].ID
		}
		return strings.Join(out[i].VulnerableVersions, "||") < strings.Join(out[j].VulnerableVersions, "||")
	})
	return out, vulns, nil
}

func mergeVuln(dbV, feedV advisories.VulnDetail) advisories.VulnDetail {
	out := dbV
	if out.Title == "" {
		out.Title = feedV.Title
	}
	if out.Description == "" {
		out.Description = feedV.Description
	}
	if out.Severity == "" || out.Severity == "UNKNOWN" {
		out.Severity = feedV.Severity
	}
	if len(feedV.VendorSeverity) > 0 {
		m := make(map[string]int, len(out.VendorSeverity)+len(feedV.VendorSeverity))
		for k, v := range feedV.VendorSeverity {
			m[k] = v
		}
		for k, v := range out.VendorSeverity {
			m[k] = v
		}
		out.VendorSeverity = m
	}
	if len(feedV.CVSS) > 0 {
		m := make(map[string]advisories.CVSS, len(out.CVSS)+len(feedV.CVSS))
		for k, v := range feedV.CVSS {
			m[k] = v
		}
		for k, v := range out.CVSS {
			m[k] = v
		}
		out.CVSS = m
	}
	if len(feedV.References) > 0 {
		seen := make(map[string]bool, len(out.References))
		for _, r := range out.References {
			seen[r] = true
		}
		for _, r := range feedV.References {
			if !seen[r] {
				out.References = append(out.References, r)
			}
		}
	}
	return out
}

func splitRanges(raw string) []string {
	var out []string
	for p := range strings.SplitSeq(strings.TrimSpace(raw), "||") {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func sevToInt(s string) int {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "LOW":
		return 1
	case "MEDIUM", "MODERATE":
		return 2
	case "HIGH":
		return 3
	case "CRITICAL":
		return 4
	default:
		return 0
	}
}

func parseScore(raw json.RawMessage) float64 {
	s := strings.Trim(strings.TrimSpace(string(raw)), `"`)
	if s == "" || s == "null" {
		return 0
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || f <= 0 {
		return 0
	}
	return f
}

func fetchURL(rawURL string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "trivy-runtime-detector-gen")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, rawURL)
	}
	return io.ReadAll(resp.Body)
}

func findDefaultTrivyDB() string {
	var candidates []string
	if dir, err := os.UserCacheDir(); err == nil && dir != "" {
		candidates = append(candidates, filepath.Join(dir, "trivy", "db", "trivy.db"))
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		candidates = append(candidates,
			filepath.Join(home, ".cache", "trivy", "db", "trivy.db"),
			filepath.Join(home, ".cache", "trivy", "vdr", "db", "trivy.db"),
		)
	}
	for _, p := range candidates {
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p
		}
	}
	return ""
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "gen-advisories: "+format+"\n", args...)
	os.Exit(1)
}
