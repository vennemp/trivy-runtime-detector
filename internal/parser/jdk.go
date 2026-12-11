package parser

import (
	"bufio"
	"fmt"
	"io"
	"strconv"
	"strings"
)

const maxReleaseFileBytes = 64 * 1024

// JDKRelease holds normalized metadata parsed from a <JAVA_HOME>/release file.
type JDKRelease struct {
	Version            string   `json:"version"`
	JavaVersion        string   `json:"java_version,omitempty"`
	RuntimeVersion     string   `json:"runtime_version,omitempty"`
	Implementor        string   `json:"implementor,omitempty"`
	ImplementorVersion string   `json:"implementor_version,omitempty"`
	Modules            []string `json:"modules,omitempty"`
}

// ParseJDKRelease parses a JDK <JAVA_HOME>/release metadata file.
// Returns (nil, nil) if the file is not a JDK release file (missing JAVA_VERSION
// or lacking a JDK metadata marker such as JAVA_RUNTIME_VERSION, IMPLEMENTOR,
// IMPLEMENTOR_VERSION, or MODULES).
func ParseJDKRelease(r io.Reader) (*JDKRelease, error) {
	var javaVer, runtimeVer, implementor, implementorVer string
	var modules []string
	var hasMarker bool

	limited := io.LimitReader(r, maxReleaseFileBytes)
	scanner := bufio.NewScanner(limited)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), `"`)
		switch strings.TrimSpace(k) {
		case "JAVA_VERSION":
			javaVer = v
		case "JAVA_RUNTIME_VERSION":
			runtimeVer = v
			if v != "" {
				hasMarker = true
			}
		case "IMPLEMENTOR":
			implementor = v
			if v != "" {
				hasMarker = true
			}
		case "IMPLEMENTOR_VERSION":
			implementorVer = v
			if v != "" {
				hasMarker = true
			}
		case "MODULES":
			if v != "" {
				hasMarker = true
				modules = strings.Fields(v)
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if javaVer == "" || !hasMarker {
		return nil, nil
	}

	ver, err := NormalizeJDKVersion(javaVer, runtimeVer)
	if err != nil {
		return nil, err
	}

	return &JDKRelease{
		Version:            ver,
		JavaVersion:        javaVer,
		RuntimeVersion:     runtimeVer,
		Implementor:        implementor,
		ImplementorVersion: implementorVer,
		Modules:            modules,
	}, nil
}

// NormalizeJDKVersion normalizes JEP 322 and legacy 1.8.0_* JDK versions.
func NormalizeJDKVersion(javaVer, runtimeVer string) (string, error) {
	raw := runtimeVer
	if raw == "" {
		raw = javaVer
	}

	if after, ok := strings.CutPrefix(raw, "1."); ok {
		base, suffix, hasDash := strings.Cut(after, "-")
		base = strings.ReplaceAll(base, "_", ".")
		if err := validateNumericVersion(base); err != nil {
			return "", fmt.Errorf("invalid JDK version %q: %w", raw, err)
		}
		var pre string
		var build int
		var hasBuild bool
		if hasDash {
			for part := range strings.SplitSeq(suffix, "-") {
				if part == "" {
					continue
				}
				if !hasBuild && strings.HasPrefix(part, "b") {
					rest := strings.TrimPrefix(part, "b")
					if rest != "" && isAllDigits(rest) {
						if bNum, err := strconv.Atoi(rest); err == nil {
							build = bNum
							hasBuild = true
							continue
						}
					}
				}
				if pre == "" && !hasBuild && !strings.EqualFold(part, "ga") && isAlphaNumeric(part) {
					pre = part
				}
			}
		}
		return formatVersion(base, pre, build, hasBuild), nil
	}

	beforePlus, afterPlus, hasPlus := strings.Cut(raw, "+")
	base, preAndOpt, hasDash := strings.Cut(beforePlus, "-")
	if err := validateNumericVersion(base); err != nil {
		return "", fmt.Errorf("invalid JDK version %q: %w", raw, err)
	}
	var pre string
	if hasDash {
		candidate, _, _ := strings.Cut(preAndOpt, "-")
		if candidate != "" && isAlphaNumeric(candidate) {
			pre = candidate
		}
	}
	var build int
	var hasBuild bool
	if hasPlus {
		digits := leadingDigits(afterPlus)
		if digits != "" {
			if bNum, err := strconv.Atoi(digits); err == nil {
				build = bNum
				hasBuild = true
			}
		}
	}
	return formatVersion(base, pre, build, hasBuild), nil
}

func formatVersion(base, pre string, build int, hasBuild bool) string {
	var b strings.Builder
	b.WriteString(base)
	if pre != "" {
		b.WriteByte('-')
		b.WriteString(pre)
	}
	if hasBuild {
		fmt.Fprintf(&b, "+%d", build)
	}
	return b.String()
}

func validateNumericVersion(ver string) error {
	if ver == "" {
		return fmt.Errorf("empty version")
	}
	for part := range strings.SplitSeq(ver, ".") {
		if part == "" || !isAllDigits(part) {
			return fmt.Errorf("invalid numeric segment %q", part)
		}
	}
	return nil
}

func isAllDigits(s string) bool {
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

func isAlphaNumeric(s string) bool {
	for i := range len(s) {
		c := s[i]
		isDigit := c >= '0' && c <= '9'
		isLower := c >= 'a' && c <= 'z'
		isUpper := c >= 'A' && c <= 'Z'
		if !isDigit && !isLower && !isUpper {
			return false
		}
	}
	return s != ""
}

func leadingDigits(s string) string {
	var i int
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return s[:i]
}
