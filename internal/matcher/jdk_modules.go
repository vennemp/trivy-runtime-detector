package matcher

import (
	"slices"
	"strings"
)

// oracleComponentModules maps unambiguous Oracle Java SE advisory component names
// (from NVD/Oracle CPU descriptions like "(component: 2D)" or "(subcomponent: Sound)")
// to the JPMS module(s) required for the vulnerability to apply.
//
// Core/broad components (Hotspot, Compiler, Libraries, JSSE, Security, Networking,
// Serialization, Concurrency, Utility, Serviceability, JAAS, Keytool, JDK tools)
// are intentionally omitted so CVEs in those areas are never suppressed.
var oracleComponentModules = map[string][]string{
	"2d":                      {"java.desktop"},
	"awt":                     {"java.desktop"},
	"swing":                   {"java.desktop"},
	"imageio":                 {"java.desktop"},
	"sound":                   {"java.desktop"},
	"javafx":                  {"javafx.base", "javafx.graphics", "javafx.controls", "javafx.web", "javafx.fxml", "javafx.media", "javafx.swing"},
	"jaxp":                    {"java.xml"},
	"jndi":                    {"java.naming"},
	"rmi":                     {"java.rmi", "java.management.rmi"},
	"jgss":                    {"java.security.jgss", "jdk.security.jgss"},
	"kerberos":                {"java.security.jgss", "jdk.security.jgss"},
	"lightweight http server": {"jdk.httpserver"},
	"jdbc":                    {"java.sql", "java.sql.rowset"},
	"javadoc":                 {"jdk.javadoc"},
	"scripting":               {"java.scripting", "jdk.scripting.nashorn"},
}

// RequiredJDKModules extracts the required JPMS modules from an Oracle Java SE /
// OpenJDK CVE description if (and only if) every listed advisory component maps
// unambiguously to non-base JPMS modules. Returns nil when unscoped or ambiguous
// (fail-open: vulnerability always applies).
func RequiredJDKModules(description string) []string {
	if description == "" {
		return nil
	}
	lower := strings.ToLower(description)
	if !strings.Contains(lower, "java se") && !strings.Contains(lower, "openjdk") {
		return nil
	}

	compRaw := extractOracleComponent(lower)
	if compRaw == "" {
		return nil
	}

	var required []string
	parts := strings.Split(compRaw, ",")
	for _, part := range parts {
		comp := strings.TrimSpace(part)
		if comp == "" {
			continue
		}
		mods, ok := oracleComponentModules[comp]
		if !ok {
			// Any core/unknown component in a multi-component list keeps the CVE unscoped.
			return nil
		}
		for _, m := range mods {
			if !slices.Contains(required, m) {
				required = append(required, m)
			}
		}
	}
	return required
}

// JDKModulesMatch reports whether a JDK with the given MODULES list is potentially
// affected by a CVE requiring at least one module in requiredModules.
// Returns true (fail-open) if installedModules is empty (e.g. JDK 8 or release file
// without MODULES) or if requiredModules is empty (unscoped/core CVE).
func JDKModulesMatch(installedModules, requiredModules []string) bool {
	if len(installedModules) == 0 || len(requiredModules) == 0 {
		return true
	}
	for _, req := range requiredModules {
		if slices.Contains(installedModules, req) {
			return true
		}
	}
	return false
}

func extractOracleComponent(lowerDesc string) string {
	for _, prefix := range []string{"(component:", "(subcomponent:"} {
		idx := strings.Index(lowerDesc, prefix)
		if idx < 0 {
			continue
		}
		rest := lowerDesc[idx+len(prefix):]
		end := strings.IndexByte(rest, ')')
		if end < 0 {
			continue
		}
		return strings.TrimSpace(rest[:end])
	}
	return ""
}
