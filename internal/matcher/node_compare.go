package matcher

import (
	"fmt"
	"slices"
	"strings"

	npmversion "github.com/aquasecurity/go-npm-version/pkg"
	"github.com/vennemp/trivy-runtime-detector/internal/advisories"
)

// MatchNodeVersion checks whether a Node.js version satisfies an npm semver constraint.
func MatchNodeVersion(currentVersion, constraint string) (bool, error) {
	v, err := npmversion.NewVersion(currentVersion)
	if err != nil {
		return false, fmt.Errorf("Node.js version error (%s): %w", currentVersion, err)
	}
	c, err := npmversion.NewConstraints(constraint, npmversion.WithPreRelease(true))
	if err != nil {
		return false, fmt.Errorf("Node.js constraint error (%s): %w", constraint, err)
	}
	return c.Check(v), nil
}

func IsNodeVulnerable(pkgVer string, adv advisories.NodeAdvisory) bool {
	if slices.Contains(adv.VulnerableVersions, "") || slices.Contains(adv.PatchedVersions, "") {
		return true
	}
	var matched bool
	var err error
	if len(adv.VulnerableVersions) > 0 {
		matched, err = MatchNodeVersion(pkgVer, strings.Join(adv.VulnerableVersions, " || "))
		if err != nil || !matched {
			return false
		}
	}
	secure := slices.Concat(adv.PatchedVersions, adv.UnaffectedVersions)
	if len(secure) == 0 {
		return matched
	}
	isSecure, err := MatchNodeVersion(pkgVer, strings.Join(secure, " || "))
	if err != nil {
		return false
	}
	return !isSecure
}

// ResolveNodeFixedVersion selects the patched version matching the installed
// major line (e.g. "22.23.4" from ["^22.23.4", "^24.22.1"] for 22.14.0).
func ResolveNodeFixedVersion(installedVer string, patched []string) string {
	if len(patched) == 0 {
		return ""
	}
	installedMajor := nodeMajorVersion(installedVer)
	var sameMajor, allClean []string
	for _, p := range patched {
		cleaned := cleanPatchedPrefix(p)
		if cleaned == "" {
			continue
		}
		allClean = append(allClean, cleaned)
		if installedMajor != "" && nodeMajorVersion(cleaned) == installedMajor {
			sameMajor = append(sameMajor, cleaned)
		}
	}
	if len(sameMajor) > 0 {
		return strings.Join(sameMajor, ", ")
	}
	return strings.Join(allClean, ", ")
}

func cleanPatchedPrefix(s string) string {
	s = strings.TrimSpace(s)
	for _, prefix := range []string{">=", "==", "^", "~", "="} {
		if after, ok := strings.CutPrefix(s, prefix); ok {
			return strings.TrimSpace(after)
		}
	}
	return s
}

func nodeMajorVersion(ver string) string {
	major, _, _ := strings.Cut(strings.TrimPrefix(strings.TrimSpace(ver), "v"), ".")
	major, _, _ = strings.Cut(major, "-")
	major, _, _ = strings.Cut(major, "+")
	return major
}

// NodeEnvMatchesLinux filters out Windows-only / macOS-only Node.js advisories
// when running inside container scans (where Linux ELF/container paths are inspected).
func NodeEnvMatchesLinux(envs []string) bool {
	if len(envs) == 0 {
		return true
	}
	for _, e := range envs {
		e = strings.ToLower(strings.TrimSpace(e))
		if e == "" || e == "all" || e == "linux" {
			return true
		}
	}
	return false
}
