package matcher

import (
	"cmp"
	"fmt"
	"strconv"
	"strings"

	"github.com/vennemp/trivy-runtime-detector/internal/advisories"
	"github.com/vennemp/trivy-runtime-detector/internal/parser"
)

// CorrettoVersion represents an exact Amazon Corretto build tuple across all
// Corretto versioning eras:
//   - Corretto 8:          8.452.09.2       / 1:1.8.0_452.b09-2.amzn2023 -> (8, 0, 452, 0, 9, 2)
//   - Classic 11-25:       17.0.13.11.1     / 1:17.0.13+11-1.amzn2023.1  -> (17, 0, 13, 0, 11, 1)
//   - Out-of-band classic: 17.0.1.12.3      / 1:17.0.1+12-3.amzn2.1      -> (17, 0, 1, 0, 12, 3)
//   - Oct 2026+ 11-27:     17.0.21.0.10     / 1:17.0.21.0.10-1.amzn2023  -> (17, 0, 21, 0, 10, 1)
//   - Oct 2026+ patch:     17.0.21.1.2      / 1:17.0.21.1.2-1.amzn2023   -> (17, 0, 21, 1, 2, 1)
type CorrettoVersion struct {
	Major    int
	Minor    int
	Security int
	Patch    int
	Build    int
	Rev      int
}

// String formats a CorrettoVersion in unambiguous canonical form:
// "<major>.<minor>.<security>[.<patch>]+<build>-<rev>".
func (v CorrettoVersion) String() string {
	if v.Patch > 0 {
		return fmt.Sprintf("%d.%d.%d.%d+%d-%d", v.Major, v.Minor, v.Security, v.Patch, v.Build, v.Rev)
	}
	return fmt.Sprintf("%d.%d.%d+%d-%d", v.Major, v.Minor, v.Security, v.Build, v.Rev)
}

// Compare orders two CorrettoVersions lexicographically across all 6 components.
func (v CorrettoVersion) Compare(other CorrettoVersion) int {
	if c := cmp.Compare(v.Major, other.Major); c != 0 {
		return c
	}
	if c := cmp.Compare(v.Minor, other.Minor); c != 0 {
		return c
	}
	if c := cmp.Compare(v.Security, other.Security); c != 0 {
		return c
	}
	if c := cmp.Compare(v.Patch, other.Patch); c != 0 {
		return c
	}
	if c := cmp.Compare(v.Build, other.Build); c != 0 {
		return c
	}
	return cmp.Compare(v.Rev, other.Rev)
}

// IsCorrettoRelease reports whether the parsed JDK release metadata identifies
// an Amazon Corretto build.
func IsCorrettoRelease(rel parser.JDKRelease) bool {
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(rel.ImplementorVersion)), "corretto-") {
		return true
	}
	return strings.Contains(strings.ToLower(rel.Implementor), "amazon")
}

// ParseCorrettoRelease extracts an exact CorrettoVersion from <JAVA_HOME>/release
// metadata, using IMPLEMENTOR_VERSION when present and JAVA_RUNTIME_VERSION /
// normalized Version to disambiguate classic vs Oct-2026+ 5-part Corretto tags.
func ParseCorrettoRelease(rel parser.JDKRelease) (CorrettoVersion, bool) {
	if !IsCorrettoRelease(rel) {
		return CorrettoVersion{}, false
	}

	var refNums []int
	var refBuild int
	var refHasBuild bool
	if p, err := parseJDKVersion(rel.Version); err == nil {
		refNums = p.nums
		refBuild = p.build
		refHasBuild = p.hasBuild
	}
	var refPatch int
	if len(refNums) >= 4 {
		refPatch = refNums[3]
	}

	impVer := strings.TrimSpace(rel.ImplementorVersion)
	if len(impVer) > len("corretto-") && strings.EqualFold(impVer[:len("corretto-")], "corretto-") {
		raw := impVer[len("corretto-"):]
		// Strip any trailing qualifier if present (e.g., "-LTS").
		raw, _, _ = strings.Cut(raw, "-")
		if nums, ok := parseDotInts(raw); ok {
			switch len(nums) {
			case 4:
				// Corretto 8: 8.<update>.<build>.<rev>
				if nums[0] == 8 {
					return CorrettoVersion{
						Major:    8,
						Minor:    0,
						Security: nums[1],
						Patch:    0,
						Build:    nums[2],
						Rev:      nums[3],
					}, true
				}
			case 5:
				// Disambiguate classic (major.minor.security.build.rev) vs
				// Oct 2026+ (major.minor.security.patch.build).
				isNewScheme := false
				switch {
				case refPatch > 0 && nums[3] == refPatch:
					isNewScheme = true
				case nums[3] == 0:
					// OpenJDK build numbers start at 1; 0 in slot 3 is always patch=0.
					isNewScheme = true
				case refHasBuild && nums[3] == refBuild && nums[4] != refBuild:
					isNewScheme = false
				case refHasBuild && nums[4] == refBuild && nums[3] != refBuild:
					isNewScheme = true
				case refPatch > 0:
					isNewScheme = true
				}
				if isNewScheme {
					return CorrettoVersion{
						Major:    nums[0],
						Minor:    nums[1],
						Security: nums[2],
						Patch:    nums[3],
						Build:    nums[4],
						Rev:      1,
					}, true
				}
				return CorrettoVersion{
					Major:    nums[0],
					Minor:    nums[1],
					Security: nums[2],
					Patch:    0,
					Build:    nums[3],
					Rev:      nums[4],
				}, true
			case 6:
				// Future 6-part Corretto: major.minor.security.patch.build.rev
				return CorrettoVersion{
					Major:    nums[0],
					Minor:    nums[1],
					Security: nums[2],
					Patch:    nums[3],
					Build:    nums[4],
					Rev:      nums[5],
				}, true
			}
		}
	}

	// Fallback: derive from normalized JEP 322 Version (defaulting rev=1).
	if len(refNums) >= 1 && refNums[0] >= 8 {
		cv := CorrettoVersion{
			Major: refNums[0],
			Build: refBuild,
			Rev:   1,
		}
		if len(refNums) >= 2 {
			cv.Minor = refNums[1]
		}
		if len(refNums) >= 3 {
			cv.Security = refNums[2]
		}
		if len(refNums) >= 4 {
			cv.Patch = refNums[3]
		}
		return cv, true
	}

	return CorrettoVersion{}, false
}

// ParseCorrettoCanonical parses a canonical CorrettoVersion string produced by
// CorrettoVersion.String() (e.g. "17.0.21.1+2-1", "8.0.452+9-2").
func ParseCorrettoCanonical(s string) (CorrettoVersion, bool) {
	s = strings.TrimSpace(s)
	beforePlus, afterPlus, hasPlus := strings.Cut(s, "+")
	if !hasPlus {
		return CorrettoVersion{}, false
	}
	nums, ok := parseDotInts(beforePlus)
	if !ok || len(nums) < 3 || len(nums) > 4 {
		return CorrettoVersion{}, false
	}
	buildStr, revStr, hasDash := strings.Cut(afterPlus, "-")
	if !hasDash || !isAllDigits(buildStr) || !isAllDigits(revStr) {
		return CorrettoVersion{}, false
	}
	build, err1 := strconv.Atoi(buildStr)
	rev, err2 := strconv.Atoi(revStr)
	if err1 != nil || err2 != nil {
		return CorrettoVersion{}, false
	}
	cv := CorrettoVersion{
		Major:    nums[0],
		Minor:    nums[1],
		Security: nums[2],
		Build:    build,
		Rev:      rev,
	}
	if len(nums) == 4 {
		cv.Patch = nums[3]
	}
	return cv, true
}

// ParseCorrettoRPMVersion converts an Amazon Linux ALAS RPM fixed version for
// java-*-amazon-corretto into a canonical CorrettoVersion.
// Supported shapes:
//   - 1:1.8.0_452.b09-2.amzn2023      -> 8.0.452+9-2
//   - 1:17.0.1+12-3.amzn2.1           -> 17.0.1+12-3
//   - 1:17.0.21.0.10-1.amzn2023.1     -> 17.0.21+10-1
//   - 1:17.0.21.1.2-1.amzn2023.1      -> 17.0.21.1+2-1
func ParseCorrettoRPMVersion(rpmVer string) (CorrettoVersion, bool) {
	s := strings.TrimSpace(rpmVer)
	if _, afterEpoch, hasEpoch := strings.Cut(s, ":"); hasEpoch {
		s = afterEpoch
	}
	verPart, relPart, hasDash := strings.Cut(s, "-")
	if !hasDash || verPart == "" {
		return CorrettoVersion{}, false
	}
	rev := 1
	if digits := leadingNumeric(relPart); digits != "" {
		if r, err := strconv.Atoi(digits); err == nil {
			rev = r
		}
	}

	// Corretto 8: 1.8.0_<update>.b<build>
	if after8, ok := strings.CutPrefix(verPart, "1.8.0_"); ok {
		updStr, buildStr, hasB := strings.Cut(after8, ".b")
		if !hasB || !isAllDigits(updStr) || !isAllDigits(buildStr) {
			return CorrettoVersion{}, false
		}
		upd, err1 := strconv.Atoi(updStr)
		bld, err2 := strconv.Atoi(buildStr)
		if err1 != nil || err2 != nil {
			return CorrettoVersion{}, false
		}
		return CorrettoVersion{
			Major:    8,
			Minor:    0,
			Security: upd,
			Patch:    0,
			Build:    bld,
			Rev:      rev,
		}, true
	}

	// Classic 11+: <major>.<minor>.<security>[.<patch>]+<build>
	if base, buildStr, hasPlus := strings.Cut(verPart, "+"); hasPlus {
		nums, ok := parseDotInts(base)
		if !ok || len(nums) < 3 || len(nums) > 4 || !isAllDigits(buildStr) {
			return CorrettoVersion{}, false
		}
		bld, err := strconv.Atoi(buildStr)
		if err != nil {
			return CorrettoVersion{}, false
		}
		cv := CorrettoVersion{
			Major:    nums[0],
			Minor:    nums[1],
			Security: nums[2],
			Build:    bld,
			Rev:      rev,
		}
		if len(nums) == 4 {
			cv.Patch = nums[3]
		}
		return cv, true
	}

	// Oct 2026+ 11+: <major>.<minor>.<security>.<patch>.<build>
	if nums, ok := parseDotInts(verPart); ok && len(nums) == 5 {
		return CorrettoVersion{
			Major:    nums[0],
			Minor:    nums[1],
			Security: nums[2],
			Patch:    nums[3],
			Build:    nums[4],
			Rev:      rev,
		}, true
	}

	return CorrettoVersion{}, false
}

// IsCorrettoVulnerable checks whether installed is older than adv.FixedVersion.
func IsCorrettoVulnerable(installed CorrettoVersion, adv advisories.JDKAdvisory) bool {
	if adv.FixedVersion == "" {
		return true
	}
	fixed, ok := ParseCorrettoCanonical(adv.FixedVersion)
	if !ok {
		return false
	}
	return installed.Compare(fixed) < 0
}

func parseDotInts(s string) ([]int, bool) {
	if s == "" {
		return nil, false
	}
	parts := strings.Split(s, ".")
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		if !isAllDigits(p) {
			return nil, false
		}
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil, false
		}
		out = append(out, n)
	}
	return out, true
}

func leadingNumeric(s string) string {
	var i int
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return s[:i]
}
