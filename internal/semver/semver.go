package semver

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

type Version struct{ Major, Minor, Patch int }

func Parse(s string) (Version, error) {
	s = strings.TrimPrefix(strings.TrimSpace(s), "v")
	core := strings.SplitN(s, "-", 2)[0]
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return Version{}, fmt.Errorf("expected semantic version x.y.z, got %q", s)
	}
	vals := [3]int{}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return Version{}, fmt.Errorf("invalid semantic version %q", s)
		}
		vals[i] = n
	}
	return Version{vals[0], vals[1], vals[2]}, nil
}

func Compare(a, b Version) int {
	av := []int{a.Major, a.Minor, a.Patch}
	bv := []int{b.Major, b.Minor, b.Patch}
	for i := range av {
		if av[i] < bv[i] {
			return -1
		}
		if av[i] > bv[i] {
			return 1
		}
	}
	return 0
}

// strict is the SemVer 2.0.0 grammar (semver.org, the recommended regular expression): no "v" prefix, no leading zeros, optional
// pre-release and build metadata. It is what the skillspec version contract (docs/package-layout.md, Versioning) requires of a skill version.
var strict = regexp.MustCompile(`^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$`)

// IsPrerelease reports whether s is a skill version that is a SemVer 2.0.0 pre-release (has a "-identifier" part). A string that is not
// strict SemVer 2.0.0 is an error, never "stable". Build metadata ("1.2.3+build.4") is an error too (skillspec docs/prerelease.md, 1.2):
// SemVer ignores it for precedence, so 1.0.0+a and 1.0.0+b would be two artifacts under one version.
func IsPrerelease(s string) (bool, error) {
	m := strict.FindStringSubmatch(s)
	if m == nil {
		return false, fmt.Errorf("%q is not a SemVer 2.0.0 version", s)
	}
	if m[5] != "" {
		return false, fmt.Errorf("%q carries build metadata: a skill version names one immutable artifact, build metadata is refused", s)
	}
	return m[4] != "", nil
}
