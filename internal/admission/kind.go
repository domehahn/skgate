package admission

import (
	"fmt"

	"github.com/domehahn/skgate/internal/policy"
)

// Artifact kinds (skillspec docs/artifact-kinds.md). skil signs the kind of the package it scanned into subject.artifact_type of the security
// evidence; skgate takes the kind from there and from nowhere else.
const (
	// ArtifactTypeSkill and ArtifactTypeCompiledSkill are the subject.artifact_type values of a skill package (the second is what skil's
	// first evidence constructor wrote). ArtifactTypeHook is the value of a hook package.
	ArtifactTypeSkill         = "skill-package"
	ArtifactTypeCompiledSkill = "compiled-skill"
	ArtifactTypeHook          = "hook-package"
)

// KindFromArtifactType maps the signed subject.artifact_type to the artifact kind. An absent type is a skill (evidence written before the kind
// existed never described a hook); a hook is only what says so. Any other value is refused: skgate does not guess what an artifact is.
func KindFromArtifactType(artifactType string) (string, error) {
	switch artifactType {
	case "", ArtifactTypeSkill, ArtifactTypeCompiledSkill:
		return policy.KindSkill, nil
	case ArtifactTypeHook:
		return policy.KindHook, nil
	}
	return "", fmt.Errorf("the signed evidence states the unknown subject.artifact_type %q", artifactType)
}

// NormalizeKind reads a stored or signed artifact_kind member: empty means skill.
func NormalizeKind(kind string) string {
	if kind == "" {
		return policy.KindSkill
	}
	return kind
}

// wireKind is the value of the signed artifact_kind member: omitted (empty) for a skill, "hook" for a hook.
func wireKind(kind string) string {
	if kind == policy.KindHook {
		return policy.KindHook
	}
	return ""
}
