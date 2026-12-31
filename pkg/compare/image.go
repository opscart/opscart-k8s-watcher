package compare

import (
	"regexp"
	"strings"
)

// imageReference is a declared image split into its parts. The split loses
// nothing and adds nothing: "nginx" has no registry and no tag here, because
// which ones it resolves to depends on the node's container runtime. Two
// references are therefore equal exactly when all their parts are.
type imageReference struct {
	registry, repository, tag, digest string
}

var (
	imageHost   = regexp.MustCompile(`^(?:[a-zA-Z0-9.-]+|\[[a-fA-F0-9:]+\])(?::[0-9]+)?$`)
	imagePath   = regexp.MustCompile(`^[a-z0-9]+(?:[._-]+[a-z0-9]+)*(?:/[a-z0-9]+(?:[._-]+[a-z0-9]+)*)*$`)
	imageTag    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
	imageDigest = regexp.MustCompile(`^[a-z0-9]+(?:[.+_-][a-z0-9]+)*:[0-9a-fA-F]{32,}$`)
)

// parseImage splits [registry/]repository[:tag][@digest]. The first path
// component is a registry only if it looks like a host, as in the
// distribution reference grammar; a colon after the last slash starts a tag
// and any other belongs to the registry's port.
func parseImage(s string) (ref imageReference, ok bool) {
	rest, digest, pinned := strings.Cut(s, "@")
	if pinned {
		if !imageDigest.MatchString(digest) {
			return imageReference{}, false
		}
		ref.digest = digest
	}
	if i := strings.LastIndexByte(rest, ':'); i > strings.LastIndexByte(rest, '/') {
		ref.tag, rest = rest[i+1:], rest[:i]
		if !imageTag.MatchString(ref.tag) {
			return imageReference{}, false
		}
	}
	if first, path, nested := strings.Cut(rest, "/"); nested && (strings.ContainsAny(first, ".:") || first == "localhost") {
		if !imageHost.MatchString(first) {
			return imageReference{}, false
		}
		ref.registry, rest = first, path
	}
	if !imagePath.MatchString(rest) {
		return imageReference{}, false
	}
	ref.repository = rest
	return ref, true
}

// image compares a declared image by its parts. A reference that does not
// parse is compared as a whole and not shown, because it can hold anything.
func (c *comparer) image(at Location, ref, tgt string) {
	r, okRef := parseImage(ref)
	t, okTgt := parseImage(tgt)
	if !okRef || !okTgt {
		c.text(FieldImageReference, at, ref, tgt)
		return
	}
	first := len(c.row.Differences)
	c.text(FieldImageRegistry, at, r.registry, t.registry)
	c.text(FieldImageRepository, at, r.repository, t.repository)
	c.text(FieldImageTag, at, r.tag, t.tag)
	c.text(FieldImageDigest, at, r.digest, t.digest)
	if len(c.row.Differences) > first {
		images := &Images{Reference: ref, Target: tgt}
		for i := first; i < len(c.row.Differences); i++ {
			c.row.Differences[i].Images = images
		}
	}
}
