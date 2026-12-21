package preview

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
)

// A container name longer than one DNS label never resolves, so a preview of
// an app whose name is over about 12 characters was routed to a name Caddy
// could not look up and every request got a 502. The route now dials a short
// alias that the container carries.
func TestDeploy_LongAppNameRoutesToShortAlias(t *testing.T) {
	mock := previewMockExecutor("1.2.3.4", previewDeployMocks()...)
	mgr := NewManager(mock, &bytes.Buffer{})
	cfg := deployCfg(loginBranch, "38abcb9")
	cfg.App = "ship-preview-proof"
	mustDeploy(t, mgr, cfg)

	name := "ship-preview-proof-preview-p-" + previewIDHex(cfg.App, cfg.Branch) + "-38abcb9"
	if len(name) <= maxDNSLabel {
		t.Fatalf("fixture name %q must exceed one DNS label", name)
	}
	var run string
	for _, c := range mock.Calls {
		if strings.HasPrefix(c, "docker run") {
			run = c
		}
	}
	m := regexp.MustCompile(`--network-alias '?(teploy-pv-[0-9a-f]{24})'?`).FindStringSubmatch(run)
	if m == nil {
		t.Fatalf("docker run carries no short alias:\n%s", run)
	}
	block := managedBlock(t, mock, "ship-preview-proof-preview-p-"+previewIDHex(cfg.App, cfg.Branch))
	if !strings.Contains(block, "reverse_proxy "+m[1]+":80") {
		t.Errorf("route must dial the short alias %s:\n%s", m[1], block)
	}
	if strings.Contains(block, name) {
		t.Errorf("route still dials the unresolvable name:\n%s", block)
	}
}

func TestPreviewUpstream(t *testing.T) {
	short := "myapp-preview-p-" + strings.Repeat("a", 32) + "-v1"
	if got, _ := previewUpstream(short); got != short {
		t.Errorf("a name that fits keeps itself, got %q", got)
	}
	long := strings.Repeat("x", maxDNSLabel+1)
	a, _ := previewUpstream(long)
	b, _ := previewUpstream(long)
	if len(a) > maxDNSLabel || !strings.HasPrefix(a, "teploy-pv-") {
		t.Errorf("bad alias %q", a)
	}
	// Random, so a same-version candidate never shares its renamed
	// predecessor's alias.
	if a == b {
		t.Errorf("two candidates got the same alias %q", a)
	}
}
