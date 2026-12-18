package previewnet

import (
	"context"
	"net"
	"os/exec"
	"strings"
	"testing"

	"github.com/useteploy/teploy/internal/ssh"
)

func TestChainRules(t *testing.T) {
	public := strings.Join(chainRules(Public, "172.20.255.254"), "\n")
	want := `-m conntrack --ctstate RELATED,ESTABLISHED -j RETURN
-s 172.20.255.254/32 -o teploy-pv0 -j RETURN
-d 0.0.0.0/8 -j DROP
-d 10.0.0.0/8 -j DROP
-d 100.64.0.0/10 -j DROP
-d 127.0.0.0/8 -j DROP
-d 168.63.129.16/32 -j DROP
-d 169.254.0.0/16 -j DROP
-d 172.16.0.0/12 -j DROP
-d 192.0.0.0/24 -j DROP
-d 192.168.0.0/16 -j DROP
-d 198.18.0.0/15 -j DROP
-d 224.0.0.0/4 -j DROP
-d 240.0.0.0/4 -j DROP
-o tailscale+ -j DROP`
	if public != want {
		t.Errorf("public chain:\n%s\nwant:\n%s", public, want)
	}
	none := chainRules(None, "172.21.255.254")
	if len(none) != 3 || none[2] != "-j DROP" {
		t.Errorf("none must drop everything after replies and Caddy: %v", none)
	}
	if strings.Contains(strings.Join(chainRules(Build, "172.22.255.254"), "\n"), "-s ") {
		t.Error("no address may open connections on the build network")
	}
}

// The hooks belong in mangle. tailscaled puts an ACCEPT for its interface at
// the top of filter/FORWARD, ahead of DOCKER-USER, so a filter rule would
// never see tailnet-bound packets.
func TestRulesScript(t *testing.T) {
	s := rulesScript(Public, "172.20.255.254")
	if strings.Contains(s, "DOCKER-USER") || strings.Contains(s, "*filter") || !strings.Contains(s, "*mangle\n") {
		t.Errorf("rules must live in mangle:\n%s", s)
	}
	for _, want := range []string{
		`hook iptables FORWARD "-i teploy-pv0 -j TEPLOY-PV0"`,
		`hook iptables INPUT "-i teploy-pv0 -j TEPLOY-PV-IN"`,
		`hook ip6tables FORWARD "-i teploy-pv0 -j DROP"`,
		`hook ip6tables INPUT "-i teploy-pv0 -j DROP"`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %s", want)
		}
	}
	if out, err := exec.Command("sh", "-n", "-c", s).CombinedOutput(); err != nil {
		t.Errorf("script does not parse: %v %s", err, out)
	}
	if out, err := exec.Command("sh", "-n", "-c", rootShell(s)).CombinedOutput(); err != nil {
		t.Errorf("quoted script does not parse: %v %s", err, out)
	}
}

func TestAddressPlan(t *testing.T) {
	for _, c := range []struct{ subnet, low, caddy string }{
		{"172.20.0.0/16", "172.20.0.0/17", "172.20.255.254"},
		{"192.168.16.0/20", "192.168.16.0/21", "192.168.31.254"},
		{"10.9.0.16/28", "10.9.0.16/29", "10.9.0.30"},
	} {
		_, n, _ := net.ParseCIDR(c.subnet)
		low, err := lowerHalf(n)
		if err != nil || low != c.low || caddyAddress(n) != c.caddy {
			t.Errorf("%s: got %s %s (%v), want %s %s", c.subnet, low, caddyAddress(n), err, c.low, c.caddy)
		}
	}
	_, small, _ := net.ParseCIDR("10.0.0.0/29")
	if _, err := lowerHalf(small); err == nil {
		t.Error("a /29 has no room for the plan")
	}
}

// A network of the right name that the rules do not cover is refused before
// any rule or container: it would carry previews unconfined.
func TestEnsureRefusesForeignNetwork(t *testing.T) {
	good := `{"Driver":"bridge","EnableIPv6":false,"IPAM":{"Config":[{"Subnet":"172.20.0.0/16","IPRange":"172.20.0.0/17"}]},"Options":{"com.docker.network.bridge.name":"teploy-pv0"}}`
	for name, info := range map[string]string{
		"another bridge": strings.Replace(good, "teploy-pv0", "br-123", 1),
		"ipv6":           strings.Replace(good, `"EnableIPv6":false`, `"EnableIPv6":true`, 1),
		"no reservation": strings.Replace(good, `"IPRange":"172.20.0.0/17"`, `"IPRange":""`, 1),
	} {
		mock := ssh.NewMockExecutor("h",
			ssh.MockCommand{Match: "docker network ls", Output: "teploy-preview\n"},
			ssh.MockCommand{Match: "docker network inspect", Output: info})
		if err := New(mock, "docker").Ensure(context.Background(), Public); err == nil || !strings.Contains(err.Error(), "not created by this teploy") {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

// Caddy's address is the one the rules trust, so it is moved when it has
// another (setup recreating it used to reattach networks without one).
func TestAttachCaddyMovesToItsAddress(t *testing.T) {
	info := `{"Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.20.0.0/16","IPRange":"172.20.0.0/17"}]},"Options":{"com.docker.network.bridge.name":"teploy-pv0"}}`
	for have, want := range map[string]string{
		"":                        "docker network connect --ip 172.20.255.254 teploy-preview caddy",
		"attached ":               "docker network disconnect teploy-preview caddy && docker network connect --ip 172.20.255.254 teploy-preview caddy",
		"attached 172.20.255.254": "",
	} {
		mock := ssh.NewMockExecutor("h",
			ssh.MockCommand{Match: "docker network ls", Output: "teploy-preview\n"},
			ssh.MockCommand{Match: "docker network inspect", Output: info},
			ssh.MockCommand{Match: "docker inspect -f", Output: have},
			ssh.MockCommand{Match: "docker network", Output: ""})
		if err := New(mock, "docker").AttachCaddy(context.Background(), "teploy-preview"); err != nil {
			t.Fatal(err)
		}
		got := ""
		for _, c := range mock.Calls {
			if strings.Contains(c, "connect ") {
				got = c
			}
		}
		if got != want {
			t.Errorf("with %q: ran %q, want %q", have, got, want)
		}
	}
	if err := New(ssh.NewMockExecutor("h"), "docker").AttachCaddy(context.Background(), "teploy"); err == nil {
		t.Error("attached Caddy to a network that is not a preview network")
	}
}
