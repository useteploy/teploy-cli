package previewnet

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/useteploy/teploy/internal/ssh"
)

func TestChainRules(t *testing.T) {
	public := strings.Join(chainRules(Public, "172.20.255.254", "10.0.0.5:22"), "\n")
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
$connected
-o tailscale+ -j DROP`
	if public != want {
		t.Errorf("public chain:\n%s\nwant:\n%s", public, want)
	}
	for host, want := range map[string]bool{"8.8.4.4": true, "8.8.4.4:2222": true, "web1": false, "192.168.1.5": false, "::1": false} {
		if got := strings.Contains(strings.Join(chainRules(Public, "172.20.255.254", host), "\n"), "-d "+strings.TrimSuffix(host, ":2222")+"/32 -j DROP"); got != want {
			t.Errorf("reached as %s: its address refused = %v, want %v", host, got, want)
		}
	}
	none := chainRules(None, "172.21.255.254", "10.0.0.5:22")
	if len(none) != 3 || none[2] != "-j DROP" {
		t.Errorf("none must drop everything after replies and Caddy: %v", none)
	}
	if strings.Contains(strings.Join(chainRules(Build, "172.22.255.254", "10.0.0.5:22"), "\n"), "-s ") {
		t.Error("no address may open connections on the build network")
	}
}

// The hooks belong in mangle. tailscaled puts an ACCEPT for its interface at
// the top of filter/FORWARD, ahead of DOCKER-USER, so a filter rule would
// never see tailnet-bound packets.
func TestRulesScript(t *testing.T) {
	s := rulesScript(Public, "172.20.255.254", "web1")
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

// Only our bridge is switched to filtered; the global switch is every other
// bridge's too. It is put back to 0 exactly when loading the module set it.
func TestBridgeFilterLeavesOtherBridgesAlone(t *testing.T) {
	for _, loaded := range []string{"", "0", "1"} { // "" = module not loaded
		dir := t.TempDir()
		global, want := []string{"iptables", "ip6tables", "arptables"}, loaded
		if loaded == "" {
			want = "0"
		} else {
			for _, f := range global {
				if err := os.WriteFile(filepath.Join(dir, "bridge-nf-call-"+f), []byte(loaded+"\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
		}
		script := "modprobe() { for f in iptables ip6tables arptables; do echo 1 > " + dir + "/bridge-nf-call-$f; done; }\nset -eu\n" + bridgeFilterScript(dir, dir)
		if out, err := exec.Command("sh", "-c", script).CombinedOutput(); err != nil {
			t.Fatalf("%q: %v %s", loaded, err, out)
		}
		read := func(name string) string {
			b, _ := os.ReadFile(filepath.Join(dir, name))
			return strings.TrimSpace(string(b))
		}
		for _, f := range global {
			if got := read("bridge-nf-call-" + f); got != want {
				t.Errorf("global %s went from %q to %q, want %q", f, loaded, got, want)
			}
		}
		if read("nf_call_iptables") != "1" || read("nf_call_ip6tables") != "1" {
			t.Error("our bridge is not filtered")
		}
	}
	out, err := exec.Command("sh", "-c", "modprobe() { return 1; }\nset -eu\n"+bridgeFilterScript(t.TempDir(), t.TempDir())).CombinedOutput()
	if err == nil {
		t.Errorf("no module, and the script went on: %s", out)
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
