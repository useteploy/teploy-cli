// Package previewnet confines code nobody has reviewed: preview containers,
// and the builds that produce their images. Both run a branch's own code, so
// both get a docker network of their own and packet rules that leave them the
// public internet (or nothing) and take away everything the host can reach
// privately: the LAN, the tailnet, metadata addresses, the host itself, other
// containers and each other.
//
// The rules live in the MANGLE table, not in DOCKER-USER. An ACCEPT in the
// filter table ends that table, and tailscaled inserts its own chain at the
// top of filter/FORWARD with "-o tailscale0 -j ACCEPT": ahead of DOCKER-USER,
// so a rule there never sees a packet bound for the tailnet. Mangle runs
// before filter, nothing in filter can undo a DROP made there, and it does
// not depend on which firewall backend dockerd uses or on its chains.
//
// Nothing restores the rules at boot. Containers on these networks are
// therefore started WITHOUT a restart policy (see RunConfig.Restart in the
// preview engine): a reboot or a docker restart that could lose the rules
// also stops what they confine, and every start goes through Ensure first.
package previewnet

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"strings"

	"github.com/useteploy/teploy/internal/ssh"
)

// Egress is what a preview may reach.
type Egress string

const (
	// EgressPublic is the default: public internet addresses only.
	EgressPublic Egress = "public"
	// EgressNone: no new outbound connection at all.
	EgressNone Egress = "none"
	// EgressOpen is the shared teploy network, unfiltered: whatever the host
	// can reach. Only the --egress flag grants it, never a config file.
	EgressOpen Egress = "open"
)

// ParseEgress validates an egress mode ("" = the default).
func ParseEgress(s string) (Egress, error) {
	switch e := Egress(s); e {
	case "":
		return EgressPublic, nil
	case EgressPublic, EgressNone, EgressOpen:
		return e, nil
	}
	return "", fmt.Errorf("invalid preview egress %q: want public, none or open", s)
}

// Network is one confined docker network. Bridge is its Linux interface name
// (fixed, so rules can name it before and after the network exists) and Chain
// the rule chain its traffic goes through.
type Network struct {
	Name   string
	Bridge string
	Chain  string
	egress Egress
	// caddy: the server's Caddy joins this network to reach what runs there.
	caddy bool
}

var (
	// Public carries previews with the default egress.
	Public = Network{Name: "teploy-preview", Bridge: "teploy-pv0", Chain: "TEPLOY-PV0", egress: EgressPublic, caddy: true}
	// None carries previews with no egress.
	None = Network{Name: "teploy-preview-none", Bridge: "teploy-pn0", Chain: "TEPLOY-PN0", egress: EgressNone, caddy: true}
	// Build carries the untrusted image builder. A network of its own: build
	// steps keep NET_RAW, which previews do not.
	Build = Network{Name: "teploy-preview-build", Bridge: "teploy-pb0", Chain: "TEPLOY-PB0", egress: EgressPublic}
)

// ForEgress returns the confined network for a mode; false for EgressOpen.
func ForEgress(e Egress) (Network, bool) {
	switch e {
	case EgressPublic:
		return Public, true
	case EgressNone:
		return None, true
	}
	return Network{}, false
}

// DNS is what confined containers resolve through. The host's own resolver is
// usually a LAN or tailnet address, which the rules refuse, and it would
// answer for private names.
var DNS = []string{"1.1.1.1", "8.8.8.8"}

// inputChain guards the host's own addresses; shared by every network.
const inputChain = "TEPLOY-PV-IN"

// refused is every IPv4 destination that is not the public internet.
var refused = []string{
	"0.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10", // CGNAT: tailnets, and some clouds' metadata
	"127.0.0.0/8",
	"168.63.129.16/32", // Azure's platform endpoint, on a public address
	"169.254.0.0/16",   // link-local: cloud metadata
	"172.16.0.0/12",
	"192.0.0.0/24",
	"192.168.0.0/16",
	"198.18.0.0/15",
	"224.0.0.0/4",
	"240.0.0.0/4",
}

// Manager installs the networks and rules on one server.
type Manager struct {
	exec   ssh.Executor
	docker string
}

// New returns a Manager. dockerCmd is how to run docker there ("docker", or
// "sudo docker").
func New(exec ssh.Executor, dockerCmd string) *Manager {
	return &Manager{exec: exec, docker: dockerCmd}
}

// Ensure makes n exist with its rules in force, and Caddy attached when n
// carries previews. It must succeed before anything is started on n; every
// step is idempotent and the rules are rewritten on every call, so a flushed
// firewall is repaired by the next deploy.
func (m *Manager) Ensure(ctx context.Context, n Network) error {
	subnet, err := m.ensureNetwork(ctx, n)
	if err != nil {
		return fmt.Errorf("preview network %s: %w", n.Name, err)
	}
	// Rules before Caddy: nothing joins a network that is not yet confined.
	if _, err := m.exec.Run(ctx, rootShell(rulesScript(n, caddyAddress(subnet), m.exec.Host()))); err != nil {
		return fmt.Errorf("installing the egress rules of preview network %s (needs root or passwordless sudo, iptables, ip and br_netfilter on the server): %w", n.Name, err)
	}
	if n.caddy {
		return m.AttachCaddy(ctx, n.Name)
	}
	return nil
}

// networkInfo is the part of `docker network inspect` this package relies on.
type networkInfo struct {
	Driver     string
	EnableIPv6 bool
	Options    map[string]string
	IPAM       struct {
		Config []struct{ Subnet, IPRange string }
	}
}

// inspect returns the network's IPv4 subnet, or nil when it does not exist.
func (m *Manager) inspect(ctx context.Context, name string) (*networkInfo, error) {
	q := ssh.ShellQuote
	list, err := m.exec.Run(ctx, m.docker+" network ls --format '{{.Name}}'")
	if err != nil {
		return nil, fmt.Errorf("listing docker networks: %w", err)
	}
	found := false
	for _, line := range strings.Split(list, "\n") {
		found = found || strings.TrimSpace(line) == name
	}
	if !found {
		return nil, nil
	}
	out, err := m.exec.Run(ctx, m.docker+" network inspect --format '{{json .}}' "+q(name))
	if err != nil {
		return nil, err
	}
	var info networkInfo
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &info); err != nil {
		return nil, fmt.Errorf("reading its settings: %w", err)
	}
	return &info, nil
}

// subnetOf checks that an existing network is the one this package creates.
// The rules name the bridge, so a network of the same name on another bridge
// (or with IPv6) would be unconfined.
func subnetOf(n Network, info *networkInfo) (*net.IPNet, error) {
	remedy := fmt.Errorf("it exists but was not created by this teploy: remove it (`docker network rm %s`) and deploy again", n.Name)
	if info.Driver != "bridge" || info.EnableIPv6 || info.Options["com.docker.network.bridge.name"] != n.Bridge || len(info.IPAM.Config) != 1 {
		return nil, remedy
	}
	_, subnet, err := net.ParseCIDR(info.IPAM.Config[0].Subnet)
	if err != nil {
		return nil, remedy
	}
	if low, err := lowerHalf(subnet); err != nil || info.IPAM.Config[0].IPRange != low {
		return nil, remedy
	}
	return subnet, nil
}

func (m *Manager) ensureNetwork(ctx context.Context, n Network) (*net.IPNet, error) {
	info, err := m.inspect(ctx, n.Name)
	if err != nil {
		return nil, err
	}
	if info != nil {
		return subnetOf(n, info)
	}
	// A fixed address (Caddy's) needs an explicit subnet, and docker is the
	// one that knows which ranges are free here: let it pick one under a
	// throwaway name, then create the real network with that answer.
	// The name is random because two apps' first previews may do this at once.
	var id [6]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	probe := n.Name + "-probe-" + hex.EncodeToString(id[:])
	out, err := m.exec.Run(ctx, fmt.Sprintf(
		"%[1]s network create --driver bridge --ipv6=false %[2]s >/dev/null && %[1]s network inspect --format '{{(index .IPAM.Config 0).Subnet}}' %[2]s && %[1]s network rm %[2]s >/dev/null",
		m.docker, probe))
	if err != nil {
		return nil, fmt.Errorf("finding a free subnet: %w", err)
	}
	_, subnet, err := net.ParseCIDR(strings.TrimSpace(out))
	if err != nil {
		return nil, fmt.Errorf("docker proposed no usable subnet (%q)", strings.TrimSpace(out))
	}
	low, err := lowerHalf(subnet)
	if err != nil {
		return nil, err
	}
	_, createErr := m.exec.Run(ctx, fmt.Sprintf(
		"%s network create --driver bridge --ipv6=false --subnet %s --ip-range %s --opt com.docker.network.bridge.name=%s %s",
		m.docker, subnet, low, n.Bridge, n.Name))
	// Read it back either way: a deploy of another app may have won the race.
	info, err = m.inspect(ctx, n.Name)
	if err != nil {
		return nil, err
	}
	if info == nil {
		return nil, fmt.Errorf("creating it: %w", createErr)
	}
	return subnetOf(n, info)
}

// lowerHalf is the half of the subnet docker hands out by itself. Caddy's
// address is in the other half, so no preview is ever given it.
func lowerHalf(subnet *net.IPNet) (string, error) {
	ones, bits := subnet.Mask.Size()
	if bits != 32 || ones > 28 {
		return "", fmt.Errorf("subnet %s is too small or not IPv4", subnet)
	}
	return fmt.Sprintf("%s/%d", subnet.IP, ones+1), nil
}

// caddyAddress is the last usable address of the subnet.
func caddyAddress(subnet *net.IPNet) string {
	ones, bits := subnet.Mask.Size()
	last := binary.BigEndian.Uint32(subnet.IP.To4()) + uint32(1)<<(bits-ones) - 2
	ip := make(net.IP, 4)
	binary.BigEndian.PutUint32(ip, last)
	return ip.String()
}

// AttachCaddy connects the Caddy container to a confined network at the one
// address its rules let open connections. Names that are not confined
// networks are refused.
func (m *Manager) AttachCaddy(ctx context.Context, name string) error {
	n, ok := ByName(name)
	if !ok || !n.caddy {
		return fmt.Errorf("%s is not a preview network", name)
	}
	info, err := m.inspect(ctx, name)
	if err != nil {
		return err
	}
	if info == nil {
		return fmt.Errorf("preview network %s does not exist", name)
	}
	subnet, err := subnetOf(n, info)
	if err != nil {
		return fmt.Errorf("preview network %s: %w", name, err)
	}
	want := "attached " + caddyAddress(subnet)
	probe := fmt.Sprintf(`%s inspect -f '{{with index .NetworkSettings.Networks "%s"}}attached {{with .IPAMConfig}}{{.IPv4Address}}{{end}}{{end}}' caddy`, m.docker, name)
	have, err := m.exec.Run(ctx, probe)
	if err != nil {
		return fmt.Errorf("reading Caddy's networks: %w", err)
	}
	if strings.TrimSpace(have) == want {
		return nil
	}
	connect := fmt.Sprintf("%s network connect --ip %s %s caddy", m.docker, caddyAddress(subnet), name)
	if strings.HasPrefix(strings.TrimSpace(have), "attached") {
		connect = fmt.Sprintf("%s network disconnect %s caddy && %s", m.docker, name, connect)
	}
	if _, err := m.exec.Run(ctx, connect); err != nil {
		if have, again := m.exec.Run(ctx, probe); again != nil || strings.TrimSpace(have) != want {
			return fmt.Errorf("connecting Caddy to %s: %w", name, err)
		}
	}
	return nil
}

// ByName returns the confined network with this docker name.
func ByName(name string) (Network, bool) {
	for _, n := range []Network{Public, None, Build} {
		if n.Name == name {
			return n, true
		}
	}
	return Network{}, false
}

// rootShell runs a script as root: directly, or through passwordless sudo.
func rootShell(script string) string {
	q := ssh.ShellQuote(script)
	return "if [ \"$(id -u)\" = 0 ]; then sh -c " + q + "; else sudo -n sh -c " + q + "; fi"
}

// connectedRules stands in n's chain for one DROP per network the server is
// directly attached to: a variable rulesScript sets on the server.
const connectedRules = "$connected"

// chainRules is the content of n's chain, in order. host is how the server
// was reached.
func chainRules(n Network, caddy, host string) []string {
	rules := []string{"-m conntrack --ctstate RELATED,ESTABLISHED -j RETURN"}
	if n.caddy {
		rules = append(rules, "-s "+caddy+"/32 -o "+n.Bridge+" -j RETURN")
	}
	if n.egress == EgressNone {
		return append(rules, "-j DROP")
	}
	for _, cidr := range refused {
		rules = append(rules, "-d "+cidr+" -j DROP")
	}
	// Neighbors and own addresses that are public (a provider's LAN).
	rules = append(rules, connectedRules)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	// The server's public address when it is behind NAT and was reached by it:
	// a router that loops such packets back would forward them into the LAN.
	if ip := net.ParseIP(host).To4(); ip != nil && ip.IsGlobalUnicast() && !ip.IsPrivate() {
		rules = append(rules, "-d "+ip.String()+"/32 -j DROP")
	}
	// Subnet routes and exit nodes put other addresses behind the tailnet.
	return append(rules, "-o tailscale+ -j DROP")
}

// rulesScript renders the root script that puts n's rules in force and proves
// it: any step that fails, or a rule that is not where it must be, exits
// nonzero, and the caller starts nothing.
//
// Both chains are replaced atomically (iptables-restore), so re-running it
// never opens a gap under previews that are already up. The hooks must be
// ahead of every rule that is not one of ours.
func rulesScript(n Network, caddy, host string) string {
	var chains strings.Builder
	chains.WriteString("*mangle\n:" + n.Chain + " - [0:0]\n:" + inputChain + " - [0:0]\n")
	for _, r := range chainRules(n, caddy, host) {
		if r == connectedRules {
			chains.WriteString(r + "\n")
			continue
		}
		chains.WriteString("-A " + n.Chain + " " + r + "\n")
	}
	chains.WriteString("-A " + inputChain + " -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN\n")
	chains.WriteString("-A " + inputChain + " -j DROP\nCOMMIT\n")

	return `set -eu
PATH="$PATH:/usr/sbin:/sbin"
command -v iptables >/dev/null || { echo "iptables is not installed" >&2; exit 1; }
command -v ip >/dev/null || { echo "ip (iproute2) is not installed" >&2; exit 1; }
# One at a time: two first previews would both find a hook missing and add it.
exec 8>/run/teploy-previewnet.lock
timeout 120 flock 8 || { echo "another preview's rules are still being installed" >&2; exit 1; }
` + bridgeFilterScript("/proc/sys/net/bridge", "/sys/class/net/"+n.Bridge+"/bridge") + `routes=$(ip -4 route show proto kernel scope link)
connected=$(printf '%s\n' "$routes" | awk '$1 ~ /^[0-9.]+(\/[0-9]+)?$/ { print "-A ` + n.Chain + ` -d " $1 " -j DROP" }')
in_force() {
  "$1" -w -t mangle -S "$2" | awk -v want="-A $2 $3" '
    /^-A/ { if ($0 == want) { ok = 1; exit } if ($0 !~ / -i teploy-p/) exit }
    END { exit !ok }'
}
hook() {
  in_force "$1" "$2" "$3" || "$1" -w -t mangle -I "$2" 1 $3
  in_force "$1" "$2" "$3" || { echo "$1 rule not in force in mangle $2: $3" >&2; exit 1; }
}
iptables-restore -w --noflush <<TEPLOY_RULES
` + chains.String() + `TEPLOY_RULES
hook iptables FORWARD "-i ` + n.Bridge + ` -j ` + n.Chain + `"
hook iptables INPUT "-i ` + n.Bridge + ` -j ` + inputChain + `"
# No IPv6 at all: the network has none, so anything sent is an attempt to
# reach link-local or the host around the rules above.
if [ -e /proc/net/if_inet6 ]; then
  command -v ip6tables >/dev/null || { echo "ip6tables is not installed but IPv6 is enabled" >&2; exit 1; }
  hook ip6tables FORWARD "-i ` + n.Bridge + ` -j DROP"
  hook ip6tables INPUT "-i ` + n.Bridge + ` -j DROP"
fi
`
}

// bridgeFilterScript makes the kernel show iptables the traffic between two
// containers on this one bridge, which it handles below IP: without it
// previews could reach each other. The setting is the bridge's own. The
// global ones apply to every bridge on the server (virtual machines, other
// networks) and are not ours to change; but they come up as 1 when the
// module loads, so when this is what loads it they go back to 0.
func bridgeFilterScript(global, bridge string) string {
	return `if [ ! -e ` + global + `/bridge-nf-call-iptables ]; then
  modprobe br_netfilter || { echo "the br_netfilter kernel module is not available" >&2; exit 1; }
  for f in iptables ip6tables arptables; do
    [ ! -e ` + global + `/bridge-nf-call-$f ] || echo 0 > ` + global + `/bridge-nf-call-$f
  done
fi
for f in iptables ip6tables; do
  echo 1 > ` + bridge + `/nf_call_$f || true
  [ "$(cat ` + bridge + `/nf_call_$f 2>/dev/null)" = 1 ] || { echo "nf_call_$f cannot be enabled on the preview bridge" >&2; exit 1; }
done
`
}
