//go:build integration

// Confinement against a REAL docker and kernel: what a preview and an
// untrusted build can reach, measured from inside them.
//
// The fixture is a disposable docker-in-docker container, so the host's own
// firewall is never touched. It needs curl, bash, python3, GNU grep, iproute2 and
// util-linux in the container, and a second container on its network (the
// "LAN") answering HTTP on port 80:
//
//	docker network create pvlan
//	docker run -d --name pvpeer --network pvlan alpine:3.24 sh -c \
//	  'apk add -q busybox-extras; mkdir /w; echo lan >/w/index.html; httpd -f -p 80 -h /w'
//	docker run -d --privileged --name pvdind --network pvlan -e DOCKER_TLS_CERTDIR= docker:29-dind dockerd
//	docker exec pvdind apk add -q curl bash python3 grep util-linux iproute2 busybox-extras
//	TEPLOY_PREVIEW_DIND=pvdind TEPLOY_PREVIEW_LAN=<pvpeer's IP> \
//	  go test -tags integration -run TestConfinementIntegration -v ./internal/preview
package preview

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/useteploy/teploy/internal/build"
	"github.com/useteploy/teploy/internal/previewnet"
	"github.com/useteploy/teploy/internal/ssh"
)

// dindExecutor runs commands inside the fixture container.
type dindExecutor struct{ name string }

func (e dindExecutor) run(ctx context.Context, cmd string, in io.Reader, out, errw io.Writer) error {
	c := exec.CommandContext(ctx, "docker", "exec", "-i", e.name, "sh", "-c", cmd)
	c.Stdin, c.Stdout, c.Stderr = in, out, errw
	return c.Run()
}
func (e dindExecutor) Run(ctx context.Context, cmd string) (string, error) {
	var b bytes.Buffer
	if err := e.run(ctx, cmd, nil, &b, &b); err != nil {
		return "", fmt.Errorf("%w: %s", err, b.String())
	}
	return b.String(), nil
}
func (e dindExecutor) RunStream(ctx context.Context, cmd string, o, w io.Writer) error {
	return e.run(ctx, cmd, nil, o, w)
}
func (e dindExecutor) RunInput(ctx context.Context, cmd string, in io.Reader) error {
	return e.run(ctx, cmd, in, io.Discard, io.Discard)
}
func (e dindExecutor) Upload(ctx context.Context, in io.Reader, path, mode string) error {
	q := ssh.ShellQuote(path)
	return e.run(ctx, "mkdir -p \"$(dirname "+q+")\" && cat > "+q+" && chmod "+mode+" "+q, in, io.Discard, io.Discard)
}
func (e dindExecutor) Close() error { return nil }
func (e dindExecutor) Host() string { return e.name }
func (e dindExecutor) User() string { return "root" }

func TestConfinementIntegration(t *testing.T) {
	name, lan := os.Getenv("TEPLOY_PREVIEW_DIND"), os.Getenv("TEPLOY_PREVIEW_LAN")
	if name == "" || lan == "" {
		t.Skip("TEPLOY_PREVIEW_DIND and TEPLOY_PREVIEW_LAN are not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	e := dindExecutor{name}
	sh := func(cmd string) string {
		t.Helper()
		out, err := e.Run(ctx, cmd)
		if err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
		return strings.TrimSpace(out)
	}

	// The server: the shared network, Caddy, a production app beside it, a
	// service on the host itself, and a tailnet whose daemon has put its own
	// ACCEPT at the top of filter/FORWARD, as tailscaled does.
	sh(`docker rm -f $(docker ps -aq) 2>/dev/null; docker network prune -f; rm -rf /deployments /srv/pv; mkdir -p /deployments/caddy /srv/pv /srv/www
printf '{\n\tadmin 127.0.0.1:2019\n}\n' > /deployments/caddy/Caddyfile
docker network create teploy
docker run -d --name caddy --network teploy -p 80:80 -v /deployments/caddy:/etc/caddy -v /deployments:/deployments:ro caddy:2-alpine caddy run --config /etc/caddy/Caddyfile --adapter caddyfile
printf 'FROM alpine:3.24\nRUN apk add -q --no-cache busybox-extras iputils\nCMD mkdir -p /w; hostname > /w/index.html; httpd -f -p 80 -h /w\n' > /srv/pv/Dockerfile
docker build -q -t fixture:1 /srv/pv; docker tag fixture:1 fixture:2
docker run -d --name prod --network teploy fixture:1
echo host > /srv/www/index.html; curl -s -o /dev/null http://127.0.0.1:8099 || busybox-extras httpd -p 8099 -h /srv/www
ip link del tailscale0 2>/dev/null; ip netns del peer 2>/dev/null; ip netns add peer; ip link add tailscale0 type veth peer name p0 netns peer
ip addr add 100.101.1.1/24 dev tailscale0; ip addr add 169.254.169.1/24 dev tailscale0; ip link set tailscale0 up
ip -n peer addr add 100.101.1.2/24 dev p0; ip -n peer addr add 169.254.169.254/24 dev p0; ip -n peer link set p0 up; ip -n peer route add default via 100.101.1.1
ip netns exec peer busybox-extras httpd -p 80 -h /srv/www
iptables -C FORWARD -o tailscale0 -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -o tailscale0 -j ACCEPT`)
	prod := sh(`docker inspect -f '{{.NetworkSettings.Networks.teploy.IPAddress}}' prod`)
	gateway := sh(`docker network inspect teploy --format '{{(index .IPAM.Config 0).Gateway}}'`)
	hostLAN := sh(`ip -4 -o addr show eth0 | awk '{sub("/.*","",$4); print $4}'`)

	deploy := func(branch, image, version string, egress previewnet.Egress) string {
		t.Helper()
		m := NewManager(e, io.Discard)
		if err := m.Deploy(ctx, DeployConfig{App: "myapp", Domain: "example.test", Branch: branch, Image: image, Version: version, HTTPOnly: new(bool), Egress: egress, BaseDomain: "example.test"}); err != nil {
			t.Fatalf("deploying %s: %v", branch, err)
		}
		s, err := m.Observe(ctx, "myapp", branch)
		if err != nil || s == nil {
			t.Fatalf("no record for %s: %v", branch, err)
		}
		return s.Container
	}
	reach := func(container, url string) bool {
		_, err := e.Run(ctx, "docker exec "+container+" wget -q -T 3 -O /dev/null "+url)
		return err == nil
	}
	// reachAll probes every address at once: a refused one takes the whole timeout.
	reachAll := func(container string, urls map[string]string) map[string]bool {
		var mu sync.Mutex
		var wg sync.WaitGroup
		out := map[string]bool{}
		for what, url := range urls {
			wg.Add(1)
			go func() {
				defer wg.Done()
				ok := reach(container, url)
				mu.Lock()
				out[what] = ok
				mu.Unlock()
			}()
		}
		wg.Wait()
		return out
	}
	private := map[string]string{
		"a LAN address":              "http://" + lan,
		"a tailnet peer":             "http://100.101.1.2",
		"the metadata address":       "http://169.254.169.254",
		"a production app":           "http://" + prod,
		"the host's gateway":         "http://" + gateway + ":8099",
		"the host's LAN address":     "http://" + hostLAN + ":8099",
		"Caddy via the host":         "http://" + hostLAN,
		"the host's tailnet address": "http://100.101.1.1:8099",
	}

	// Control: the same probes succeed from an unconfined preview, so a
	// refusal below is the rules and not a dead fixture.
	open := deploy("open", "fixture:1", "v1", previewnet.EgressOpen)
	for what, ok := range reachAll(open, private) {
		if !ok && what != "Caddy via the host" {
			t.Errorf("control: an open preview cannot reach %s (%s); the fixture proves nothing", what, private[what])
		}
	}

	a := deploy("a", "fixture:1", "v1", "")
	b := deploy("b", "fixture:1", "v1", "")
	ip := func(c, network string) string {
		return sh(`docker inspect -f '{{(index .NetworkSettings.Networks "` + network + `").IPAddress}}' ` + c)
	}
	private["another preview"] = "http://" + ip(b, previewnet.Public.Name)
	private["Caddy on the preview network"] = "http://" + ip("caddy", previewnet.Public.Name)
	private["the preview gateway"] = "http://" + sh(`docker network inspect teploy-preview --format '{{(index .IPAM.Config 0).Gateway}}'`) + ":8099"
	confined := func(when, c string) {
		t.Helper()
		for what, ok := range reachAll(c, private) {
			if ok {
				t.Errorf("%s: a confined preview reached %s (%s)", when, what, private[what])
			}
		}
		if !reach(c, "http://example.com") {
			t.Errorf("%s: a confined preview cannot reach the public internet", when)
		}
		// Caddy still reaches it, by name, and still serves on the host.
		if out, err := e.Run(ctx, "docker exec caddy wget -q -T 3 -O - http://"+c); err != nil {
			t.Errorf("%s: Caddy cannot reach the preview: %v %s", when, err, out)
		}
		if code := sh("curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1/"); code == "000" {
			t.Errorf("%s: Caddy's published port stopped answering", when)
		}
	}
	confined("first deploy", a)

	none := deploy("none", "fixture:1", "v1", previewnet.EgressNone)
	if reach(none, "http://example.com") || reach(none, "http://1.1.1.1") || reach(none, "http://"+lan) {
		t.Error("a preview with no egress reached something")
	}
	if _, err := e.Run(ctx, "docker exec caddy wget -q -T 3 -O /dev/null http://"+none); err != nil {
		t.Errorf("Caddy cannot reach the preview without egress: %v", err)
	}
	confined("after another network's rules", a)

	// Idempotent, and self-repairing: one hook each however often it runs,
	// and a flushed table is restored by the next deploy.
	hooks := func() int {
		return strings.Count(sh("iptables -t mangle -S FORWARD; iptables -t mangle -S INPUT")+"\n", "-i teploy-pv0 ")
	}
	a = deploy("a", "fixture:2", "v2", "")
	if n := hooks(); n != 2 {
		t.Errorf("%d hooks for teploy-pv0 after three deploys, want 2", n)
	}
	sh("iptables -t mangle -F; iptables -t mangle -I FORWARD 1 -j ACCEPT")
	a = deploy("a", "fixture:1", "v3", "")
	confined("after a flush and a foreign ACCEPT", a)
	sh("iptables -t mangle -D FORWARD -j ACCEPT")

	// Build steps: the same walls, and the image is on the server after.
	probe := "wget -q -T 3 -O /dev/null "
	dockerfile := "FROM alpine:3.24\nRUN " + probe + "http://example.com\nRUN rm -f /hit; "
	for _, url := range []string{"http://" + lan, "http://100.101.1.2", "http://169.254.169.254", "http://" + prod, "http://" + hostLAN + ":8099", "http://" + gateway + ":8099"} {
		dockerfile += "(" + probe + url + " && echo " + url + " >> /hit) & "
	}
	dockerfile += "wait; ! cat /hit\n"
	if err := e.Upload(ctx, strings.NewReader(dockerfile), "/srv/ctx/Dockerfile", "644"); err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	for _, v := range []string{"one", "two"} { // the second finds the builder running
		tag, err := build.NewBuilder(e, &log).BuildUntrusted(ctx, build.BuildConfig{App: "myapp", Version: v, Mode: build.ModeDockerfile, BuildDir: "/srv/ctx"})
		if err != nil {
			t.Fatalf("untrusted build: %v\n%s", err, log.String())
		}
		sh("docker image inspect " + tag)
	}
	if out, err := e.Run(ctx, "docker build -q --no-cache /srv/ctx"); err == nil {
		t.Errorf("control: the ordinary builder is refused too, so the build proves nothing: %s", out)
	}

	// A stopped daemon brings back nothing confined: restart policies.
	for _, c := range []string{a, b, none, "teploy-preview-builder"} {
		if p := sh("docker inspect -f '{{.HostConfig.RestartPolicy.Name}}' " + c); p != "no" {
			t.Errorf("%s would restart by itself (policy %q) with no rules in force", c, p)
		}
	}
}
