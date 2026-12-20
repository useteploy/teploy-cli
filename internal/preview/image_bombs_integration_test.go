//go:build integration

package preview

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/useteploy/teploy/internal/build"
	"github.com/useteploy/teploy/internal/ssh"
)

// Images that are small to build and huge to load. docker load would write
// each of them out on the server; the build must refuse them at its own disk
// limit. Same fixture as TestConfinementIntegration.
func TestUntrustedImageBombsIntegration(t *testing.T) {
	name := os.Getenv("TEPLOY_PREVIEW_DIND")
	if name == "" {
		t.Skip("TEPLOY_PREVIEW_DIND is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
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
	sh(sparseRegistry)
	defer e.Run(context.Background(), "ip netns pids bomb | xargs -r kill; ip netns del bomb")
	newDisk := func() {
		t.Helper()
		sh(`mkdir -p /deployments/bomb; cd /deployments/bomb; rm -f .preview-build.img; truncate -s 2000M .preview-build.img; mkfs.ext4 -q -F .preview-build.img`)
	}
	run := func(version, dockerfile string) (string, bool) {
		t.Helper()
		if err := e.Upload(ctx, strings.NewReader(dockerfile), "/deployments/bomb/ctx/Dockerfile", "644"); err != nil {
			t.Fatal(err)
		}
		// The fixture's CA replaces the real ones, so only its own images use it.
		var ex ssh.Executor = e
		if strings.Contains(dockerfile, "evil.test") {
			ex = registryExecutor{e}
		}
		var log bytes.Buffer
		tag, err := build.NewBuilder(ex, &log).BuildUntrusted(ctx, build.BuildConfig{App: "bomb", Version: version, Mode: build.ModeDockerfile, BuildDir: "/deployments/bomb/ctx"})
		_, missing := e.Run(ctx, "docker image inspect "+tag)
		if version == "plain" && err == nil {
			if out := sh("docker run --rm " + tag + "; docker inspect -f '{{json .Config.OnBuild}} {{.Config.Labels.l}}' " + tag); !strings.HasPrefix(out, "nobody hi b /tmp") || !strings.HasSuffix(out, " v") {
				t.Errorf("the loaded image is not the one that was built: %q", out)
			}
		}
		e.Run(ctx, "docker rmi -f "+tag)
		if (err == nil) != (missing == nil) {
			t.Errorf("%s: the build returned %v but the image is there: %v", version, err, missing == nil)
		}
		return log.String(), err == nil
	}

	// Control: the same registry, the same kind of layer, ONBUILD and all.
	newDisk()
	if log, loaded := run("control", "FROM evil.test/small:1\nLABEL a=b\nONBUILD COPY missing /\n"); !loaded {
		t.Fatalf("control: a small image was refused\n%s", log)
	}
	// And an ordinary image arrives whole, settings included.
	if log, loaded := run("plain", "FROM alpine:3.24\nRUN echo hi > /f\nCOPY Dockerfile /d\nRUN rm /d\nENV A=b\nLABEL l=v\nWORKDIR /tmp\nUSER nobody\nENTRYPOINT [\"sh\", \"-c\"]\nCMD [\"! test -e /d && echo $(whoami) $(cat /f) $A $PWD\"]\n"); !loaded {
		t.Errorf("an ordinary image was refused\n%s", log)
	}
	// On the same disk, so BuildKit knows the layer this one claims to be.
	if log, loaded := run("forged", "FROM evil.test/forged:1\nLABEL a=b\n"); loaded {
		t.Errorf("an image whose layer is not what its config says was loaded\n%s", log)
	} else if !strings.Contains(log, "could not be unpacked") {
		t.Errorf("the forged layer was refused by something else\n%s", log)
	}
	for what, dockerfile := range map[string]string{
		"a 10 GB hole in a base image": "FROM evil.test/bomb:1\nLABEL a=b\n",
		"one layer used 20 times": "FROM alpine:3.24 AS a\nRUN dd if=/dev/zero of=/big bs=1M count=150\nFROM scratch\n" +
			strings.Repeat("COPY --link --from=a /big /big\n", 20),
	} {
		newDisk()
		if log, loaded := run("bomb", dockerfile); loaded || !strings.Contains(log, "no space left") || !strings.Contains(log, "could not be unpacked") {
			t.Errorf("%s: loaded=%v, want it refused while unpacking with no space left\n%s", what, loaded, log)
		}
	}
}

const sparseRegistry = `mkdir -p /srv/evil /srv/bomb; cd /srv/evil
ip link del wan1 2>/dev/null; ip netns del bomb 2>/dev/null; ip netns add bomb; ip link add wan1 type veth peer name w1 netns bomb
ip addr add 198.51.101.1/24 dev wan1; ip link set wan1 up; ip -n bomb addr add 198.51.101.2/24 dev w1; ip -n bomb addr add 203.0.113.10/32 dev w1; ip -n bomb link set w1 up
ip -n bomb route add default via 198.51.101.1; ip route replace 203.0.113.0/24 via 198.51.101.2
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=evil.test -addext subjectAltName=DNS:evil.test -keyout key.pem -out cert.pem 2>/dev/null
cat > /srv/bomb/s.py <<'PY'
import hashlib, http.server, io, json, platform, ssl, tarfile
def digest(b): return 'sha256:' + hashlib.sha256(b).hexdigest()
def layer(size):
    body = ('1' + chr(10) + str(size) + chr(10) + '0' + chr(10)).encode().ljust(512, b'\0')
    out = io.BytesIO(); t = tarfile.open(fileobj=out, mode='w', format=tarfile.PAX_FORMAT)
    i = tarfile.TarInfo('GNUSparseFile.0/x'); i.size = len(body); i.mode = 0o644
    i.pax_headers = {'GNU.sparse.major': '1', 'GNU.sparse.minor': '0', 'GNU.sparse.name': 'x', 'GNU.sparse.realsize': str(size)}
    t.addfile(i, io.BytesIO(body)); t.close(); return out.getvalue()
files = {}
small = layer(1 << 20)
for name, l, claim in (('bomb', layer(10 << 30), None), ('small', small, None), ('forged', layer(11 << 30), small)):
    arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}[platform.machine()]
    c = json.dumps({'architecture': arch, 'os': 'linux', 'config': {}, 'rootfs': {'type': 'layers', 'diff_ids': [digest(claim or l)]}}).encode()
    mt = 'application/vnd.docker.distribution.manifest.v2+json'
    m = json.dumps({'schemaVersion': 2, 'mediaType': mt, 'config': {'mediaType': 'application/vnd.docker.container.image.v1+json', 'size': len(c), 'digest': digest(c)},
                    'layers': [{'mediaType': 'application/vnd.docker.image.rootfs.diff.tar', 'size': len(l), 'digest': digest(l)}]}).encode()
    for ref in ('1', digest(m)): files['/v2/%s/manifests/%s' % (name, ref)] = (mt, m)
    for b in (l, c): files['/v2/%s/blobs/%s' % (name, digest(b))] = ('application/octet-stream', b)
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        kind, body = files.get(self.path.split('?')[0], (None, b''))
        self.send_response(200 if kind else 404)
        if kind: self.send_header('Content-Type', kind); self.send_header('Docker-Content-Digest', digest(body))
        self.send_header('Content-Length', str(len(body))); self.end_headers()
        if self.command != 'HEAD': self.wfile.write(body)
    do_HEAD = do_GET
    def log_message(self, *a): pass
s = http.server.ThreadingHTTPServer(('203.0.113.10', 443), H)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain('cert.pem', 'key.pem'); s.socket = c.wrap_socket(s.socket, server_side=True); s.serve_forever()
PY
ip netns exec bomb python3 /srv/bomb/s.py >/srv/bomb/log 2>&1 &
for i in $(seq 50); do curl -sk -o /dev/null https://203.0.113.10/ && exit 0; sleep 0.2; done; cat /srv/bomb/log; exit 1`
