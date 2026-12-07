#!/usr/bin/env python3
"""Tests for the helper modes of yi-tls-bridge:
  -F  verified HTTPS download (local HTTPS servers with a throwaway CA)
  -G  key generation (certificates checked with openssl)

usage: python3 -I tests/modes_test.py build/yi-tls-bridge-host
       python3 -I tests/modes_test.py dist/yi-tls-bridge-armhf --qemu   (needs qemu-user)
Needs openssl in PATH.
"""
import http.server, os, ssl, subprocess, sys, tempfile, threading

BIN = os.path.abspath(sys.argv[1])
QEMU = ["qemu-arm"] if "--qemu" in sys.argv else []
WORK = tempfile.mkdtemp()
PAYLOAD = os.urandom(300000)

def sh(*args):
    subprocess.run(args, check=True, cwd=WORK, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

def make_ca(name):
    sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", f"/CN={name}",
       "-keyout", f"{name}.key", "-out", f"{name}.crt",
       "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign")

def make_leaf(ca, name, san):
    sh("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={name}",
       "-keyout", f"{name}.key", "-out", f"{name}.csr")
    with open(os.path.join(WORK, f"{name}.ext"), "w") as f:
        f.write(f"subjectAltName=DNS:{san}\nextendedKeyUsage=serverAuth\n")
    sh("openssl", "x509", "-req", "-in", f"{name}.csr", "-CA", f"{ca}.crt", "-CAkey", f"{ca}.key",
       "-CAcreateserial", "-days", "2", "-extfile", f"{name}.ext", "-out", f"{name}.crt")

make_ca("ca"); make_ca("otherca")
make_leaf("ca", "good", "localhost")
make_leaf("ca", "wrongname", "not-localhost.example")

class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    def log_message(self, *a): pass
    def send(self, code, body=b"", headers=()):
        self.send_response(code)
        for k, v in headers: self.send_header(k, v)
        if not any(k == "Content-Length" for k, _ in headers):
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_GET(self):
        p = self.server.server_port
        routes = {
            "/file": lambda: self.send(200, PAYLOAD),
            "/nolen": lambda: (self.send_response(200), self.end_headers(), self.wfile.write(PAYLOAD)),
            "/abs": lambda: self.send(302, headers=[("Location", f"https://localhost:{p}/file")]),
            "/rel": lambda: self.send(301, headers=[("Location", "/file")]),
            "/chain": lambda: self.send(307, headers=[("location", "/abs")]),
            "/loop": lambda: self.send(302, headers=[("Location", "/loop")]),
            "/tohttp": lambda: self.send(302, headers=[("Location", f"http://localhost:{p}/file")]),
            "/trunc": lambda: (self.send_response(200), self.send_header("Content-Length", "1000"),
                               self.end_headers(), self.wfile.write(b"x" * 500)),
            "/long": lambda: (self.send_response(200), self.send_header("Content-Length", "10"),
                              self.end_headers(), self.wfile.write(b"x" * 500)),
        }
        routes.get(self.path, lambda: self.send(404, b"nope"))()

def serve(cert):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(os.path.join(WORK, f"{cert}.crt"), os.path.join(WORK, f"{cert}.key"))
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv.server_port

GOOD, WRONG = serve("good"), serve("wrongname")

def fetch(url, ca="ca", out="out.bin"):
    path = os.path.join(WORK, out) if out != "-" else "-"
    if out != "-" and os.path.exists(path): os.unlink(path)
    r = subprocess.run(QEMU + [BIN, "-F", url, "-a", os.path.join(WORK, f"{ca}.crt"), "-o", path],
                       capture_output=True, timeout=60)
    return r.returncode, path, r

results = []
def check(name, ok):
    results.append(ok); print(("[PASS] " if ok else "[FAIL] ") + name)

def got_payload(rc, path):
    return rc == 0 and open(path, "rb").read() == PAYLOAD and not os.path.exists(path + ".part")

def failed_clean(rc, path):
    return rc != 0 and not os.path.exists(path) and not os.path.exists(path + ".part")

u = f"https://localhost:{GOOD}"
rc, p, _ = fetch(u + "/file");  check("200 with Content-Length", got_payload(rc, p))
rc, p, _ = fetch(u + "/nolen"); check("200 without Content-Length (read to close)", got_payload(rc, p))
rc, p, _ = fetch(u + "/abs");   check("absolute https redirect", got_payload(rc, p))
rc, p, _ = fetch(u + "/rel");   check("relative redirect", got_payload(rc, p))
rc, p, _ = fetch(u + "/chain"); check("redirect chain, lower-case header", got_payload(rc, p))
rc, _, r = fetch(u + "/file", out="-"); check("output to stdout", rc == 0 and r.stdout == PAYLOAD)
rc, p, _ = fetch(u + "/loop");  check("redirect loop rejected", failed_clean(rc, p))
rc, p, _ = fetch(u + "/tohttp"); check("redirect to http:// rejected", failed_clean(rc, p))
rc, p, _ = fetch(u + "/trunc"); check("truncated body rejected, no file left", failed_clean(rc, p))
rc, p, _ = fetch(u + "/long");  check("body longer than Content-Length rejected", failed_clean(rc, p))
rc, p, _ = fetch(u + "/missing"); check("HTTP 404 rejected", failed_clean(rc, p))
rc, p, _ = fetch(u + "/file", ca="otherca"); check("untrusted CA rejected", failed_clean(rc, p))
rc, p, _ = fetch(f"https://localhost:{WRONG}/file"); check("hostname mismatch rejected", failed_clean(rc, p))
rc, p, _ = fetch(f"http://localhost:{GOOD}/file"); check("http:// URL rejected", failed_clean(rc, p))
rc, p, _ = fetch(f"https://localhost:{GOOD}/fi le"); check("space in URL rejected", failed_clean(rc, p))

# ---- -G: key generation
gdir = os.path.join(WORK, "gen"); os.mkdir(gdir)
r = subprocess.run(QEMU + [BIN, "-G", gdir, "-u", "api.eu.xiaoyi.com"], capture_output=True, timeout=300)
crt, ca, key = (os.path.join(gdir, n) for n in ("server.crt", "local-ca.crt", "server.key"))
check("-G writes the three files", r.returncode == 0 and all(os.path.exists(p) for p in (crt, ca, key)))
v = subprocess.run(["openssl", "verify", "-purpose", "sslserver", "-CAfile", ca, crt], capture_output=True, text=True)
check("-G server cert verifies against its CA (sslserver)", v.returncode == 0)
t = subprocess.run(["openssl", "x509", "-in", crt, "-noout", "-checkhost", "api.eu.xiaoyi.com", "-text"],
                   capture_output=True, text=True).stdout
check("-G cert matches host, RSA-2048, SHA-256", "does match" in t and "2048 bit" in t and "sha256WithRSAEncryption" in t)
check("-G EKU present and not critical", "Extended Key Usage: critical" not in t and "TLS Web Server Authentication" in t)
check("-G server.key mode 0400", (os.stat(key).st_mode & 0o777) == 0o400)
r = subprocess.run(QEMU + [BIN, "-G", gdir, "-u", "bad host"], capture_output=True, timeout=60)
check("-G rejects an invalid host name", r.returncode != 0)
print(f"{sum(results)}/{len(results)} passed")
sys.exit(0 if all(results) else 1)
