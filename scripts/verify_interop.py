#!/usr/bin/env -S uv run --no-project --script
# /// script
# requires-python = ">=3.13"
# ///
"""Fast parallel multi-tool network interop suite for carbyne (Milestone 6).

Runs strictly inside the Nix-pinned `interop` devShell (OpenSSL 3.5+, Go 1.27+,
Node.js 24+, Python 3.14+, curl 8.23+, dig 9.20+) and verifies 4 protocol groups
in parallel:

  A. Node.js 24 (`tls`, `http2`, `https`) + `curl --http2` vs `carbyne-tls` &
     `carbyne_http_server --tls --cert --key` (OpenSSL-minted Ed25519 & ML-DSA-65 PEMs)
  B. Go 1.27 (`net/http` concurrent HTTP/2 + PQ `X25519MLKEM768`) & Python 3.14
     (`VERIFY_X509_STRICT`) vs `carbyne_http_server --tls --cert --key`
  C. Live RFC 6455 WebSocket (`ws://` & PQ `wss://`) via Node.js 24 WHATWG
     `WebSocket` & Python fragmented-frame/ping/pong client vs `carbyne_http_server --ws`
  D. Live DNS (`carbyne-dns`) vs `dig` (UDP A/AAAA/CNAME + `TC=1` TCP fallback) &
     Python UDP+TCP DNS oracle (`TC=1` fallback + LRU cache verification)
"""

from __future__ import annotations

import base64
import concurrent.futures
import contextlib
import hashlib
import http
import http.client
import os
import platform
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from _lib import REPO_ROOT, ScriptError, require_tool, run_cmd


def _host_target() -> str:
    arch = platform.machine()
    sys_name = platform.system().lower()
    if sys_name == "darwin":
        arch = "aarch64" if arch in ("arm64", "aarch64") else arch
        return f"{arch}-apple-darwin"
    return f"{arch}-unknown-linux-gnu"


HOST_TARGET: Final[str] = _host_target()
WS_GUID: Final[bytes] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
WS_OP_CONT: Final[int] = 0x0
WS_OP_TEXT: Final[int] = 0x1
WS_OP_BINARY: Final[int] = 0x2
WS_OP_CLOSE: Final[int] = 0x8
WS_OP_PING: Final[int] = 0x9
WS_OP_PONG: Final[int] = 0xA
WS_LEN_16: Final[int] = 126
WS_LEN_64: Final[int] = 127
WS_SMALL_LIMIT: Final[int] = 65536
DNS_TYPE_A: Final[int] = 1
DNS_TYPE_AAAA: Final[int] = 28


@dataclass(frozen=True, slots=True)
class InteropTools:
    openssl: str
    go: str
    node: str
    curl: str
    dig: str
    tls_interop: Path
    http_server: Path
    http_interop: Path
    dns_interop: Path


@dataclass(frozen=True, slots=True)
class PemCertPair:
    ca_pem: Path
    leaf_pem: Path
    key_pem: Path


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_tcp_ready(port: int, proc: subprocess.Popen[str], label: str) -> None:
    deadline = time.monotonic() + 8.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            err = proc.stderr.read() if proc.stderr else ""
            out = proc.stdout.read() if proc.stdout else ""
            raise ScriptError(f"[{label}] exited early ({proc.returncode}): {out} {err}")

        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                return
        except OSError:
            time.sleep(0.02)

    raise ScriptError(f"[{label}] timed out waiting for 127.0.0.1:{port}")


def _wait_file_ready(path: Path, proc: subprocess.Popen[str], label: str) -> None:
    deadline = time.monotonic() + 8.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            err = proc.stderr.read() if proc.stderr else ""
            raise ScriptError(f"[{label}] exited early ({proc.returncode}): {err}")

        if path.exists() and path.stat().st_size > 0:
            return

        time.sleep(0.02)

    raise ScriptError(f"[{label}] timed out waiting for {path}")


def _read_listen_addr(proc: subprocess.Popen[str], label: str) -> str:
    if proc.stdout is None:
        raise ScriptError(f"[{label}] stdout pipe missing")

    line = proc.stdout.readline().strip()
    if not line.startswith("LISTEN "):
        err = proc.stderr.read() if proc.stderr else ""
        raise ScriptError(f"[{label}] failed to listen: {line!r} {err}")

    return line.split(" ", 1)[1]


def _stop_proc(proc: subprocess.Popen[str]) -> None:
    if proc.poll() is None:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=2.0)


def _build_binaries() -> tuple[Path, Path, Path, Path]:
    t0 = time.monotonic()
    print(
        "[Build] Compiling release interop targets "
        "(tls_interop, carbyne_http_server, http_interop, dns_interop)"
    )

    run_cmd(
        [
            "cargo",
            "build",
            "--release",
            "--target",
            HOST_TARGET,
            "-p",
            "carbyne-tls",
            "--example",
            "tls_interop",
            "-p",
            "carbyne-http",
            "--bin",
            "carbyne_http_server",
            "--example",
            "http_interop",
            "-p",
            "carbyne-dns",
            "--example",
            "dns_interop",
        ]
    )

    base = REPO_ROOT / "target" / HOST_TARGET / "release"
    bins = (
        base / "examples" / "tls_interop",
        base / "carbyne_http_server",
        base / "examples" / "http_interop",
        base / "examples" / "dns_interop",
    )

    for b in bins:
        if not b.is_file():
            raise ScriptError(f"missing built binary: {b}")

    print(f"[Build] Ready in {time.monotonic() - t0:.2f}s")
    return bins


def _mint_openssl_pem_pair(
    openssl: str,
    work: Path,
    prefix: str,
    alg: str,
    pkeyopts: tuple[str, ...] = (),
) -> PemCertPair:
    ca_key = work / f"{prefix}_ca.key"
    ca_pem = work / f"{prefix}_ca.pem"
    leaf_key = work / f"{prefix}_leaf.key"
    leaf_csr = work / f"{prefix}_leaf.csr"
    leaf_pem = work / f"{prefix}_leaf.pem"
    ext_cfg = work / f"{prefix}_leaf.ext"

    gen_opts: list[str] = []
    for opt in pkeyopts:
        gen_opts.extend(["-pkeyopt", opt])

    run_cmd([openssl, "genpkey", "-algorithm", alg, *gen_opts, "-out", str(ca_key)])
    run_cmd(
        [
            openssl,
            "req",
            "-x509",
            "-new",
            "-key",
            str(ca_key),
            "-days",
            "7",
            "-subj",
            f"/CN=carbyne-interop-{prefix}-ca",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-out",
            str(ca_pem),
        ],
    )

    run_cmd([openssl, "genpkey", "-algorithm", alg, *gen_opts, "-out", str(leaf_key)])
    run_cmd(
        [
            openssl,
            "req",
            "-new",
            "-key",
            str(leaf_key),
            "-subj",
            "/CN=localhost",
            "-out",
            str(leaf_csr),
        ],
    )

    ext_cfg.write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectAltName=DNS:localhost,IP:127.0.0.1\n",
        encoding="utf-8",
    )

    run_cmd(
        [
            openssl,
            "x509",
            "-req",
            "-in",
            str(leaf_csr),
            "-CA",
            str(ca_pem),
            "-CAkey",
            str(ca_key),
            "-CAcreateserial",
            "-days",
            "7",
            "-extfile",
            str(ext_cfg),
            "-out",
            str(leaf_pem),
        ],
    )

    return PemCertPair(ca_pem=ca_pem, leaf_pem=leaf_pem, key_pem=leaf_key)


# =============================================================================
# Group A: Node.js 24 (`tls`, `http2`, `https`) + `curl --http2` (Ed25519 + ML-DSA-65)
# =============================================================================


def _check_node_and_curl_ed25519(
    tools: InteropTools, work: Path, ed_certs: PemCertPair
) -> list[str]:
    results: list[str] = []
    port = _free_port()
    srv = subprocess.Popen(
        [
            str(tools.http_server),
            "--tls",
            "--cert",
            str(ed_certs.leaf_pem),
            "--key",
            str(ed_certs.key_pem),
            "--port",
            str(port),
            "--metrics-port",
            "0",
            "--shards",
            "1",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    try:
        _wait_tcp_ready(port, srv, "group-a-ed25519-http")
        node_script = work / "node_https_check.mjs"
        node_script.write_text(
            """
import fs from 'node:fs';
import http2 from 'node:http2';
import https from 'node:https';
import assert from 'node:assert/strict';

const port = Number(process.argv[2]);
const ca = fs.readFileSync(process.argv[3]);

const client = http2.connect(`https://localhost:${port}`, {
  ca,
  servername: 'localhost',
  minVersion: 'TLSv1.3',
});

function h2Req(method, path, body = null) {
  return new Promise((resolve, reject) => {
    const req = client.request({ ':method': method, ':path': path });
    let status = 0;
    const chunks = [];
    req.on('response', (h) => { status = Number(h[':status']); });
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => resolve({ status, body: Buffer.concat(chunks) }));
    req.on('error', reject);
    if (body !== null) req.write(body);
    req.end();
  });
}

const payload = Buffer.from('NODE_PQ_H2_ECHO_'.repeat(256));
const [rJson, rHealth, rEcho] = await Promise.all([
  h2Req('GET', '/json'),
  h2Req('GET', '/health'),
  h2Req('POST', '/echo', payload),
]);
client.close();

assert.equal(rJson.status, 200);
assert.ok(rJson.body.toString('utf8').includes('"protocol":"HTTP/2"'));
assert.equal(rHealth.status, 200);
assert.equal(rHealth.body.toString('utf8'), '{"status":"ok"}');
assert.equal(rEcho.status, 200);
assert.ok(rEcho.body.equals(payload));

const h1Res = await new Promise((resolve, reject) => {
  const req = https.request(
    {
      hostname: 'localhost',
      port,
      path: '/echo',
      method: 'POST',
      ca,
      minVersion: 'TLSv1.3',
      ALPNProtocols: ['http/1.1'],
    },
    (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, body: Buffer.concat(chunks) }));
    },
  );
  req.on('error', reject);
  req.write('NODE_H1_TLS13_OK');
  req.end();
});
assert.equal(h1Res.status, 200);
assert.equal(h1Res.body.toString('utf8'), 'NODE_H1_TLS13_OK');
console.log('NODE_HTTPS_OK');
""",
            encoding="utf-8",
        )

        res = run_cmd([tools.node, str(node_script), str(port), str(ed_certs.ca_pem)])
        if "NODE_HTTPS_OK" not in res.stdout:
            raise ScriptError(f"Node HTTPS check failed: {res.stdout} {res.stderr}")

        results.append(
            "Group A1: Node.js 24 http2 + https -> carbyne_http_server (--cert/--key Ed25519 PEM)"
        )

        curl_res = run_cmd(
            [
                tools.curl,
                "-sS",
                "--fail",
                "--http2",
                "--tlsv1.3",
                "--cacert",
                str(ed_certs.ca_pem),
                "--resolve",
                f"localhost:{port}:127.0.0.1",
                f"https://localhost:{port}/json",
            ],
        )

        if '"protocol":"HTTP/2"' not in curl_res.stdout:
            raise ScriptError(f"curl --http2 Ed25519 /json mismatch: {curl_res.stdout!r}")

        results.append("Group A2: curl --http2 --tlsv1.3 -> carbyne_http_server (Ed25519 PEM)")
    finally:
        _stop_proc(srv)

    return results


def _check_curl_and_py_mldsa65(tools: InteropTools, work: Path) -> str:
    mldsa_certs = _mint_openssl_pem_pair(tools.openssl, work, "mldsa65", "ML-DSA-65")
    pq_port = _free_port()
    pq_srv = subprocess.Popen(
        [
            str(tools.http_server),
            "--tls",
            "--cert",
            str(mldsa_certs.leaf_pem),
            "--key",
            str(mldsa_certs.key_pem),
            "--port",
            str(pq_port),
            "--metrics-port",
            "0",
            "--shards",
            "1",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    try:
        _wait_tcp_ready(pq_port, pq_srv, "group-a-mldsa65-http")
        curl_pq = run_cmd(
            [
                tools.curl,
                "-sS",
                "--fail",
                "--http2",
                "--tlsv1.3",
                "--cacert",
                str(mldsa_certs.ca_pem),
                "--resolve",
                f"localhost:{pq_port}:127.0.0.1",
                "-X",
                "POST",
                "--data-binary",
                "PQ_MLDSA65_CURL_H2_OK",
                f"https://localhost:{pq_port}/echo",
            ],
        )

        if curl_pq.stdout != "PQ_MLDSA65_CURL_H2_OK":
            raise ScriptError(f"curl ML-DSA-65 /echo mismatch: {curl_pq.stdout!r}")

        py_ctx = ssl.create_default_context(cafile=str(mldsa_certs.ca_pem))
        py_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        py_ctx.verify_flags |= ssl.VERIFY_X509_STRICT
        conn = http.client.HTTPSConnection("localhost", pq_port, context=py_ctx, timeout=5)

        try:
            conn.request("GET", "/health", headers={"Host": "localhost"})
            r = conn.getresponse()
            body = r.read()
            if r.status != http.HTTPStatus.OK or body != b'{"status":"ok"}':
                raise ScriptError(f"Python ML-DSA-65 HTTPS failed: {r.status} {body!r}")
        finally:
            conn.close()
    finally:
        _stop_proc(pq_srv)

    return "Group A3: curl --http2 + Python strict -> carbyne_http_server (PQ ML-DSA-65 PEM)"


def _check_carbyne_tls_to_node_server(
    tools: InteropTools, work: Path, ed_certs: PemCertPair
) -> str:
    node_tls_srv_script = work / "node_tls_server.mjs"
    node_tls_srv_script.write_text(
        """
import fs from 'node:fs';
import tls from 'node:tls';

const cert = fs.readFileSync(process.argv[2]);
const key = fs.readFileSync(process.argv[3]);
let doneConns = 0;

const srv = tls.createServer(
  { cert, key, minVersion: 'TLSv1.3', ALPNProtocols: ['h2', 'http/1.1'] },
  (sock) => {
    sock.on('data', (chunk) => sock.write(chunk));
    sock.on('end', () => {
      sock.end();
      if (++doneConns === 2) srv.close();
    });
  },
);
srv.listen(0, '127.0.0.1', () => {
  const addr = srv.address();
  console.log(`LISTEN 127.0.0.1:${addr.port}`);
});
""",
        encoding="utf-8",
    )

    node_srv = subprocess.Popen(
        [tools.node, str(node_tls_srv_script), str(ed_certs.leaf_pem), str(ed_certs.key_pem)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    try:
        addr = _read_listen_addr(node_srv, "node-tls-server")
        cli_res = run_cmd(
            [
                str(tools.tls_interop),
                "--client",
                addr,
                "--sni",
                "localhost",
                "--ca",
                str(ed_certs.ca_pem),
                "--alpn",
                "h2,http/1.1",
                "--resume",
                "--send-bytes",
                "65536",
            ],
        )

        if "alpn=h2" not in cli_res.stdout or "resumed=1" not in cli_res.stdout:
            raise ScriptError(
                f"carbyne-tls -> Node.js TLS missing ALPN h2 or resumed=1: {cli_res.stdout}"
            )
    finally:
        _stop_proc(node_srv)

    return (
        "Group A4: carbyne-tls client (--resume) -> Node.js 24 tls.createServer "
        "(TLS 1.3 1-RTT psk_dhe_ke + ALPN h2 + 64 KiB)"
    )


def _check_carbyne_http_client_to_node(
    tools: InteropTools, work: Path, ed_certs: PemCertPair
) -> str:
    node_http_srv_script = work / "node_http_h2_server.mjs"
    node_http_srv_script.write_text(
        """
import fs from 'node:fs';
import http from 'node:http';
import http2 from 'node:http2';

const cert = fs.readFileSync(process.argv[2]);
const key = fs.readFileSync(process.argv[3]);

const h1 = http.createServer((req, res) => {
  if (req.url === '/health') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end('{"status":"ok"}');
    return;
  }
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => {
    const body = Buffer.concat(chunks);
    res.writeHead(200, { 'Content-Length': body.length });
    res.end(body);
  });
});

const h2 = http2.createSecureServer({ cert, key, minVersion: 'TLSv1.3' }, (req, res) => {
  if (req.url === '/health') {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end('{"status":"ok"}');
    return;
  }
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => {
    res.writeHead(200);
    res.end(Buffer.concat(chunks));
  });
});

h1.listen(0, '127.0.0.1', () => {
  h2.listen(0, '127.0.0.1', () => {
    console.log(`LISTEN ${h1.address().port}:${h2.address().port}`);
  });
});
""",
        encoding="utf-8",
    )

    node_srv = subprocess.Popen(
        [tools.node, str(node_http_srv_script), str(ed_certs.leaf_pem), str(ed_certs.key_pem)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    try:
        ports_str = _read_listen_addr(node_srv, "node-http-h2-server")
        h1_port, h2_port = ports_str.split(":", 1)
        r_h1 = run_cmd([str(tools.http_interop), "--mode", "h1", "--port", h1_port])
        if "HTTP_INTEROP_OK mode=h1 hits=1" not in r_h1.stdout:
            raise ScriptError(f"carbyne-http H1 client -> Node.js failed: {r_h1.stdout}")

        r_h2 = run_cmd(
            [
                str(tools.http_interop),
                "--mode",
                "h2",
                "--port",
                h2_port,
                "--ca",
                str(ed_certs.ca_pem),
            ]
        )

        if "HTTP_INTEROP_OK mode=h2 hits=1 tls_hs=1" not in r_h2.stdout:
            raise ScriptError(f"carbyne-http H2 client -> Node.js failed: {r_h2.stdout}")

        r_h1_sys = run_cmd(
            [str(tools.http_interop), "--mode", "h1", "--port", h1_port, "--system-dns"]
        )
        if "HTTP_INTEROP_OK mode=h1 hits=1" not in r_h1_sys.stdout:
            raise ScriptError(
                f"carbyne-http H1 client (--system-dns) -> Node.js failed: {r_h1_sys.stdout}"
            )

        # Negative TrustPolicy::System check: ephemeral self-signed OpenSSL CA must be rejected.
        r_h2_sys_reject = run_cmd(
            [
                str(tools.http_interop),
                "--mode",
                "h2",
                "--port",
                h2_port,
                "--system-trust",
                "--system-dns",
            ],
            check_rc=False,
        )
        if r_h2_sys_reject.returncode == 0:
            raise ScriptError("http_interop --system-trust unexpectedly accepted untrusted CA")
    finally:
        _stop_proc(node_srv)

    return (
        "Group A5: carbyne-http ConnPool client -> Node.js 24 "
        "(HTTP/1.1 keep-alive + 4-stream TLS 1.3 HTTP/2 batch & reuse)"
    )


def _check_dual_pq_and_ecdsa_single_port(tools: InteropTools, work: Path) -> str:
    mldsa = _mint_openssl_pem_pair(tools.openssl, work, "dual_mldsa65", "ML-DSA-65")
    ecdsa = _mint_openssl_pem_pair(
        tools.openssl, work, "dual_ecdsa_p256", "EC", ("ec_paramgen_curve:P-256",)
    )

    port = _free_port()
    srv = subprocess.Popen(
        [
            str(tools.http_server),
            "--tls",
            "--cert",
            str(mldsa.leaf_pem),
            "--key",
            str(mldsa.key_pem),
            "--cert",
            str(ecdsa.leaf_pem),
            "--key",
            str(ecdsa.key_pem),
            "--port",
            str(port),
            "--metrics-port",
            "0",
            "--shards",
            "1",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    try:
        _wait_tcp_ready(port, srv, "group-a6-dual-pq-ecdsa")
        # 1) PQ-capable OpenSSL 3.5 + curl negotiate `ML-DSA-65` against the dual-identity socket.
        s_cli_pq = subprocess.run(
            [
                tools.openssl,
                "s_client",
                "-connect",
                f"127.0.0.1:{port}",
                "-servername",
                "localhost",
                "-tls1_3",
                "-CAfile",
                str(mldsa.ca_pem),
                "-verify_return_error",
                "-alpn",
                "h2",
            ],
            input=b"",
            capture_output=True,
            timeout=10,
            check=False,
        )

        if s_cli_pq.returncode != 0 or b"ML-DSA-65" not in s_cli_pq.stdout:
            raise ScriptError(
                f"OpenSSL failed to negotiate ML-DSA-65 on dual server:\n"
                f"{s_cli_pq.stdout!r}\n{s_cli_pq.stderr!r}"
            )

        curl_pq = run_cmd(
            [
                tools.curl,
                "-sS",
                "--fail",
                "--http2",
                "--tlsv1.3",
                "--cacert",
                str(mldsa.ca_pem),
                "--resolve",
                f"localhost:{port}:127.0.0.1",
                f"https://localhost:{port}/health",
            ]
        )

        if curl_pq.stdout != '{"status":"ok"}':
            raise ScriptError(f"curl ML-DSA-65 dual server failed: {curl_pq.stdout!r}")

        # 2) Classical-only clients (Node.js 24 `http2` + `421 Misdirected Request` check,
        #    `curl --sigalgs ecdsa_secp256r1_sha256`, and Python 3.14) trusting ONLY `ecdsa.ca_pem`
        #    negotiate `ECDSA-P256`, while PQ-capable Go 1.27 trusting ONLY `mldsa.ca_pem`
        #    negotiates `ML-DSA-65` against the EXACT SAME listening socket!
        curl_ecdsa = run_cmd(
            [
                tools.curl,
                "-sS",
                "--fail",
                "--http2",
                "--tlsv1.3",
                "--sigalgs",
                "ecdsa_secp256r1_sha256",
                "--cacert",
                str(ecdsa.ca_pem),
                "--resolve",
                f"localhost:{port}:127.0.0.1",
                f"https://localhost:{port}/health",
            ]
        )

        if curl_ecdsa.stdout != '{"status":"ok"}':
            raise ScriptError(f"curl classical ECDSA-P256 fallback failed: {curl_ecdsa.stdout!r}")

        node_dual = work / "node_dual_ecdsa_421.mjs"
        node_dual.write_text(
            """
import fs from 'node:fs';
import http2 from 'node:http2';
import assert from 'node:assert/strict';

const port = Number(process.argv[2]);
const ca = fs.readFileSync(process.argv[3]);
const client = http2.connect(`https://localhost:${port}`, {
  ca,
  servername: 'localhost',
  minVersion: 'TLSv1.3',
  sigalgs: 'ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256',
});

function reqWithAuthority(authority, path) {
  return new Promise((resolve, reject) => {
    const req = client.request({ ':method': 'GET', ':authority': authority, ':path': path });
    let status = 0;
    const chunks = [];
    req.on('response', (h) => { status = Number(h[':status']); });
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => resolve({ status, body: Buffer.concat(chunks).toString('utf8') }));
    req.on('error', reject);
    req.end();
  });
}

const rMisdirected = await reqWithAuthority('other.example.test', '/health');
assert.equal(rMisdirected.status, 421);
const rGood = await reqWithAuthority(`localhost:${port}`, '/health');
assert.equal(rGood.status, 200);
assert.equal(rGood.body, '{"status":"ok"}');
client.close();
console.log('NODE_DUAL_ECDSA_421_OK');
""",
            encoding="utf-8",
        )

        r_node = run_cmd([tools.node, str(node_dual), str(port), str(ecdsa.ca_pem)])
        if "NODE_DUAL_ECDSA_421_OK" not in r_node.stdout:
            raise ScriptError(f"Node dual ECDSA + 421 failed: {r_node.stdout} {r_node.stderr}")

        go_dual_dir = work / "go_dual_pq"
        go_dual_dir.mkdir(exist_ok=True)
        (go_dual_dir / "go.mod").write_text("module carbyne_dual_go\n\ngo 1.24\n", encoding="utf-8")

        (go_dual_dir / "main.go").write_text(
            """package main

import (
\t"crypto/tls"
\t"crypto/x509"
\t"fmt"
\t"io"
\t"net/http"
\t"os"
)

func main() {
\taddr := os.Args[1]
\tcaPEM, err := os.ReadFile(os.Args[2])
\tif err != nil { panic(err) }
\tpool := x509.NewCertPool()
\tif !pool.AppendCertsFromPEM(caPEM) { panic("bad pq ca") }
\ttr := &http.Transport{
\t\tForceAttemptHTTP2: true,
\t\tTLSClientConfig: &tls.Config{
\t\t\tMinVersion: tls.VersionTLS13,
\t\t\tRootCAs:    pool,
\t\t\tServerName: "localhost",
\t\t\tNextProtos: []string{"h2", "http/1.1"},
\t\t},
\t}
\tdefer tr.CloseIdleConnections()
\tcli := &http.Client{Transport: tr}
\tresp, err := cli.Get("https://" + addr + "/health")
\tif err != nil { panic(err) }
\tbody, err := io.ReadAll(resp.Body)
\tresp.Body.Close()
\tif err != nil || resp.StatusCode != 200 || resp.Proto != "HTTP/2.0" ||
\t\tstring(body) != `{"status":"ok"}` {
\t\tpanic(fmt.Sprintf("bad go dual resp: %d %s %q", resp.StatusCode, resp.Proto, body))
\t}
\tfmt.Println("GO_DUAL_PQ_OK")
}
""",
            encoding="utf-8",
        )

        go_env = dict(os.environ)
        go_env["GOCACHE"] = str(work / "gocache_dual")
        r_go = subprocess.run(
            [tools.go, "run", ".", f"localhost:{port}", str(mldsa.ca_pem)],
            cwd=go_dual_dir,
            env=go_env,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )

        if r_go.returncode != 0 or "GO_DUAL_PQ_OK" not in r_go.stdout:
            raise ScriptError(f"Go dual ML-DSA-65 failed: {r_go.stdout} {r_go.stderr}")

        py_ctx = ssl.create_default_context(cafile=str(mldsa.ca_pem))
        py_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        py_ctx.verify_flags |= ssl.VERIFY_X509_STRICT
        conn = http.client.HTTPSConnection("localhost", port, context=py_ctx, timeout=5)

        try:
            conn.request("GET", "/health", headers={"Host": "wrong.example.test"})
            r_421 = conn.getresponse()
            _ = r_421.read()
            if r_421.status != http.HTTPStatus.MISDIRECTED_REQUEST:
                raise ScriptError(f"Python H1 expected 421 Misdirected Request, got {r_421.status}")

            conn.request("GET", "/health", headers={"Host": "localhost"})
            r_py = conn.getresponse()
            b_py = r_py.read()
            if r_py.status != http.HTTPStatus.OK or b_py != b'{"status":"ok"}':
                raise ScriptError(f"Python dual HTTPS failed: {r_py.status} {b_py!r}")
        finally:
            conn.close()
    finally:
        _stop_proc(srv)

    return (
        "Group A6: Single-port dual ML-DSA-65 + ECDSA-P256 carbyne_http_server "
        "(OpenSSL/curl PQ + Go/Node/Python ECDSA + H2 421 guard)"
    )


def _group_a_node_and_curl(tools: InteropTools, work: Path, ed_certs: PemCertPair) -> list[str]:
    results = _check_node_and_curl_ed25519(tools, work, ed_certs)
    results.append(_check_curl_and_py_mldsa65(tools, work))
    results.append(_check_carbyne_tls_to_node_server(tools, work, ed_certs))
    results.append(_check_carbyne_http_client_to_node(tools, work, ed_certs))
    results.append(_check_dual_pq_and_ecdsa_single_port(tools, work))
    return results


# =============================================================================
# Group B: Go 1.27 (`net/http` concurrent HTTP/2 + PQ) & Python 3.14 vs OpenSSL PEM
# =============================================================================


def _group_b_go_and_python(tools: InteropTools, work: Path, ed_certs: PemCertPair) -> list[str]:
    results: list[str] = []
    port = _free_port()
    srv = subprocess.Popen(
        [
            str(tools.http_server),
            "--tls",
            "--cert",
            str(ed_certs.leaf_pem),
            "--key",
            str(ed_certs.key_pem),
            "--port",
            str(port),
            "--metrics-port",
            "0",
            "--shards",
            "1",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    try:
        _wait_tcp_ready(port, srv, "group-b-go-py-http")
        go_dir = work / "go_interop"
        go_dir.mkdir(exist_ok=True)
        (go_dir / "go.mod").write_text("module carbyne_interop_go\n\ngo 1.24\n", encoding="utf-8")

        (go_dir / "main.go").write_text(
            """package main

import (
\t"bytes"
\t"crypto/tls"
\t"crypto/x509"
\t"fmt"
\t"io"
\t"net/http"
\t"os"
\t"sync"
)

func must(err error) {
\tif err != nil {
\t\tfmt.Fprintln(os.Stderr, err)
\t\tos.Exit(1)
\t}
}

func main() {
\taddr := os.Args[1]
\tcaPEM, err := os.ReadFile(os.Args[2])
\tmust(err)
\tpool := x509.NewCertPool()
\tif !pool.AppendCertsFromPEM(caPEM) {
\t\tmust(fmt.Errorf("failed to parse CA PEM"))
\t}
\ttr := &http.Transport{
\t\tForceAttemptHTTP2: true,
\t\tTLSClientConfig: &tls.Config{
\t\t\tMinVersion: tls.VersionTLS13,
\t\t\tRootCAs:    pool,
\t\t\tServerName: "localhost",
\t\t\tNextProtos: []string{"h2", "http/1.1"},
\t\t},
\t}
\tdefer tr.CloseIdleConnections()
\tcli := &http.Client{Transport: tr}

\tvar wg sync.WaitGroup
\terrCh := make(chan error, 4)
\turl := "https://" + addr + "/echo"
\tfor i := 0; i < 4; i++ {
\t\twg.Add(1)
\t\tgo func(idx int) {
\t\t\tdefer wg.Done()
\t\t\tpayload := bytes.Repeat([]byte(fmt.Sprintf("GO_H2_STREAM_%d_", idx)), 128)
\t\t\tresp, err := cli.Post(url, "application/octet-stream", bytes.NewReader(payload))
\t\t\tif err != nil {
\t\t\t\terrCh <- err
\t\t\t\treturn
\t\t\t}
\t\t\tbody, err := io.ReadAll(resp.Body)
\t\t\tresp.Body.Close()
\t\t\tif err != nil {
\t\t\t\terrCh <- err
\t\t\t\treturn
\t\t\t}
\t\t\tif resp.StatusCode != 200 || resp.Proto != "HTTP/2.0" || !bytes.Equal(body, payload) {
\t\t\t\terrCh <- fmt.Errorf("stream %d bad: %d %s", idx, resp.StatusCode, resp.Proto)
\t\t\t\treturn
\t\t\t}
\t\t\tif resp.TLS == nil || resp.TLS.CurveID != tls.X25519MLKEM768 {
\t\t\t\terrCh <- fmt.Errorf("expected PQ X25519MLKEM768, got %v", resp.TLS.CurveID)
\t\t\t\treturn
\t\t\t}
\t\t}(i)
\t}
\twg.Wait()
\tclose(errCh)
\tfor e := range errCh {
\t\tmust(e)
\t}
\tfmt.Println("GO_PQ_H2_CONCURRENT_OK")
}
""",
            encoding="utf-8",
        )

        go_res = subprocess.run(
            [tools.go, "run", ".", f"127.0.0.1:{port}", str(ed_certs.ca_pem)],
            cwd=go_dir,
            capture_output=True,
            text=True,
            check=False,
        )

        if go_res.returncode != 0 or "GO_PQ_H2_CONCURRENT_OK" not in go_res.stdout:
            raise ScriptError(f"Go concurrent H2 failed: {go_res.stdout} {go_res.stderr}")

        results.append(
            "Group B1: Go 1.27 4-stream HTTP/2 + X25519MLKEM768 -> "
            "carbyne_http_server (Ed25519 PEM)"
        )

        py_ctx = ssl.create_default_context(cafile=str(ed_certs.ca_pem))
        py_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        py_ctx.verify_flags |= ssl.VERIFY_X509_STRICT
        conn = http.client.HTTPSConnection("localhost", port, context=py_ctx, timeout=5)

        try:
            conn.request("GET", "/users/interop-42", headers={"Host": "localhost"})
            r = conn.getresponse()
            body = r.read()
            if r.status != http.HTTPStatus.OK or body != b'{"id":"interop-42"}':
                raise ScriptError(f"Python HTTPS /users failed: {r.status} {body!r}")
        finally:
            conn.close()

        results.append(
            "Group B2: Python 3.14 VERIFY_X509_STRICT -> carbyne_http_server (Ed25519 PEM)"
        )
    finally:
        _stop_proc(srv)

    return results


# =============================================================================
# Group C: Live RFC 6455 WebSocket (`ws://` & PQ `wss://`) — Node.js 24 & Python
# =============================================================================


def _ws_mask_frame(opcode: int, payload: bytes, *, fin: bool = True) -> bytes:
    b0 = (0x80 if fin else 0x00) | (opcode & 0x0F)
    mask = b"\x37\xfa\x21\x3d"
    length = len(payload)

    if length < WS_LEN_16:
        hdr = bytes([b0, 0x80 | length]) + mask
    elif length < WS_SMALL_LIMIT:
        hdr = bytes([b0, 0x80 | WS_LEN_16]) + struct.pack("!H", length) + mask
    else:
        hdr = bytes([b0, 0x80 | WS_LEN_64]) + struct.pack("!Q", length) + mask

    masked = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
    return hdr + masked


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ScriptError("unexpected EOF on stream")

        buf.extend(chunk)

    return bytes(buf)


def _ws_read_frame(sock: socket.socket) -> tuple[bool, int, bytes]:
    b0, b1 = _recv_exact(sock, 2)
    fin = bool(b0 & 0x80)
    opcode = b0 & 0x0F
    if b1 & 0x80:
        raise ScriptError("server sent masked WebSocket frame (RFC 6455 violation)")

    length = b1 & 0x7F
    if length == WS_LEN_16:
        (length,) = struct.unpack("!H", _recv_exact(sock, 2))
    elif length == WS_LEN_64:
        (length,) = struct.unpack("!Q", _recv_exact(sock, 8))

    return fin, opcode, _recv_exact(sock, length)


def _py_ws_upgrade(sock: socket.socket, port: int) -> None:
    key = base64.b64encode(os.urandom(16)).decode("ascii")
    expected_accept = base64.b64encode(
        hashlib.sha1(key.encode("ascii") + WS_GUID).digest()  # noqa: S324
    ).decode("ascii")

    req = (
        f"GET /ws HTTP/1.1\r\n"
        f"Host: localhost:{port}\r\n"
        f"Upgrade: websocket\r\n"
        f"Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        f"Sec-WebSocket-Version: 13\r\n\r\n"
    ).encode("ascii")

    sock.sendall(req)
    resp = b""
    while b"\r\n\r\n" not in resp:
        chunk = sock.recv(4096)
        if not chunk:
            raise ScriptError("WebSocket upgrade EOF")

        resp += chunk

    if b"101 Switching Protocols" not in resp or expected_accept.encode("ascii") not in resp:
        raise ScriptError(f"bad WebSocket 101 response: {resp!r}")


def _py_ws_exercise(port: int, ca_pem: Path | None) -> None:
    raw_sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    sock: socket.socket = raw_sock
    if ca_pem is not None:
        ctx = ssl.create_default_context(cafile=str(ca_pem))
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.verify_flags |= ssl.VERIFY_X509_STRICT
        sock = ctx.wrap_socket(raw_sock, server_hostname="localhost")

    try:
        _py_ws_upgrade(sock, port)

        # Fragmented 3-frame UTF-8 text message + interleaved Ping.
        sock.sendall(_ws_mask_frame(WS_OP_TEXT, b"frag-1:", fin=False))
        sock.sendall(_ws_mask_frame(WS_OP_PING, b"ping-body", fin=True))
        sock.sendall(_ws_mask_frame(WS_OP_CONT, "🦀-".encode(), fin=False))
        sock.sendall(_ws_mask_frame(WS_OP_CONT, b"frag-3", fin=True))

        seen_pong = False
        seen_text = False
        for _ in range(2):
            fin, op, data = _ws_read_frame(sock)
            if op == WS_OP_PONG and data == b"ping-body":
                seen_pong = True
            elif op == WS_OP_TEXT and fin and data == "frag-1:🦀-frag-3".encode():
                seen_text = True
            else:
                raise ScriptError(f"unexpected WS frame: fin={fin} op={op} data={data!r}")

        if not (seen_pong and seen_text):
            raise ScriptError("missing Pong or fragmented Text echo")

        bin_payload = bytes((i * 73) & 0xFF for i in range(4096))
        sock.sendall(_ws_mask_frame(WS_OP_BINARY, bin_payload, fin=True))
        fin, op, data = _ws_read_frame(sock)
        if not fin or op != WS_OP_BINARY or data != bin_payload:
            raise ScriptError(f"binary WS echo mismatch: op={op} len={len(data)}")

        sock.sendall(_ws_mask_frame(WS_OP_CLOSE, struct.pack("!H", 1000), fin=True))
        fin, op, data = _ws_read_frame(sock)
        if not fin or op != WS_OP_CLOSE or data[:2] != struct.pack("!H", 1000):
            raise ScriptError(f"bad WS close echo: op={op} data={data!r}")
    finally:
        sock.close()


def _ws_server_send_frame(opcode: int, payload: bytes) -> bytes:
    b0 = 0x80 | (opcode & 0x0F)
    length = len(payload)
    if length < WS_LEN_16:
        hdr = bytes([b0, length])
    elif length < WS_SMALL_LIMIT:
        hdr = bytes([b0, WS_LEN_16]) + struct.pack("!H", length)
    else:
        hdr = bytes([b0, WS_LEN_64]) + struct.pack("!Q", length)

    return hdr + payload


def _ws_server_read_client_frame(sock: socket.socket) -> tuple[bool, int, bytes]:
    b0, b1 = _recv_exact(sock, 2)
    fin = bool(b0 & 0x80)
    opcode = b0 & 0x0F
    if not (b1 & 0x80):
        raise ScriptError("client sent unmasked WebSocket frame")

    length = b1 & 0x7F
    if length == WS_LEN_16:
        (length,) = struct.unpack("!H", _recv_exact(sock, 2))
    elif length == WS_LEN_64:
        (length,) = struct.unpack("!Q", _recv_exact(sock, 8))

    mask = _recv_exact(sock, 4)
    masked = _recv_exact(sock, length)
    return fin, opcode, bytes(b ^ mask[i & 3] for i, b in enumerate(masked))


def _py_wss_handle_session(tls_conn: ssl.SSLSocket) -> None:
    tls_conn.settimeout(5.0)
    req = b""
    while b"\r\n\r\n" not in req:
        chunk = tls_conn.recv(4096)
        if not chunk:
            raise ScriptError("WSS client EOF before upgrade")

        req += chunk

    headers: dict[str, str] = {}
    for line in req.decode("ascii").split("\r\n")[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()

    ws_key = headers.get("sec-websocket-key", "")
    proto = headers.get("sec-websocket-protocol", "")
    if proto != "chat":
        raise ScriptError(f"expected subprotocol chat, got {proto!r}")

    accept = base64.b64encode(
        hashlib.sha1(ws_key.encode("ascii") + WS_GUID).digest()  # noqa: S324
    ).decode("ascii")

    resp = (
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Accept: {accept}\r\n"
        "Sec-WebSocket-Protocol: chat\r\n\r\n"
    ).encode("ascii")

    tls_conn.sendall(resp)
    while True:
        _fin, op, payload = _ws_server_read_client_frame(tls_conn)
        if op == WS_OP_PING:
            tls_conn.sendall(_ws_server_send_frame(WS_OP_PONG, payload))
        elif op in (WS_OP_TEXT, WS_OP_BINARY):
            tls_conn.sendall(_ws_server_send_frame(op, payload))
        elif op == WS_OP_CLOSE:
            tls_conn.sendall(_ws_server_send_frame(WS_OP_CLOSE, payload[:2]))
            break


def _py_wss_server_once(
    listen_sock: socket.socket, cert_pem: Path, key_pem: Path, err_box: list[str]
) -> None:
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(certfile=str(cert_pem), keyfile=str(key_pem))
        raw_conn, _ = listen_sock.accept()
        with raw_conn, ctx.wrap_socket(raw_conn, server_side=True) as tls_conn:
            _py_wss_handle_session(tls_conn)
    except (OSError, ScriptError, struct.error, UnicodeDecodeError) as exc:
        err_box.append(str(exc))
    finally:
        listen_sock.close()


def _group_c_websocket(tools: InteropTools, work: Path, ed_certs: PemCertPair) -> list[str]:
    results: list[str] = []
    ws_port = _free_port()
    wss_port = _free_port()
    wss_ca = work / "wss_ca.pem"

    ws_srv = subprocess.Popen(
        [
            str(tools.http_server),
            "--ws",
            "--port",
            str(ws_port),
            "--metrics-port",
            "0",
            "--shards",
            "1",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    wss_srv = subprocess.Popen(
        [
            str(tools.http_server),
            "--ws",
            "--tls",
            "--port",
            str(wss_port),
            "--ca-out",
            str(wss_ca),
            "--metrics-port",
            "0",
            "--shards",
            "1",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    try:
        _wait_tcp_ready(ws_port, ws_srv, "group-c-ws")
        _wait_file_ready(wss_ca, wss_srv, "group-c-wss")
        _wait_tcp_ready(wss_port, wss_srv, "group-c-wss")

        node_ws = work / "node_ws_check.mjs"
        node_ws.write_text(
            """
import assert from 'node:assert/strict';

async function checkWs(url) {
  await new Promise((resolve, reject) => {
    const ws = new WebSocket(url);
    ws.binaryType = 'arraybuffer';
    let step = 0;
    const bin = new Uint8Array(4096);
    for (let i = 0; i < bin.length; i++) bin[i] = (i * 37) & 0xff;

    ws.addEventListener('open', () => ws.send('hello-carbyne-ws-🦀'));
    ws.addEventListener('message', (ev) => {
      if (step === 0) {
        assert.equal(ev.data, 'hello-carbyne-ws-🦀');
        step = 1;
        ws.send(bin);
      } else if (step === 1) {
        const got = new Uint8Array(ev.data);
        assert.equal(got.length, bin.length);
        for (let i = 0; i < bin.length; i++) assert.equal(got[i], bin[i]);
        step = 2;
        ws.close(1000, 'done');
      }
    });
    ws.addEventListener('close', (ev) => {
      try {
        assert.equal(step, 2);
        assert.equal(ev.code, 1000);
        resolve();
      } catch (e) {
        reject(e);
      }
    });
    ws.addEventListener('error', (e) => reject(new Error(`ws error on ${url}: ${e.message ?? e}`)));
  });
}

await checkWs(`ws://127.0.0.1:${process.argv[2]}/ws`);
await checkWs(`wss://localhost:${process.argv[3]}/ws`);
console.log('NODE_WS_WSS_OK');
""",
            encoding="utf-8",
        )

        node_env = os.environ.copy()
        node_env["NODE_EXTRA_CA_CERTS"] = str(wss_ca)
        res = run_cmd(
            [tools.node, str(node_ws), str(ws_port), str(wss_port)],
            env=node_env,
        )

        if "NODE_WS_WSS_OK" not in res.stdout:
            raise ScriptError(f"Node WebSocket check failed: {res.stdout} {res.stderr}")

        results.append(
            "Group C1: Node.js 24 WebSocket -> carbyne_http_server --ws (ws:// + PQ wss://)"
        )

        _py_ws_exercise(ws_port, None)
        _py_ws_exercise(wss_port, wss_ca)
        results.append(
            "Group C2: Python RFC 6455 -> carbyne_http_server --ws (fragmented UTF-8 + Ping/Pong)"
        )

        # Client-side WsStream interop (ws:// vs carbyne_http_server & wss:// vs Python SSL)
        r_ws_cli = run_cmd([str(tools.http_interop), "--mode", "ws", "--port", str(ws_port)])
        if "HTTP_INTEROP_OK mode=ws" not in r_ws_cli.stdout:
            raise ScriptError(f"WsStream ws:// client failed: {r_ws_cli.stdout}")

        py_wss_ln = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        py_wss_ln.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        py_wss_ln.bind(("127.0.0.1", 0))
        py_wss_ln.listen(4)
        py_wss_ln.settimeout(5.0)
        py_wss_port = int(py_wss_ln.getsockname()[1])
        wss_errs: list[str] = []

        t_wss = threading.Thread(
            target=_py_wss_server_once,
            args=(py_wss_ln, ed_certs.leaf_pem, ed_certs.key_pem, wss_errs),
            daemon=True,
        )

        t_wss.start()
        r_wss_cli = run_cmd(
            [
                str(tools.http_interop),
                "--mode",
                "ws",
                "--port",
                str(py_wss_port),
                "--ca",
                str(ed_certs.ca_pem),
                "--subproto",
                "chat",
            ]
        )

        t_wss.join(timeout=3.0)
        if wss_errs or "HTTP_INTEROP_OK mode=ws" not in r_wss_cli.stdout:
            raise ScriptError(f"WsStream wss:// client failed: {wss_errs} {r_wss_cli.stdout}")

        results.append(
            "Group C3: carbyne-http WsStream client -> Python TLS 1.3 & carbyne "
            "(subprotocol + Ping/Pong + 20 KiB streaming)"
        )
    finally:
        _stop_proc(ws_srv)
        _stop_proc(wss_srv)

    return results


# =============================================================================
# Group D: Live DNS (`carbyne-dns`) vs `dig 9.20` & Python UDP+TCP DNS Oracle
# =============================================================================


def _parse_dns_qname(pkt: bytes, off: int) -> tuple[str, int]:
    labels: list[str] = []
    while off < len(pkt):
        ln = pkt[off]
        off += 1
        if ln == 0:
            break

        labels.append(pkt[off : off + ln].decode("ascii"))
        off += ln

    return ".".join(labels).lower(), off


def _build_py_dns_reply(query: bytes, *, is_tcp: bool) -> bytes:
    txid, flags = struct.unpack("!HH", query[:4])
    qname, end_q = _parse_dns_qname(query, 12)
    qtype, qclass = struct.unpack("!HH", query[end_q : end_q + 4])
    question = query[12 : end_q + 4]
    rd = flags & 0x0100

    if qname == "trunc.carbyne.test" and not is_tcp:
        hdr = struct.pack("!HHHHHH", txid, 0x8400 | 0x0200 | rd, 1, 0, 0, 0)
        return hdr + question

    ttl = 120
    rr_type = DNS_TYPE_A
    if qname == "py.carbyne.test" and qtype == DNS_TYPE_A and qclass == 1:
        ips = [b"\xcb\x00\x71\x07"]
    elif qname == "py.carbyne.test" and qtype == DNS_TYPE_AAAA and qclass == 1:
        rr_type = DNS_TYPE_AAAA
        ips = [socket.inet_pton(socket.AF_INET6, "2001:db8::7")]
    elif qname == "nocache.carbyne.test" and qtype == DNS_TYPE_A and qclass == 1:
        ttl = 0
        ips = [b"\xcb\x00\x71\x63"]
    elif qname == "trunc.carbyne.test" and qtype == DNS_TYPE_A and qclass == 1:
        ips = [b"\xcb\x00\x71\x58", b"\xcb\x00\x71\x59"]
    else:
        hdr = struct.pack("!HHHHHH", txid, 0x8403 | rd, 1, 0, 0, 0)
        return hdr + question

    answers = b"".join(struct.pack("!HHHIH", 0xC00C, rr_type, 1, ttl, len(ip)) + ip for ip in ips)
    hdr = struct.pack("!HHHHHH", txid, 0x8400 | rd, 1, len(ips), 0, 0)
    return hdr + question + answers


def _bind_matching_udp_tcp() -> tuple[socket.socket, socket.socket, int]:
    for _ in range(16):
        udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tcp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        udp_sock.bind(("127.0.0.1", 0))
        port = int(udp_sock.getsockname()[1])

        try:
            tcp_sock.bind(("127.0.0.1", port))
            tcp_sock.listen(16)
        except OSError:
            udp_sock.close()
            tcp_sock.close()
        else:
            return udp_sock, tcp_sock, port

    raise ScriptError("failed to bind matching UDP+TCP port for Python DNS oracle")


def _dns_udp_worker(udp_sock: socket.socket, stop: threading.Event) -> None:
    with contextlib.closing(udp_sock):
        while not stop.is_set():
            try:
                pkt, peer = udp_sock.recvfrom(4096)
            except TimeoutError:
                continue
            except OSError:
                break

            with contextlib.suppress(OSError, ScriptError, struct.error, UnicodeDecodeError):
                udp_sock.sendto(_build_py_dns_reply(pkt, is_tcp=False), peer)


def _dns_tcp_worker(tcp_sock: socket.socket, stop: threading.Event) -> None:
    with contextlib.closing(tcp_sock):
        while not stop.is_set():
            try:
                conn, _ = tcp_sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break

            with (
                conn,
                contextlib.suppress(OSError, ScriptError, struct.error, UnicodeDecodeError),
            ):
                conn.settimeout(2.0)
                (ln,) = struct.unpack("!H", _recv_exact(conn, 2))
                pkt = _recv_exact(conn, ln)
                reply = _build_py_dns_reply(pkt, is_tcp=True)
                conn.sendall(struct.pack("!H", len(reply)) + reply)


def _start_py_dns_oracle() -> tuple[int, threading.Event, list[threading.Thread]]:
    udp_sock, tcp_sock, port = _bind_matching_udp_tcp()
    udp_sock.settimeout(0.1)
    tcp_sock.settimeout(0.1)
    stop = threading.Event()

    threads = [
        threading.Thread(target=_dns_udp_worker, args=(udp_sock, stop), daemon=True),
        threading.Thread(target=_dns_tcp_worker, args=(tcp_sock, stop), daemon=True),
    ]

    for t in threads:
        t.start()

    return port, stop, threads


def _check_dns_resolver_vs_py_oracle(tools: InteropTools) -> str:
    oracle_port, stop_evt, threads = _start_py_dns_oracle()
    try:
        ns = f"127.0.0.1:{oracle_port}"
        q1 = run_cmd([str(tools.dns_interop), "--query", "py.carbyne.test", "--ns", ns])
        if "ips=203.0.113.7" not in q1.stdout or "cache_hits=1" not in q1.stdout:
            raise ScriptError(f"carbyne-dns UDP query mismatch: {q1.stdout!r}")

        q2 = run_cmd([str(tools.dns_interop), "--query", "trunc.carbyne.test", "--ns", ns])
        if (
            "ips=203.0.113.88,203.0.113.89" not in q2.stdout
            or "tcp_fallbacks=1" not in q2.stdout
            or "cache_hits=1" not in q2.stdout
        ):
            raise ScriptError(f"carbyne-dns TC=1 TCP fallback mismatch: {q2.stdout!r}")

        q_aaaa = run_cmd(
            [str(tools.dns_interop), "--query", "py.carbyne.test", "--ns", ns, "--aaaa"]
        )

        if "ips=2001:db8::7" not in q_aaaa.stdout or "cache_hits=1" not in q_aaaa.stdout:
            raise ScriptError(f"carbyne-dns AAAA query mismatch: {q_aaaa.stdout!r}")

        q_ttl0 = run_cmd([str(tools.dns_interop), "--query", "nocache.carbyne.test", "--ns", ns])
        if (
            "ips=203.0.113.99" not in q_ttl0.stdout
            or "udp=2" not in q_ttl0.stdout
            or "cache_hits=0" not in q_ttl0.stdout
        ):
            raise ScriptError(f"carbyne-dns TTL=0 no-cache mismatch: {q_ttl0.stdout!r}")
    finally:
        stop_evt.set()
        for t in threads:
            t.join(timeout=2.0)

    return (
        "Group D2: carbyne-dns DnsResolver -> Python UDP+TCP oracle "
        "(A/AAAA + TTL=0 no-cache + TC=1 TCP + LRU cache)"
    )


def _group_d_dns(tools: InteropTools) -> list[str]:
    results: list[str] = []

    dns_srv = subprocess.Popen(
        [str(tools.dns_interop), "--serve", "--port", "0"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    try:
        listen_addr = _read_listen_addr(dns_srv, "dns_interop --serve")
        port = listen_addr.split(":", 1)[1]

        def run_dig(name: str, qtype: str) -> list[str]:
            r = run_cmd(
                [
                    tools.dig,
                    "+time=2",
                    "+tries=1",
                    "+short",
                    "@127.0.0.1",
                    "-p",
                    port,
                    name,
                    qtype,
                ],
            )

            return [ln.strip() for ln in r.stdout.splitlines() if ln.strip()]

        if run_dig("api.carbyne.test", "A") != ["198.51.100.42"]:
            raise ScriptError("dig A mismatch")

        if run_dig("api.carbyne.test", "AAAA") != ["2001:db8::42"]:
            raise ScriptError("dig AAAA mismatch")

        cname_out = run_dig("alias.carbyne.test", "A")
        if "api.carbyne.test." not in cname_out or "198.51.100.42" not in cname_out:
            raise ScriptError(f"dig CNAME mismatch: {cname_out!r}")

        big_out = sorted(run_dig("big.carbyne.test", "A"))
        expected_big = [f"198.51.100.{i}" for i in range(1, 7)]
        if big_out != expected_big:
            raise ScriptError(f"dig TC=1 TCP fallback mismatch: {big_out!r} != {expected_big!r}")

        results.append(
            "Group D1: dig 9.20 -> carbyne-dns StaticDnsZone (UDP A/AAAA/CNAME + TC=1 TCP fallback)"
        )
    finally:
        _stop_proc(dns_srv)

    results.append(_check_dns_resolver_vs_py_oracle(tools))

    # Group D3: ResolverConfig::system() (`DNSServiceGetAddrInfo` / `/etc/hosts`).
    q_sys_a = run_cmd([str(tools.dns_interop), "--query", "localhost", "--system"])
    if "ips=127.0.0.1" not in q_sys_a.stdout:
        raise ScriptError(f"dns_interop --system A localhost mismatch: {q_sys_a.stdout!r}")
    results.append("Group D3: dns_interop --system (ResolverConfig::system() localhost A)")
    return results


def main() -> int:
    t_start = time.monotonic()
    tls_interop, http_server, http_interop, dns_interop = _build_binaries()
    tools = InteropTools(
        openssl=require_tool("openssl"),
        go=require_tool("go"),
        node=require_tool("node"),
        curl=require_tool("curl"),
        dig=require_tool("dig"),
        tls_interop=tls_interop,
        http_server=http_server,
        http_interop=http_interop,
        dns_interop=dns_interop,
    )

    with tempfile.TemporaryDirectory(prefix="carbyne-interop-") as tmp:
        work = Path(tmp)
        ed_certs = _mint_openssl_pem_pair(tools.openssl, work, "ed25519", "ED25519")

        print(
            "[Interop] Running 4 parallel groups "
            "(Node.js 24, Go 1.27, Python 3.14, OpenSSL, curl, dig)"
        )

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            futs = [
                pool.submit(_group_a_node_and_curl, tools, work, ed_certs),
                pool.submit(_group_b_go_and_python, tools, work, ed_certs),
                pool.submit(_group_c_websocket, tools, work, ed_certs),
                pool.submit(_group_d_dns, tools),
            ]

            all_lines: list[str] = []
            for fut in futs:
                all_lines.extend(fut.result())

    for line in all_lines:
        print(f"  PASS: {line}")

    elapsed = time.monotonic() - t_start
    print(f"verify_interop ok ({len(all_lines)} live multi-tool checks passed in {elapsed:.2f}s)")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ScriptError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
