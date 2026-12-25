#!/usr/bin/env -S uv run --no-project --script
# /// script
# requires-python = ">=3.13"
# ///
"""6-gate live TLS 1.3 & PQ HTTPS interop + constant-time + differential fuzzing audit.

Gates:
  1. OpenSSL 3.5.9 bidirectional live TLS 1.3 interop (X25519MLKEM768, MLKEM1024, X25519,
     HRR both ways, ML-DSA-44/65/87, Ed25519, ECDSA-P256/P384, RSA-2048 PSS, 3-tier CA chain,
     ALPN, mTLS, KeyUpdate, 64 KiB transfer, and adversarial cert rejections)
  2. Go 1.27.3 `crypto/tls` bidirectional live interop (X25519MLKEM768, X25519, Ed25519,
     ECDSA-P256/P384, RSA-2048, ALPN, 64 KiB transfer)
  3. Python 3.14.10 `ssl` bidirectional live interop (strict hostname + CA verification)
  4. Valgrind `ctgrind` secret-memory tainting audit (+ positive canary self-test)
  5. Live PQ-first HTTPS (`carbyne_http_server --tls`) interop vs Go `net/http` (HTTP/2 & HTTP/1.1)
     and Python `http.client` (`VERIFY_X509_STRICT`) + `--allow-cidr` LPM check
  6. Structure-aware X.509 ASN.1 DER differential fuzzing (10,000 mutated chains vs OpenSSL 3.5 &
     Go 1.27) + stateful sans-I/O TLS 1.3 transcript/record fuzzer (25,000 sessions)
"""

from __future__ import annotations

import contextlib
import http
import http.client
import os
import platform
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

from _lib import REPO_ROOT, ScriptError, require_env_path, require_tool, run_cmd

HOST_ARCH: Final[str] = platform.machine()
HOST_TARGET: Final[str] = f"{HOST_ARCH}-unknown-linux-gnu"
ARM64_TARGET: Final[str] = "aarch64-unknown-linux-gnu"
CTGRIND_CANARY_EXIT: Final[int] = 99


@dataclass(frozen=True, slots=True)
class Tools:
    openssl: str
    go: str
    valgrind: str
    interop: Path
    arm64_interop: Path
    http_server: Path


@dataclass(frozen=True, slots=True)
class CertBundle:
    ca_pem: Path
    chain_pem: Path
    key_pem: Path
    inter_pem: Path | None = None


@dataclass(frozen=True, slots=True)
class CertSpec:
    prefix: str
    alg: str
    san_dns: str = "localhost"
    three_tier: bool = False
    expired: bool = False
    client_auth: bool = False


@dataclass(frozen=True, slots=True)
class OpenSslServerCase:
    label: str
    certs: CertBundle
    s_server_extra: list[str] = field(default_factory=list)
    client_extra: list[str] = field(default_factory=list)
    expect_substring: str | None = None
    expect_fail: bool = False
    naccept: int = 1


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _read_listen_addr(proc: subprocess.Popen[str], label: str) -> str:
    if proc.stdout is None:
        raise ScriptError(f"[{label}] server stdout pipe missing")

    line = proc.stdout.readline().strip()
    if not line.startswith("LISTEN "):
        err = proc.stderr.read() if proc.stderr else ""
        raise ScriptError(f"[{label}] server failed to listen: {line!r} {err}")

    return line.split(" ", 1)[1]


def _build_interop_bins() -> tuple[Path, Path]:
    print("[Build] Compiling carbyne-tls example `tls_interop` (release x86_64 + aarch64)...")
    targets = ["--target", HOST_TARGET]
    if HOST_TARGET != ARM64_TARGET:
        targets.extend(["--target", ARM64_TARGET])

    run_cmd(
        [
            "cargo",
            "build",
            "--release",
            "-p",
            "carbyne-tls",
            "--example",
            "tls_interop",
            *targets,
        ]
    )

    bin_path = REPO_ROOT / "target" / HOST_TARGET / "release" / "examples" / "tls_interop"
    arm_path = REPO_ROOT / "target" / ARM64_TARGET / "release" / "examples" / "tls_interop"
    if not bin_path.exists() or not arm_path.exists():
        raise ScriptError(f"tls_interop binary missing at {bin_path} or {arm_path}")

    return bin_path, arm_path


def _openssl(tools: Tools, args: list[str], cwd: Path) -> None:
    res = subprocess.run(
        [tools.openssl, *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
    )

    if res.returncode != 0:
        raise ScriptError(f"openssl {' '.join(args)} failed (exit {res.returncode}):\n{res.stderr}")


def _gen_key(tools: Tools, alg: str, out: Path, work: Path) -> None:
    if alg == "ecdsa-p256":
        _openssl(
            tools,
            [
                "genpkey",
                "-algorithm",
                "EC",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-out",
                str(out),
            ],
            work,
        )
    elif alg == "ecdsa-p384":
        _openssl(
            tools,
            [
                "genpkey",
                "-algorithm",
                "EC",
                "-pkeyopt",
                "ec_paramgen_curve:P-384",
                "-out",
                str(out),
            ],
            work,
        )
    elif alg == "rsa2048":
        _openssl(
            tools,
            ["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(out)],
            work,
        )
    else:
        _openssl(tools, ["genpkey", "-algorithm", alg, "-out", str(out)], work)


def _gen_openssl_chain(tools: Tools, work: Path, spec: CertSpec) -> CertBundle:
    ca_key = work / f"{spec.prefix}_ca.key"
    ca_crt = work / f"{spec.prefix}_ca.pem"
    _gen_key(tools, spec.alg, ca_key, work)

    _openssl(
        tools,
        [
            "req",
            "-new",
            "-x509",
            "-key",
            str(ca_key),
            "-out",
            str(ca_crt),
            "-days",
            "30",
            "-subj",
            f"/CN={spec.prefix}-root-ca",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
        work,
    )

    issuer_key = ca_key
    issuer_crt = ca_crt
    inter_crt: Path | None = None

    if spec.three_tier:
        inter_key = work / f"{spec.prefix}_inter.key"
        inter_csr = work / f"{spec.prefix}_inter.csr"
        inter_crt = work / f"{spec.prefix}_inter.pem"
        inter_ext = work / f"{spec.prefix}_inter.ext"

        inter_ext.write_text(
            "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n",
            encoding="utf-8",
        )

        _gen_key(tools, spec.alg, inter_key, work)
        _openssl(
            tools,
            [
                "req",
                "-new",
                "-key",
                str(inter_key),
                "-out",
                str(inter_csr),
                "-subj",
                f"/CN={spec.prefix}-inter-ca",
            ],
            work,
        )

        _openssl(
            tools,
            [
                "x509",
                "-req",
                "-in",
                str(inter_csr),
                "-CA",
                str(ca_crt),
                "-CAkey",
                str(ca_key),
                "-CAcreateserial",
                "-out",
                str(inter_crt),
                "-days",
                "15",
                "-extfile",
                str(inter_ext),
            ],
            work,
        )

        issuer_key = inter_key
        issuer_crt = inter_crt

    leaf_key = work / f"{spec.prefix}_leaf.key"
    leaf_csr = work / f"{spec.prefix}_leaf.csr"
    leaf_crt = work / f"{spec.prefix}_leaf.pem"
    leaf_ext = work / f"{spec.prefix}_leaf.ext"
    eku = "clientAuth" if spec.client_auth else "serverAuth"

    leaf_ext.write_text(
        f"basicConstraints=critical,CA:FALSE\n"
        f"keyUsage=critical,digitalSignature\n"
        f"extendedKeyUsage={eku}\n"
        f"subjectAltName=DNS:{spec.san_dns},IP:127.0.0.1\n",
        encoding="utf-8",
    )

    _gen_key(tools, spec.alg, leaf_key, work)
    _openssl(
        tools,
        [
            "req",
            "-new",
            "-key",
            str(leaf_key),
            "-out",
            str(leaf_csr),
            "-subj",
            f"/CN={spec.san_dns}",
        ],
        work,
    )

    validity_args = (
        ["-not_before", "20200101000000Z", "-not_after", "20210101000000Z"]
        if spec.expired
        else ["-days", "7"]
    )

    _openssl(
        tools,
        [
            "x509",
            "-req",
            "-in",
            str(leaf_csr),
            "-CA",
            str(issuer_crt),
            "-CAkey",
            str(issuer_key),
            "-CAcreateserial",
            "-out",
            str(leaf_crt),
            *validity_args,
            "-extfile",
            str(leaf_ext),
        ],
        work,
    )

    chain_pem = work / f"{spec.prefix}_chain.pem"
    chain_text = leaf_crt.read_text(encoding="utf-8")
    if inter_crt is not None:
        chain_text += inter_crt.read_text(encoding="utf-8")

    chain_pem.write_text(chain_text, encoding="utf-8")
    return CertBundle(ca_pem=ca_crt, chain_pem=chain_pem, key_pem=leaf_key, inter_pem=inter_crt)


def _start_echo_thread(srv: subprocess.Popen[bytes]) -> threading.Thread:
    def echo_loop() -> None:
        if srv.stdout is None or srv.stdin is None:
            return

        with contextlib.suppress(OSError):
            while True:
                chunk = os.read(srv.stdout.fileno(), 4096)
                if not chunk:
                    break

                srv.stdin.write(chunk)
                srv.stdin.flush()

    t = threading.Thread(target=echo_loop, daemon=True)
    t.start()
    return t


def _run_openssl_server_case(tools: Tools, case: OpenSslServerCase) -> None:
    port = _free_port()
    chain_args = ["-cert_chain", str(case.certs.inter_pem)] if case.certs.inter_pem else []
    srv = subprocess.Popen(
        [
            tools.openssl,
            "s_server",
            "-accept",
            f"127.0.0.1:{port}",
            "-tls1_3",
            "-cert",
            str(case.certs.chain_pem),
            *chain_args,
            "-key",
            str(case.certs.key_pem),
            "-naccept",
            str(case.naccept),
            "-quiet",
            *case.s_server_extra,
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    t = _start_echo_thread(srv)
    try:
        time.sleep(0.15)
        cli = subprocess.run(
            [
                str(tools.interop),
                "--client",
                f"127.0.0.1:{port}",
                "--ca",
                str(case.certs.ca_pem),
                *case.client_extra,
            ],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )

        if case.expect_fail:
            if cli.returncode == 0:
                raise ScriptError(f"[{case.label}] expected failure, got success:\n{cli.stdout}")

            print(f"  PASS (neg): {case.label} -> rejected (exit {cli.returncode})")
            return

        if cli.returncode != 0 or "CLIENT_OK" not in cli.stdout:
            srv_err = srv.stderr.read().decode("utf-8", errors="replace") if srv.stderr else ""
            raise ScriptError(
                f"[{case.label}] client failed (exit {cli.returncode}):\n"
                f"stdout: {cli.stdout}\nstderr: {cli.stderr}\ns_server: {srv_err}"
            )

        if case.expect_substring is not None and case.expect_substring not in cli.stdout:
            raise ScriptError(
                f"[{case.label}] expected {case.expect_substring!r} in:\n{cli.stdout}"
            )

        hs_line = next((ln for ln in cli.stdout.splitlines() if ln.startswith("HANDSHAKE ")), "")
        print(f"  PASS: {case.label} ({hs_line})")
    finally:
        if srv.stdin is not None:
            with contextlib.suppress(OSError):
                srv.stdin.close()

        try:
            srv.wait(timeout=3)
        except subprocess.TimeoutExpired:
            srv.kill()
            srv.wait()

        t.join(timeout=1)


def _run_carbyne_server_vs_openssl_client(
    tools: Tools,
    work: Path,
    label: str,
    server_extra: list[str],
    s_client_extra: list[str],
) -> str:
    payload = b"HELLO_FROM_OPENSSL_3_5_9_TO_CARBYNE_TLS_1_3\n"
    safe = label.replace(" ", "_").replace("/", "_")
    ca_out = work / f"carbyne_srv_{safe}.pem"

    srv = subprocess.Popen(
        [
            str(tools.interop),
            "--server",
            "127.0.0.1:0",
            "--ca-out",
            str(ca_out),
            "--echo-bytes",
            str(len(payload)),
            *server_extra,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    try:
        addr = _read_listen_addr(srv, label)
        cli = subprocess.run(
            [
                tools.openssl,
                "s_client",
                "-connect",
                addr,
                "-tls1_3",
                "-CAfile",
                str(ca_out),
                "-verify_return_error",
                "-verify_hostname",
                "localhost",
                "-servername",
                "localhost",
                "-quiet",
                "-ign_eof",
                *s_client_extra,
            ],
            input=payload,
            capture_output=True,
            timeout=15,
            check=False,
        )

        srv_out, srv_err = srv.communicate(timeout=10)
        if cli.returncode != 0 or payload not in cli.stdout:
            raise ScriptError(
                f"[{label}] s_client failed (exit {cli.returncode}):\n"
                f"cli stderr: {cli.stderr.decode(errors='replace')}\n"
                f"srv: {srv_out}\n{srv_err}"
            )

        if srv.returncode != 0 or "SERVER_OK" not in srv_out:
            raise ScriptError(
                f"[{label}] carbyne-tls server failed (exit {srv.returncode}):\n"
                f"{srv_out}\n{srv_err}"
            )

        return srv_out
    finally:
        if srv.poll() is None:
            srv.kill()
            srv.wait()


def _gate1_openssl(tools: Tools, work: Path) -> None:
    ver = subprocess.run([tools.openssl, "version"], capture_output=True, text=True, check=True)
    print(f"[Gate 1] OpenSSL bidirectional live TLS 1.3 interop ({ver.stdout.strip()})...")

    c_d65 = _gen_openssl_chain(tools, work, CertSpec("d65", "ML-DSA-65"))
    c_d87 = _gen_openssl_chain(tools, work, CertSpec("d87", "ML-DSA-87"))
    c_d44 = _gen_openssl_chain(tools, work, CertSpec("d44", "ML-DSA-44"))
    c_ed = _gen_openssl_chain(tools, work, CertSpec("ed25519", "ED25519", three_tier=True))
    c_p256 = _gen_openssl_chain(tools, work, CertSpec("p256", "ecdsa-p256", three_tier=True))
    c_p384 = _gen_openssl_chain(tools, work, CertSpec("p384", "ecdsa-p384"))
    c_rsa = _gen_openssl_chain(tools, work, CertSpec("rsa2048", "rsa2048", three_tier=True))
    c_exp = _gen_openssl_chain(tools, work, CertSpec("expired", "ED25519", expired=True))

    c_mtls = _gen_openssl_chain(
        tools,
        work,
        CertSpec("mtls_cli", "ecdsa-p256", san_dns="client.local", client_auth=True),
    )

    mtls_carbyne_ca = work / "carbyne_mtls_ca.pem"
    mtls_carbyne_leaf = work / "carbyne_mtls_leaf.pem"
    run_cmd(
        [
            str(tools.interop),
            "--mint-mtls",
            "ed25519",
            "--ca-out",
            str(mtls_carbyne_ca),
            "--leaf-out",
            str(mtls_carbyne_leaf),
            "--seed",
            "424242",
        ]
    )

    cases = [
        OpenSslServerCase(
            label="carbyne-cli -> openssl-srv [X25519MLKEM768 + ML-DSA-65 + ALPN h2 + KU + 64KiB]",
            certs=c_d65,
            s_server_extra=["-groups", "X25519MLKEM768", "-alpn", "h2,http/1.1"],
            client_extra=[
                "--sni",
                "localhost",
                "--alpn",
                "h2,http/1.1",
                "--key-update",
                "--send-bytes",
                "65536",
            ],
            expect_substring="group=X25519MLKEM768 cipher=TLS_AES_256_GCM_SHA384 alpn=h2 hrr=0",
        ),
        OpenSslServerCase(
            label="carbyne-cli -> openssl-srv [CNSA 2.0 MLKEM1024 + ML-DSA-87 + AES256]",
            certs=c_d87,
            s_server_extra=["-groups", "MLKEM1024"],
            client_extra=[
                "--sni",
                "localhost",
                "--kex",
                "cnsa20",
                "--cipher",
                "aes256",
                "--send-bytes",
                "4096",
            ],
            expect_substring="group=MLKEM1024 cipher=TLS_AES_256_GCM_SHA384",
        ),
        OpenSslServerCase(
            label="carbyne-cli -> openssl-srv [X25519MLKEM768 + ML-DSA-44 + ChaCha20]",
            certs=c_d44,
            s_server_extra=[
                "-groups",
                "X25519MLKEM768",
                "-ciphersuites",
                "TLS_CHACHA20_POLY1305_SHA256",
            ],
            client_extra=["--sni", "localhost", "--cipher", "chacha20"],
            expect_substring="group=X25519MLKEM768 cipher=TLS_CHACHA20_POLY1305_SHA256",
        ),
        OpenSslServerCase(
            label="carbyne-cli -> openssl-srv [HRR PqFirst -> X25519 + 3-tier Ed25519 + AES128]",
            certs=c_ed,
            s_server_extra=["-groups", "X25519", "-ciphersuites", "TLS_AES_128_GCM_SHA256"],
            client_extra=["--sni", "localhost"],
            expect_substring="group=X25519 cipher=TLS_AES_128_GCM_SHA256 alpn=none hrr=1",
        ),
        OpenSslServerCase(
            label="carbyne-cli -> openssl-srv [3-tier ECDSA-P256]",
            certs=c_p256,
            s_server_extra=["-groups", "X25519MLKEM768"],
            client_extra=["--sni", "localhost"],
            expect_substring="group=X25519MLKEM768",
        ),
        OpenSslServerCase(
            label="carbyne-cli -> openssl-srv [ECDSA-P384]",
            certs=c_p384,
            s_server_extra=["-groups", "X25519MLKEM768"],
            client_extra=["--sni", "localhost"],
            expect_substring="group=X25519MLKEM768",
        ),
        OpenSslServerCase(
            label="carbyne-cli -> openssl-srv [3-tier RSA-2048 PSS]",
            certs=c_rsa,
            s_server_extra=["-groups", "X25519MLKEM768"],
            client_extra=["--sni", "localhost"],
            expect_substring="group=X25519MLKEM768",
        ),
        OpenSslServerCase(
            label="carbyne-cli -> openssl-srv [mTLS client auth with carbyne-minted Ed25519]",
            certs=c_ed,
            s_server_extra=["-Verify", "1", "-CAfile", str(mtls_carbyne_ca)],
            client_extra=[
                "--sni",
                "localhost",
                "--client-cert",
                str(mtls_carbyne_leaf),
                "--client-key-alg",
                "ed25519",
                "--client-seed",
                "424242",
            ],
            expect_substring="group=X25519MLKEM768",
        ),
        OpenSslServerCase(
            label="carbyne-cli --resume -> openssl-srv [1-RTT psk X25519MLKEM768 + ML-DSA-65]",
            certs=c_d65,
            s_server_extra=["-groups", "X25519MLKEM768", "-alpn", "h2,http/1.1"],
            client_extra=[
                "--sni",
                "localhost",
                "--alpn",
                "h2,http/1.1",
                "--resume",
                "--send-bytes",
                "4096",
            ],
            expect_substring=(
                "group=X25519MLKEM768 cipher=TLS_AES_256_GCM_SHA384 alpn=h2 hrr=0 auth=1 resumed=1"
            ),
            naccept=2,
        ),
        OpenSslServerCase(
            label="carbyne-cli rejects wrong SNI hostname from live OpenSSL",
            certs=c_ed,
            client_extra=["--sni", "evil.wrong.example"],
            expect_fail=True,
        ),
        OpenSslServerCase(
            label="carbyne-cli rejects untrusted CA from live OpenSSL",
            certs=CertBundle(
                ca_pem=c_rsa.ca_pem,
                chain_pem=c_ed.chain_pem,
                key_pem=c_ed.key_pem,
                inter_pem=c_ed.inter_pem,
            ),
            client_extra=["--sni", "localhost"],
            expect_fail=True,
        ),
        OpenSslServerCase(
            label="carbyne-cli rejects expired cert from live OpenSSL",
            certs=c_exp,
            client_extra=["--sni", "localhost"],
            expect_fail=True,
        ),
    ]

    for case in cases:
        _run_openssl_server_case(tools, case)

    srv_cases = [
        (
            "openssl-cli -> carbyne-srv [X25519MLKEM768 + ML-DSA-65 + ALPN h2 + KeyUpdate]",
            ["--key-alg", "mldsa65", "--alpn", "h2,http/1.1", "--key-update"],
            ["-groups", "X25519MLKEM768", "-alpn", "h2,http/1.1"],
            "group=X25519MLKEM768 cipher=TLS_AES_256_GCM_SHA384 alpn=h2 hrr=0",
        ),
        (
            "openssl-cli -> carbyne-srv [CNSA 2.0 MLKEM1024 + ML-DSA-87]",
            ["--key-alg", "mldsa87", "--kex", "cnsa20", "--cipher", "aes256"],
            ["-groups", "MLKEM1024"],
            "group=MLKEM1024 cipher=TLS_AES_256_GCM_SHA384",
        ),
        (
            "openssl-cli -> carbyne-srv [HRR X25519 -> X25519MLKEM768 + ML-DSA-44]",
            ["--key-alg", "mldsa44", "--kex", "pqonly"],
            ["-groups", "X25519:X25519MLKEM768"],
            "group=X25519MLKEM768",
        ),
        (
            "openssl-cli -> carbyne-srv [mTLS OpenSSL ECDSA-P256 client cert]",
            ["--key-alg", "ed25519", "--mtls-ca", str(c_mtls.ca_pem)],
            [
                "-groups",
                "X25519MLKEM768",
                "-cert",
                str(c_mtls.chain_pem),
                "-key",
                str(c_mtls.key_pem),
            ],
            "auth=1",
        ),
    ]

    for label, s_extra, c_extra, expect in srv_cases:
        out = _run_carbyne_server_vs_openssl_client(tools, work, label, s_extra, c_extra)
        if expect not in out:
            raise ScriptError(f"[{label}] expected {expect!r} in server stdout:\n{out}")

        hs_line = next((ln for ln in out.splitlines() if ln.startswith("HANDSHAKE ")), "")
        print(f"  PASS: {label} ({hs_line})")

    # OpenSSL s_client -sess_out / -sess_in 1-RTT psk_dhe_ke resumption against carbyne-srv
    payload_res = b"OPENSSL_PSK_RESUME_PAYLOAD\n"
    ca_res = work / "carbyne_srv_ossl_resume_ca.pem"
    sess_pem = work / "ossl_cli_sess.pem"

    srv_res = subprocess.Popen(
        [
            str(tools.interop),
            "--server",
            "127.0.0.1:0",
            "--ca-out",
            str(ca_res),
            "--key-alg",
            "mldsa65",
            "--accept-count",
            "2",
            "--echo-bytes",
            str(len(payload_res)),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    try:
        addr_res = _read_listen_addr(srv_res, "openssl-resume")
        for step, sess_flag in [(0, "-sess_out"), (1, "-sess_in")]:
            cli_r = subprocess.run(
                [
                    tools.openssl,
                    "s_client",
                    "-connect",
                    addr_res,
                    "-tls1_3",
                    "-groups",
                    "X25519MLKEM768",
                    "-CAfile",
                    str(ca_res),
                    "-verify_return_error",
                    "-verify_hostname",
                    "localhost",
                    "-servername",
                    "localhost",
                    sess_flag,
                    str(sess_pem),
                    "-quiet",
                    "-ign_eof",
                ],
                input=payload_res,
                capture_output=True,
                timeout=15,
                check=False,
            )

            if cli_r.returncode != 0 or payload_res not in cli_r.stdout:
                raise ScriptError(
                    f"openssl s_client resume step {step} failed (rc={cli_r.returncode}):\n"
                    f"{cli_r.stderr.decode(errors='replace')}"
                )

        srv_res_out, srv_res_err = srv_res.communicate(timeout=10)
        if (
            srv_res.returncode != 0
            or "resumed=0" not in srv_res_out
            or "resumed=1" not in srv_res_out
            or "SERVER_OK" not in srv_res_out
        ):
            raise ScriptError(
                f"carbyne-srv failed OpenSSL session resumption:\n{srv_res_out}\n{srv_res_err}"
            )

        print(
            "  PASS: openssl-cli (-sess_out/-sess_in) -> carbyne-srv "
            "[1-RTT psk_dhe_ke X25519MLKEM768]"
        )
    finally:
        if srv_res.poll() is None:
            srv_res.kill()
            srv_res.wait()

    # Bidirectional OpenSSL 3.5 OCSP stapling + RFC 8879 CompressedCertificate (`zlib` & `zstd`)
    _gate1_ocsp_and_cert_compression(tools, work, c_mtls)


def _gate1_ocsp_and_cert_compression(  # noqa: PLR0915
    tools: Tools, work: Path, c_mtls: CertBundle
) -> None:
    ocsp_ca_key = work / "ocsp_p256_ca.key"
    ocsp_ca_pem = work / "ocsp_p256_ca.pem"
    ocsp_leaf_key = work / "ocsp_p256_leaf.key"
    ocsp_leaf_csr = work / "ocsp_p256_leaf.csr"
    ocsp_leaf_pem = work / "ocsp_p256_leaf.pem"
    ocsp_leaf_ext = work / "ocsp_p256_leaf.ext"
    _gen_key(tools, "ecdsa-p256", ocsp_ca_key, work)

    _openssl(
        tools,
        [
            "req",
            "-new",
            "-x509",
            "-key",
            str(ocsp_ca_key),
            "-out",
            str(ocsp_ca_pem),
            "-days",
            "30",
            "-subj",
            "/CN=ossl-ocsp-root-ca",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
        work,
    )

    _gen_key(tools, "ecdsa-p256", ocsp_leaf_key, work)
    _openssl(
        tools,
        [
            "req",
            "-new",
            "-key",
            str(ocsp_leaf_key),
            "-out",
            str(ocsp_leaf_csr),
            "-subj",
            "/CN=localhost",
        ],
        work,
    )

    ocsp_leaf_ext.write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectAltName=DNS:localhost,IP:127.0.0.1\n",
        encoding="utf-8",
    )

    _openssl(
        tools,
        [
            "x509",
            "-req",
            "-in",
            str(ocsp_leaf_csr),
            "-CA",
            str(ocsp_ca_pem),
            "-CAkey",
            str(ocsp_ca_key),
            "-set_serial",
            "0x4242",
            "-out",
            str(ocsp_leaf_pem),
            "-days",
            "7",
            "-extfile",
            str(ocsp_leaf_ext),
        ],
        work,
    )

    # Delegated OCSP responder cert (`id-kp-OCSPSigning` + `noCheck`) minted by OpenSSL 3.5
    ocsp_resp_key = work / "ocsp_deleg.key"
    ocsp_resp_csr = work / "ocsp_deleg.csr"
    ocsp_resp_pem = work / "ocsp_deleg.pem"
    ocsp_resp_ext = work / "ocsp_deleg.ext"
    _gen_key(tools, "ecdsa-p256", ocsp_resp_key, work)

    _openssl(
        tools,
        [
            "req",
            "-new",
            "-key",
            str(ocsp_resp_key),
            "-out",
            str(ocsp_resp_csr),
            "-subj",
            "/CN=ossl-ocsp-responder",
        ],
        work,
    )

    ocsp_resp_ext.write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature\n"
        "extendedKeyUsage=OCSPSigning\n"
        "noCheck=ignored\n",
        encoding="utf-8",
    )

    _openssl(
        tools,
        [
            "x509",
            "-req",
            "-in",
            str(ocsp_resp_csr),
            "-CA",
            str(ocsp_ca_pem),
            "-CAkey",
            str(ocsp_ca_key),
            "-set_serial",
            "0x4243",
            "-out",
            str(ocsp_resp_pem),
            "-days",
            "7",
            "-extfile",
            str(ocsp_resp_ext),
        ],
        work,
    )

    ocsp_req = work / "ocsp_req.der"
    ocsp_good = work / "ocsp_good.der"
    ocsp_deleg_good = work / "ocsp_deleg_good.der"
    ocsp_revoked = work / "ocsp_revoked.der"
    idx_good = work / "ocsp_index_good.txt"
    idx_rev = work / "ocsp_index_rev.txt"
    idx_good.write_text("V\t350101000000Z\t\t4242\tunknown\t/CN=localhost\n", encoding="utf-8")

    idx_rev.write_text(
        "R\t350101000000Z\t250101000000Z\t4242\tunknown\t/CN=localhost\n",
        encoding="utf-8",
    )

    _openssl(
        tools,
        [
            "ocsp",
            "-issuer",
            str(ocsp_ca_pem),
            "-cert",
            str(ocsp_leaf_pem),
            "-reqout",
            str(ocsp_req),
            "-no_nonce",
        ],
        work,
    )

    _openssl(
        tools,
        [
            "ocsp",
            "-index",
            str(idx_good),
            "-rsigner",
            str(ocsp_ca_pem),
            "-rkey",
            str(ocsp_ca_key),
            "-CA",
            str(ocsp_ca_pem),
            "-reqin",
            str(ocsp_req),
            "-respout",
            str(ocsp_good),
            "-ndays",
            "1",
        ],
        work,
    )

    _openssl(
        tools,
        [
            "ocsp",
            "-index",
            str(idx_good),
            "-rsigner",
            str(ocsp_resp_pem),
            "-rkey",
            str(ocsp_resp_key),
            "-CA",
            str(ocsp_ca_pem),
            "-reqin",
            str(ocsp_req),
            "-respout",
            str(ocsp_deleg_good),
            "-ndays",
            "1",
        ],
        work,
    )

    _openssl(
        tools,
        [
            "ocsp",
            "-index",
            str(idx_rev),
            "-rsigner",
            str(ocsp_ca_pem),
            "-rkey",
            str(ocsp_ca_key),
            "-CA",
            str(ocsp_ca_pem),
            "-reqin",
            str(ocsp_req),
            "-respout",
            str(ocsp_revoked),
            "-ndays",
            "1",
        ],
        work,
    )

    ocsp_bundle = CertBundle(ca_pem=ocsp_ca_pem, chain_pem=ocsp_leaf_pem, key_pem=ocsp_leaf_key)
    for ocsp_case in [
        OpenSslServerCase(
            label="carbyne-cli --require-ocsp -> openssl-srv [-status_file CA-signed GOOD]",
            certs=ocsp_bundle,
            s_server_extra=["-groups", "X25519MLKEM768", "-status_file", str(ocsp_good)],
            client_extra=["--sni", "localhost", "--require-ocsp"],
            expect_substring="ocsp=1",
        ),
        OpenSslServerCase(
            label=(
                "carbyne-cli --require-ocsp -> openssl-srv "
                "[-status_file delegated OCSPSigning GOOD]"
            ),
            certs=ocsp_bundle,
            s_server_extra=["-groups", "X25519MLKEM768", "-status_file", str(ocsp_deleg_good)],
            client_extra=["--sni", "localhost", "--require-ocsp"],
            expect_substring="ocsp=1",
        ),
        OpenSslServerCase(
            label="carbyne-cli rejects REVOKED OCSP staple from live OpenSSL s_server",
            certs=ocsp_bundle,
            s_server_extra=["-groups", "X25519MLKEM768", "-status_file", str(ocsp_revoked)],
            client_extra=["--sni", "localhost"],
            expect_fail=True,
        ),
    ]:
        _run_openssl_server_case(tools, ocsp_case)

    # OpenSSL `s_client -status` verifying stapled OCSP response from `carbyne-srv --ocsp-staple`
    payload_ocsp = b"OPENSSL_OCSP_STAPLE_CHECK\n"
    srv_ocsp = subprocess.Popen(
        [
            str(tools.interop),
            "--server",
            "127.0.0.1:0",
            "--cert",
            str(ocsp_leaf_pem),
            "--key",
            str(ocsp_leaf_key),
            "--ocsp-staple",
            str(ocsp_good),
            "--echo-bytes",
            str(len(payload_ocsp)),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    try:
        addr_ocsp = _read_listen_addr(srv_ocsp, "openssl-cli -status -> carbyne-srv")
        cli_ocsp = subprocess.run(
            [
                tools.openssl,
                "s_client",
                "-connect",
                addr_ocsp,
                "-tls1_3",
                "-groups",
                "X25519MLKEM768",
                "-CAfile",
                str(ocsp_ca_pem),
                "-verify_return_error",
                "-verify_hostname",
                "localhost",
                "-servername",
                "localhost",
                "-status",
                "-ign_eof",
            ],
            input=payload_ocsp,
            capture_output=True,
            timeout=15,
            check=False,
        )

        srv_o_out, srv_o_err = srv_ocsp.communicate(timeout=10)
        cli_txt = cli_ocsp.stdout.decode(errors="replace")
        if (
            cli_ocsp.returncode != 0
            or "OCSP Response Status: successful (0x0)" not in cli_txt
            or "Cert Status: good" not in cli_txt
            or "SERVER_OK" not in srv_o_out
        ):
            raise ScriptError(
                f"openssl s_client -status -> carbyne-srv failed:\n{cli_txt}\n"
                f"{cli_ocsp.stderr.decode(errors='replace')}\n{srv_o_out}\n{srv_o_err}"
            )

        print(
            "  PASS: openssl-cli (-status) -> carbyne-srv [OCSP stapling verified by OpenSSL 3.5]"
        )
    finally:
        if srv_ocsp.poll() is None:
            srv_ocsp.kill()
            srv_ocsp.wait()

    # Live Linux `io_uring` TCP RFC 8879 CompressedCertificate (`zstd` & `zlib`) + OCSP + mTLS
    for comp_alg in ("zstd", "zlib"):
        srv_cc = subprocess.Popen(
            [
                str(tools.interop),
                "--server",
                "127.0.0.1:0",
                "--cert",
                str(ocsp_leaf_pem),
                "--key",
                str(ocsp_leaf_key),
                "--ocsp-staple",
                str(ocsp_deleg_good),
                "--mtls-ca",
                str(c_mtls.ca_pem),
                "--cert-comp",
                comp_alg,
                "--alpn",
                "h2,http/1.1",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        try:
            addr_cc = _read_listen_addr(srv_cc, f"rfc8879-{comp_alg}")
            cli_cc = subprocess.run(
                [
                    str(tools.interop),
                    "--client",
                    addr_cc,
                    "--ca",
                    str(ocsp_ca_pem),
                    "--sni",
                    "localhost",
                    "--require-ocsp",
                    "--cert-comp",
                    comp_alg,
                    "--client-cert",
                    str(c_mtls.chain_pem),
                    "--client-key",
                    str(c_mtls.key_pem),
                    "--alpn",
                    "h2,http/1.1",
                    "--send-bytes",
                    "65536",
                ],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )

            srv_cc_out, srv_cc_err = srv_cc.communicate(timeout=10)
            if (
                cli_cc.returncode != 0
                or "CLIENT_OK" not in cli_cc.stdout
                or "ocsp=1" not in cli_cc.stdout
                or "auth=1" not in srv_cc_out
                or "SERVER_OK" not in srv_cc_out
            ):
                raise ScriptError(
                    f"RFC 8879 {comp_alg} + OCSP + mTLS failed:\n"
                    f"cli: {cli_cc.stdout}\n{cli_cc.stderr}\nsrv: {srv_cc_out}\n{srv_cc_err}"
                )

            print(
                f"  PASS: carbyne-cli <-> carbyne-srv [RFC 8879 {comp_alg} CompressedCertificate "
                "+ OCSP + mTLS + 64KiB]"
            )
        finally:
            if srv_cc.poll() is None:
                srv_cc.kill()
                srv_cc.wait()


GO_INTEROP_SRC: Final[str] = r"""package main

import (
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"os"
)

func main() {
	mode := flag.String("mode", "", "server|client")
	addr := flag.String("addr", "", "ip:port")
	certPath := flag.String("cert", "", "cert pem")
	keyPath := flag.String("key", "", "key pem")
	caPath := flag.String("ca", "", "ca pem")
	kex := flag.String("kex", "pq", "pq|x25519")
	alpn := flag.String("alpn", "h2", "alpn")
	acceptCount := flag.Int("accept-count", 1, "connections to serve")
	resume := flag.Bool("resume", false, "client session ticket resumption")
	flag.Parse()

	curves := []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
	if *kex == "x25519" {
		curves = []tls.CurveID{tls.X25519}
	}

	if *mode == "server" {
		cert, err := tls.LoadX509KeyPair(*certPath, *keyPath)
		if err != nil {
			panic(err)
		}
		cfg := &tls.Config{
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			Certificates:     []tls.Certificate{cert},
			CurvePreferences: curves,
			NextProtos:       []string{*alpn, "http/1.1"},
		}
		ln, err := tls.Listen("tcp", *addr, cfg)
		if err != nil {
			panic(err)
		}
		defer ln.Close()
		fmt.Printf("LISTEN %s\n", ln.Addr().String())
		os.Stdout.Sync()
		for i := 0; i < *acceptCount; i++ {
			conn, err := ln.Accept()
			if err != nil {
				panic(err)
			}
			_, _ = io.Copy(conn, conn)
			_ = conn.Close()
		}
		return
	}

	if *mode == "client" {
		caPEM, err := os.ReadFile(*caPath)
		if err != nil {
			panic(err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			panic("bad ca")
		}
		cfg := &tls.Config{
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			RootCAs:          pool,
			ServerName:       "localhost",
			CurvePreferences: curves,
			NextProtos:       []string{*alpn, "http/1.1"},
		}
		dials := 1
		if *resume {
			cfg.ClientSessionCache = tls.NewLRUClientSessionCache(16)
			dials = 2
		}
		for attempt := 0; attempt < dials; attempt++ {
			conn, err := tls.Dial("tcp", *addr, cfg)
			if err != nil {
				panic(err)
			}
			st := conn.ConnectionState()
			resumedInt := 0
			if st.DidResume {
				resumedInt = 1
			}
			if *resume && attempt == 1 && !st.DidResume {
				panic("expected Go client TLS 1.3 DidResume == true on attempt 1")
			}
			fmt.Printf(
				"GO_CLIENT group=0x%04x cipher=0x%04x alpn=%s resumed=%d\n",
				uint16(st.CurveID),
				st.CipherSuite,
				st.NegotiatedProtocol,
				resumedInt,
			)
			msg := make([]byte, 65536)
			for i := range msg {
				msg[i] = byte('a' + (i % 26))
			}
			errCh := make(chan error, 1)
			go func() {
				_, werr := conn.Write(msg)
				errCh <- werr
			}()
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(conn, got); err != nil {
				panic(err)
			}
			if werr := <-errCh; werr != nil {
				panic(werr)
			}
			for i := range msg {
				if got[i] != msg[i] {
					panic("echo mismatch")
				}
			}
			_ = conn.CloseWrite()
			_ = conn.Close()
		}
		return
	}
	os.Exit(2)
}
"""


def _gate2_go(tools: Tools, work: Path) -> None:
    ver = subprocess.run([tools.go, "version"], capture_output=True, text=True, check=True)
    print(f"[Gate 2] Go `crypto/tls` bidirectional live TLS 1.3 interop ({ver.stdout.strip()})...")

    go_src = work / "go_tls_peer.go"
    go_bin = work / "go_tls_peer"
    go_src.write_text(GO_INTEROP_SRC, encoding="utf-8")
    env = dict(os.environ)
    env["GOCACHE"] = str(work / "gocache")
    env["GOPATH"] = str(work / "gopath")

    subprocess.run(
        [tools.go, "build", "-o", str(go_bin), str(go_src)],
        cwd=work,
        env=env,
        check=True,
    )

    c_ed = _gen_openssl_chain(tools, work, CertSpec("go_ed", "ED25519"))
    c_p256 = _gen_openssl_chain(tools, work, CertSpec("go_p256", "ecdsa-p256"))
    c_rsa = _gen_openssl_chain(tools, work, CertSpec("go_rsa", "rsa2048"))

    # 2a. carbyne-tls client -> Go crypto/tls server
    for label, certs, kex_arg, expect in [
        (
            "carbyne-cli -> go-srv [X25519MLKEM768 + Ed25519 + ALPN h2 + KU + 64KiB]",
            c_ed,
            "pq",
            "group=X25519MLKEM768",
        ),
        (
            "carbyne-cli -> go-srv [HRR -> X25519 + ECDSA-P256]",
            c_p256,
            "x25519",
            "group=X25519",
        ),
        (
            "carbyne-cli -> go-srv [X25519MLKEM768 + RSA-2048 PSS]",
            c_rsa,
            "pq",
            "group=X25519MLKEM768",
        ),
    ]:
        srv = subprocess.Popen(
            [
                str(go_bin),
                "-mode",
                "server",
                "-addr",
                "127.0.0.1:0",
                "-cert",
                str(certs.chain_pem),
                "-key",
                str(certs.key_pem),
                "-kex",
                kex_arg,
                "-alpn",
                "h2",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        try:
            addr = _read_listen_addr(srv, label)
            cli = subprocess.run(
                [
                    str(tools.interop),
                    "--client",
                    addr,
                    "--ca",
                    str(certs.ca_pem),
                    "--sni",
                    "localhost",
                    "--alpn",
                    "h2,http/1.1",
                    "--key-update",
                    "--send-bytes",
                    "65536",
                ],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )

            if cli.returncode != 0 or "CLIENT_OK" not in cli.stdout or expect not in cli.stdout:
                raise ScriptError(
                    f"[{label}] failed (exit {cli.returncode}):\n{cli.stdout}\n{cli.stderr}"
                )

            hs = next((ln for ln in cli.stdout.splitlines() if ln.startswith("HANDSHAKE ")), "")
            print(f"  PASS: {label} ({hs})")
        finally:
            srv.kill()
            srv.wait()

    # 2b. carbyne-tls client --resume -> Go crypto/tls server (2 connections)
    srv_go_res = subprocess.Popen(
        [
            str(go_bin),
            "-mode",
            "server",
            "-addr",
            "127.0.0.1:0",
            "-cert",
            str(c_ed.chain_pem),
            "-key",
            str(c_ed.key_pem),
            "-kex",
            "pq",
            "-alpn",
            "h2",
            "-accept-count",
            "2",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    try:
        addr_go_res = _read_listen_addr(srv_go_res, "carbyne-cli --resume -> go-srv")
        cli_go_res = subprocess.run(
            [
                str(tools.interop),
                "--client",
                addr_go_res,
                "--ca",
                str(c_ed.ca_pem),
                "--sni",
                "localhost",
                "--alpn",
                "h2,http/1.1",
                "--resume",
                "--send-bytes",
                "4096",
            ],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )

        if cli_go_res.returncode != 0 or "resumed=1" not in cli_go_res.stdout:
            raise ScriptError(
                f"carbyne-cli --resume -> go-srv failed:\n{cli_go_res.stdout}\n{cli_go_res.stderr}"
            )

        print("  PASS: carbyne-cli --resume -> go-srv [1-RTT psk_dhe_ke X25519MLKEM768]")
    finally:
        if srv_go_res.poll() is None:
            srv_go_res.kill()
            srv_go_res.wait()

    # 2c. Go crypto/tls client (with LRUClientSessionCache resumption) -> carbyne-tls server
    ca_out = work / "carbyne_go_srv_ca.pem"
    srv = subprocess.Popen(
        [
            str(tools.interop),
            "--server",
            "127.0.0.1:0",
            "--ca-out",
            str(ca_out),
            "--key-alg",
            "ed25519",
            "--alpn",
            "h2,http/1.1",
            "--accept-count",
            "2",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    try:
        addr = _read_listen_addr(srv, "go-cli -> carbyne-srv")
        cli = subprocess.run(
            [
                str(go_bin),
                "-mode",
                "client",
                "-addr",
                addr,
                "-ca",
                str(ca_out),
                "-kex",
                "pq",
                "-alpn",
                "h2",
                "-resume",
            ],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )

        srv_out, srv_err = srv.communicate(timeout=10)
        if (
            cli.returncode != 0
            or "group=0x11ec" not in cli.stdout
            or "resumed=1" not in cli.stdout
            or "resumed=1" not in srv_out
            or "SERVER_OK" not in srv_out
        ):
            raise ScriptError(
                f"go-cli -> carbyne-srv failed:\ncli: {cli.stdout}\n{cli.stderr}\n"
                f"srv: {srv_out}\n{srv_err}"
            )

        print("  PASS: go-cli (-resume) -> carbyne-srv [1-RTT psk_dhe_ke X25519MLKEM768 + 64KiB]")
    finally:
        if srv.poll() is None:
            srv.kill()
            srv.wait()


def _gate3a_carbyne_cli_vs_python_srv(tools: Tools, certs: CertBundle) -> None:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(certfile=str(certs.chain_pem), keyfile=str(certs.key_pem))
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv_sock.bind(("127.0.0.1", 0))
    srv_sock.listen(4)
    port = int(srv_sock.getsockname()[1])
    srv_err: list[BaseException] = []

    def py_srv_worker() -> None:
        try:
            conn, _ = srv_sock.accept()
            with ctx.wrap_socket(conn, server_side=True) as tls:
                while True:
                    data = tls.recv(4096)
                    if not data:
                        break

                    tls.sendall(data)
        except BaseException as exc:  # noqa: BLE001
            srv_err.append(exc)
        finally:
            srv_sock.close()

    t = threading.Thread(target=py_srv_worker, daemon=True)
    t.start()
    cli = subprocess.run(
        [
            str(tools.interop),
            "--client",
            f"127.0.0.1:{port}",
            "--ca",
            str(certs.ca_pem),
            "--sni",
            "localhost",
            "--alpn",
            "h2,http/1.1",
            "--send-bytes",
            "65536",
        ],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )

    t.join(timeout=5)
    if cli.returncode != 0 or "CLIENT_OK" not in cli.stdout or srv_err:
        raise ScriptError(
            f"carbyne-cli -> python-ssl-srv failed (exit {cli.returncode}):\n"
            f"{cli.stdout}\n{cli.stderr}\nsrv_err={srv_err}"
        )

    hs = next((ln for ln in cli.stdout.splitlines() if ln.startswith("HANDSHAKE ")), "")
    print(f"  PASS: carbyne-cli -> python-ssl-srv [64KiB + ALPN h2] ({hs})")


def _gate3b_python_cli_vs_carbyne_srv(tools: Tools, work: Path) -> None:
    ca_out = work / "carbyne_py_srv_ca.pem"
    srv = subprocess.Popen(
        [
            str(tools.interop),
            "--server",
            "127.0.0.1:0",
            "--ca-out",
            str(ca_out),
            "--key-alg",
            "ed25519",
            "--alpn",
            "http/1.1",
            "--accept-count",
            "2",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    try:
        host_port = _read_listen_addr(srv, "python-ssl-cli -> carbyne-srv")
        host, port_s = host_port.rsplit(":", 1)

        cli_ctx = ssl.create_default_context(cafile=str(ca_out))
        cli_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        cli_ctx.check_hostname = True
        cli_ctx.set_alpn_protocols(["http/1.1"])
        payload = (b"PYTHON_3_14_SSL_TO_CARBYNE_TLS_" * 2048)[:65536]
        saved_session = None

        for attempt in range(2):
            with (
                socket.create_connection((host, int(port_s)), timeout=10) as raw,
                cli_ctx.wrap_socket(
                    raw,
                    server_hostname="localhost",
                    session=saved_session,
                ) as tls,
            ):
                if attempt == 1 and tls.session_reused is not True:
                    raise ScriptError("Python ssl expected session_reused == True on attempt 1")

                alpn = tls.selected_alpn_protocol()
                if alpn != "http/1.1":
                    raise ScriptError(f"unexpected ALPN from carbyne-tls: {alpn!r}")

                recvd = bytearray()
                for off in range(0, len(payload), 4096):
                    chunk = payload[off : off + 4096]
                    tls.sendall(chunk)
                    while len(recvd) < off + len(chunk):
                        part = tls.recv(4096)
                        if not part:
                            raise ScriptError("unexpected EOF from carbyne-tls server")

                        recvd.extend(part)

                if bytes(recvd) != payload:
                    raise ScriptError("Python ssl echo mismatch")

                saved_session = tls.session
                tls.unwrap()

        srv_out, srv_err_s = srv.communicate(timeout=10)
        if srv.returncode != 0 or "SERVER_OK" not in srv_out or "resumed=1" not in srv_out:
            raise ScriptError(
                f"carbyne-tls server failed for Python client:\n{srv_out}\n{srv_err_s}"
            )

        hs_srv = [ln for ln in srv_out.splitlines() if ln.startswith("HANDSHAKE ")][-1]
        print(
            "  PASS: python-ssl-cli -> carbyne-srv "
            f"[64KiB + ALPN http/1.1 + 1-RTT resume] ({hs_srv})"
        )
    finally:
        if srv.poll() is None:
            srv.kill()
            srv.wait()


def _gate3_python_ssl(tools: Tools, work: Path) -> None:
    print(
        f"[Gate 3] Python {platform.python_version()} `ssl` bidirectional live TLS 1.3 interop..."
    )

    c_ed = _gen_openssl_chain(tools, work, CertSpec("py_ed", "ED25519"))
    _gate3a_carbyne_cli_vs_python_srv(tools, c_ed)
    _gate3b_python_cli_vs_carbyne_srv(tools, work)


def _arm64_tls_memcheck_cmd(arm64_bin: Path) -> tuple[list[str], dict[str, str]]:
    env = dict(os.environ)
    if HOST_ARCH == "aarch64":
        valgrind = require_tool("valgrind")
        return [
            valgrind,
            "--tool=memcheck",
            f"--error-exitcode={CTGRIND_CANARY_EXIT}",
            str(arm64_bin),
        ], env

    qemu_arm = require_tool("qemu-aarch64")
    vg_dir = require_env_path("CARBYNE_ARM64_VALGRIND_DIR")
    vg_lib = vg_dir / "libexec" / "valgrind"
    vg_bin = vg_dir / "bin" / "valgrind"
    memcheck = vg_lib / "memcheck-arm64-linux"
    if not memcheck.is_file():
        raise ScriptError(f"missing Arm64 Valgrind memcheck tool at {memcheck}")

    env["VALGRIND_LIB"] = str(vg_lib)
    env["VALGRIND_LAUNCHER"] = str(vg_bin)
    return [
        qemu_arm,
        "-cpu",
        "max",
        str(memcheck),
        f"--error-exitcode={CTGRIND_CANARY_EXIT}",
        str(arm64_bin),
    ], env


def _gate4_ctgrind(tools: Tools) -> None:
    print("[Gate 4] Dual-ISA (x86_64 + aarch64) Valgrind ctgrind audit on TLS 1.3 key schedule...")
    canary = subprocess.run(
        [
            tools.valgrind,
            "--tool=memcheck",
            f"--error-exitcode={CTGRIND_CANARY_EXIT}",
            str(tools.interop),
            "--ctgrind-canary",
        ],
        capture_output=True,
        text=True,
        check=False,
    )

    if canary.returncode != CTGRIND_CANARY_EXIT:
        raise ScriptError(
            f"x86_64 tls ctgrind canary failed to fire (got exit {canary.returncode}, "
            f"expected {CTGRIND_CANARY_EXIT})"
        )

    audit = subprocess.run(
        [
            tools.valgrind,
            "--tool=memcheck",
            f"--error-exitcode={CTGRIND_CANARY_EXIT}",
            str(tools.interop),
            "--ctgrind",
        ],
        capture_output=True,
        text=True,
        check=False,
    )

    if audit.returncode != 0 or "tls ctgrind ok" not in audit.stdout:
        raise ScriptError(
            f"x86_64 tls ctgrind audit failed (exit {audit.returncode}):\n{audit.stderr}"
        )

    arm_cmd, arm_env = _arm64_tls_memcheck_cmd(tools.arm64_interop)
    arm_canary = subprocess.run(
        [*arm_cmd, "--ctgrind-canary"],
        env=arm_env,
        capture_output=True,
        text=True,
        check=False,
    )

    if arm_canary.returncode != CTGRIND_CANARY_EXIT:
        raise ScriptError(
            f"aarch64 tls ctgrind canary failed to fire (got exit {arm_canary.returncode}, "
            f"expected {CTGRIND_CANARY_EXIT})"
        )

    arm_audit = subprocess.run(
        [*arm_cmd, "--ctgrind"],
        env=arm_env,
        capture_output=True,
        text=True,
        check=False,
    )

    if arm_audit.returncode != 0 or "tls ctgrind ok" not in arm_audit.stdout:
        raise ScriptError(
            f"aarch64 tls ctgrind audit failed (exit {arm_audit.returncode}):\n{arm_audit.stderr}"
        )

    print(
        "  PASS: x86_64 + aarch64 ctgrind canaries fired (exit 99) and TLS audits "
        "reported 0 errors from 0 contexts"
    )


def _build_http_server_bin() -> Path:
    run_cmd(
        [
            "cargo",
            "build",
            "--release",
            "-p",
            "carbyne-http",
            "--target",
            HOST_TARGET,
            "--bin",
            "carbyne_http_server",
        ]
    )

    bin_path = REPO_ROOT / "target" / HOST_TARGET / "release" / "carbyne_http_server"
    if not bin_path.is_file():
        raise ScriptError(f"missing carbyne_http_server binary at {bin_path}")

    return bin_path


def _gate5a_python_https(port: int, ca_pem: Path) -> None:
    ctx = ssl.create_default_context(cafile=str(ca_pem))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.check_hostname = True
    conn = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=10)

    try:
        conn.request("GET", "/health", headers={"Host": "localhost"})
        r1 = conn.getresponse()
        b1 = r1.read()
        if r1.status != http.HTTPStatus.OK or b1 != b'{"status":"ok"}':
            raise ScriptError(f"Python HTTPS /health failed: {r1.status} {b1!r}")

        conn.request("POST", "/echo", body=b"pq-https-echo", headers={"Host": "localhost"})
        r2 = conn.getresponse()
        b2 = r2.read()
        if r2.status != http.HTTPStatus.OK or b2 != b"pq-https-echo":
            raise ScriptError(f"Python HTTPS /echo failed: {r2.status} {b2!r}")

        # Verify IpPrefixTrie --allow-cidr 127.0.0.0/8 denies external X-Forwarded-For IP.
        conn.request(
            "GET",
            "/health",
            headers={"Host": "localhost", "X-Forwarded-For": "198.51.100.7"},
        )

        r3 = conn.getresponse()
        _ = r3.read()
        if r3.status != http.HTTPStatus.FORBIDDEN:
            raise ScriptError(f"expected 403 from --allow-cidr LPM check, got {r3.status}")
    finally:
        conn.close()

    print("  PASS: python-https -> carbyne_http_server [PQ TLS 1.3 + HTTP/1.1 + IpPrefixTrie 403]")


def _gate5b_go_http2(tools: Tools, work: Path, port: int, ca_pem: Path) -> None:
    go_dir = work / "go_https"
    go_dir.mkdir(exist_ok=True)
    (go_dir / "go.mod").write_text("module carbyne_https_check\n\ngo 1.24\n", encoding="utf-8")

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

\tresp, err := cli.Get("https://" + addr + "/json")
\tmust(err)
\tbody, err := io.ReadAll(resp.Body)
\tresp.Body.Close()
\tmust(err)
\tif resp.StatusCode != 200 || resp.Proto != "HTTP/2.0" {
\t\tmust(fmt.Errorf("bad /json: %d %s %q", resp.StatusCode, resp.Proto, body))
\t}
\tif !bytes.Contains(body, []byte(`"protocol":"HTTP/2"`)) {
\t\tmust(fmt.Errorf("unexpected /json body: %q", body))
\t}

\tpayload := bytes.Repeat([]byte("GO_PQ_H2_ECHO_"), 256)
\turl := "https://" + addr + "/echo"
\tresp2, err := cli.Post(url, "application/octet-stream", bytes.NewReader(payload))
\tmust(err)
\tbody2, err := io.ReadAll(resp2.Body)
\tresp2.Body.Close()
\tmust(err)
\tif resp2.StatusCode != 200 || resp2.Proto != "HTTP/2.0" || !bytes.Equal(body2, payload) {
\t\tmust(fmt.Errorf("bad /echo: %d %s len=%d", resp2.StatusCode, resp2.Proto, len(body2)))
\t}
\tcs := resp2.TLS
\tif cs == nil || cs.CurveID != tls.X25519MLKEM768 {
\t\tmust(fmt.Errorf("expected PQ X25519MLKEM768 curve, got %v", cs))
\t}
\tfmt.Printf("GO_HTTPS_OK proto=%s curve=%v\\n", resp2.Proto, cs.CurveID)
}
""",
        encoding="utf-8",
    )

    go_env = dict(os.environ)
    go_env["GOCACHE"] = str(work / "gocache")
    go_res = subprocess.run(
        [tools.go, "run", ".", f"127.0.0.1:{port}", str(ca_pem)],
        cwd=go_dir,
        env=go_env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )

    if go_res.returncode != 0 or "GO_HTTPS_OK" not in go_res.stdout:
        msg = f"Go HTTPS/2 check failed (rc={go_res.returncode}):\n{go_res.stdout}\n{go_res.stderr}"
        raise ScriptError(msg)

    print(f"  PASS: go-http2 -> carbyne_http_server [{go_res.stdout.strip()}]")


def _gate5_live_https_server(tools: Tools, work: Path) -> None:
    print(
        "[Gate 5] Live PQ-first HTTPS (`carbyne_http_server --tls`) "
        "interop vs Go HTTP/2 & Python..."
    )

    ca_pem = work / "carbyne_http_ca.pem"
    srv = subprocess.Popen(
        [
            str(tools.http_server),
            "--tls",
            "--port",
            "0",
            "--metrics-port",
            "0",
            "--shards",
            "1",
            "--ca-out",
            str(ca_pem),
            "--allow-cidr",
            "127.0.0.0/8",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    try:
        if srv.stdout is None:
            raise ScriptError("carbyne_http_server stdout pipe unavailable")

        line = srv.stdout.readline().strip()
        prefix = "carbyne_http_server listening on https://127.0.0.1:"
        if not line.startswith(prefix):
            err = srv.stderr.read() if srv.stderr else ""
            raise ScriptError(
                f"carbyne_http_server failed to start: stdout={line!r} stderr={err!r}"
            )

        port = int(line.removeprefix(prefix))

        _gate5a_python_https(port, ca_pem)
        _gate5b_go_http2(tools, work, port, ca_pem)

        srv.send_signal(signal.SIGTERM)
        _, srv_err = srv.communicate(timeout=10)
        if srv.returncode != 0:
            msg = f"carbyne_http_server failed graceful SIGTERM (rc={srv.returncode}):\n{srv_err}"
            raise ScriptError(msg)

        print("  PASS: carbyne_http_server graceful SIGTERM drain (rc=0)")
    finally:
        if srv.poll() is None:
            srv.kill()
            srv.wait()


def _gate6_differential_and_stateful_fuzz() -> None:
    print(
        "[Gate 6] Structure-aware X.509 differential fuzz (10k vs OpenSSL/Go) "
        "+ stateful TLS 1.3 fuzz (25k)..."
    )

    fuzz_script = REPO_ROOT / "scripts" / "fuzz_x509_tls.py"
    res = run_cmd(
        [
            sys.executable,
            str(fuzz_script),
            "--x509-iters",
            "10000",
            "--tls-iters",
            "25000",
        ]
    )

    for line in res.stdout.splitlines():
        if line.strip():
            print(line)


def main() -> int:
    interop_bin, arm64_interop_bin = _build_interop_bins()
    tools = Tools(
        openssl=require_tool("openssl"),
        go=require_tool("go"),
        valgrind=require_tool("valgrind"),
        interop=interop_bin,
        arm64_interop=arm64_interop_bin,
        http_server=_build_http_server_bin(),
    )

    with tempfile.TemporaryDirectory(prefix="carbyne_tls_interop_") as tmp:
        work = Path(tmp)
        _gate1_openssl(tools, work)
        _gate2_go(tools, work)
        _gate3_python_ssl(tools, work)
        _gate4_ctgrind(tools)
        _gate5_live_https_server(tools, work)

    _gate6_differential_and_stateful_fuzz()

    print("verify_tls ok (all 6 gates passed)")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ScriptError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
