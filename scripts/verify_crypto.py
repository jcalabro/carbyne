#!/usr/bin/env python3
# /// script
# requires-python = ">=3.12"
# dependencies = []
# ///
"""5-gate cryptographic verification harness for `carbyne-crypto`.

Gates:
  1. Official NIST/RFC/FIPS 203/204 + Project Wycheproof adversarial vectors (`crypto_suite`)
  2. Multi-language differential oracle fuzzing vs OpenSSL (C), Go crypto/*, and Python stdlib
  3. Valgrind `ctgrind` secret-memory tainting audit (+ positive canary self-test)
  4. Dudect Welch's t-test timing audit + `llvm-objdump` branchless / division-free ASM audit
  5. Volatile zeroization disassembly & runtime audit
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import platform
import random
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Final

from _lib import (
    REPO_ROOT,
    ScriptError,
    parse_cargo_binaries,
    require_env_path,
    require_tool,
    run_cmd,
)

DARWIN_TARGET: Final[str] = "aarch64-apple-darwin"

ORACLE_BIN: Final[Path] = (
    REPO_ROOT / "target" / "x86_64-unknown-linux-gnu" / "profiling" / "examples" / "crypto_oracle"
)

ARM64_ORACLE_BIN: Final[Path] = (
    REPO_ROOT / "target" / "aarch64-unknown-linux-gnu" / "profiling" / "examples" / "crypto_oracle"
)

VALGRIND_ERR_EXIT: Final[int] = 99
B3_CHUNK_LEN: Final[int] = 1024
B3_BLOCK_LEN: Final[int] = 64

_B3_IV: Final[tuple[int, ...]] = (
    0x6A09E667,
    0xBB67AE85,
    0x3C6EF372,
    0xA54FF53A,
    0x510E527F,
    0x9B05688C,
    0x1F83D9AB,
    0x5BE0CD19,
)

_B3_PERM: Final[tuple[int, ...]] = (
    2,
    6,
    3,
    10,
    7,
    0,
    4,
    13,
    1,
    11,
    12,
    5,
    9,
    14,
    15,
    8,
)

_B3_CHUNK_START: Final[int] = 1 << 0
_B3_CHUNK_END: Final[int] = 1 << 1
_B3_PARENT: Final[int] = 1 << 2
_B3_ROOT: Final[int] = 1 << 3
_B3_KEYED: Final[int] = 1 << 4
_B3_DERIVE_CTX: Final[int] = 1 << 5
_B3_DERIVE_KEY: Final[int] = 1 << 6

_MLKEM_EK_LENS: Final[tuple[int, ...]] = (800, 1184, 1568)
_MLKEM_CT_LENS: Final[tuple[int, ...]] = (768, 1088, 1568)
_MLDSA_PK_LENS: Final[tuple[int, ...]] = (1312, 1952, 2592)


def _expect(cond: bool, msg: str) -> None:  # noqa: FBT001
    if not cond:
        raise ScriptError(msg)


def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | ((x << (32 - n)) & 0xFFFFFFFF)) & 0xFFFFFFFF


def _hchacha20_ref(key: bytes, nonce16: bytes) -> bytes:
    st = [
        0x61707865,
        0x3320646E,
        0x79622D32,
        0x6B206574,
        *struct.unpack("<8I", key),
        *struct.unpack("<4I", nonce16),
    ]

    def qr(a: int, b: int, c: int, d: int) -> None:
        st[a] = (st[a] + st[b]) & 0xFFFFFFFF
        st[d] = _rotr32(st[d] ^ st[a], 16)
        st[c] = (st[c] + st[d]) & 0xFFFFFFFF
        st[b] = _rotr32(st[b] ^ st[c], 20)
        st[a] = (st[a] + st[b]) & 0xFFFFFFFF
        st[d] = _rotr32(st[d] ^ st[a], 24)
        st[c] = (st[c] + st[d]) & 0xFFFFFFFF
        st[b] = _rotr32(st[b] ^ st[c], 25)

    for _ in range(10):
        qr(0, 4, 8, 12)
        qr(1, 5, 9, 13)
        qr(2, 6, 10, 14)
        qr(3, 7, 11, 15)
        qr(0, 5, 10, 15)
        qr(1, 6, 11, 12)
        qr(2, 7, 8, 13)
        qr(3, 4, 9, 14)

    return struct.pack("<8I", st[0], st[1], st[2], st[3], st[12], st[13], st[14], st[15])


def _b3_g(s: list[int], idx: tuple[int, int, int, int], m: tuple[int, int]) -> None:
    a, b, c, d = idx
    mx, my = m
    s[a] = (s[a] + s[b] + mx) & 0xFFFFFFFF
    s[d] = _rotr32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = _rotr32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b] + my) & 0xFFFFFFFF
    s[d] = _rotr32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = _rotr32(s[b] ^ s[c], 7)


def _b3_compress(
    cv: list[int], block_words: list[int], counter: int, block_len: int, flags: int
) -> list[int]:
    s = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        _B3_IV[0],
        _B3_IV[1],
        _B3_IV[2],
        _B3_IV[3],
        counter & 0xFFFFFFFF,
        (counter >> 32) & 0xFFFFFFFF,
        block_len,
        flags,
    ]

    m = list(block_words)
    for _ in range(7):
        _b3_g(s, (0, 4, 8, 12), (m[0], m[1]))
        _b3_g(s, (1, 5, 9, 13), (m[2], m[3]))
        _b3_g(s, (2, 6, 10, 14), (m[4], m[5]))
        _b3_g(s, (3, 7, 11, 15), (m[6], m[7]))
        _b3_g(s, (0, 5, 10, 15), (m[8], m[9]))
        _b3_g(s, (1, 6, 11, 12), (m[10], m[11]))
        _b3_g(s, (2, 7, 8, 13), (m[12], m[13]))
        _b3_g(s, (3, 4, 9, 14), (m[14], m[15]))
        m = [m[i] for i in _B3_PERM]

    for i in range(8):
        s[i] ^= s[i + 8]
        s[i + 8] ^= cv[i]

    return s


def _b3_chunk_output(
    kw: list[int], chunk: bytes, ctr: int, flags: int
) -> tuple[list[int], list[int], int, int, int]:
    cv = list(kw)
    if not chunk:
        return cv, [0] * 16, ctr, 0, flags | _B3_CHUNK_START | _B3_CHUNK_END

    off = 0
    blocks_done = 0
    while off < len(chunk):
        blk = chunk[off : off + B3_BLOCK_LEN]
        is_last = off + B3_BLOCK_LEN >= len(chunk)
        padded = blk + b"\x00" * (B3_BLOCK_LEN - len(blk))
        words = list(struct.unpack("<16I", padded))
        bflags = flags | (_B3_CHUNK_START if blocks_done == 0 else 0)
        if is_last:
            return cv, words, ctr, len(blk), bflags | _B3_CHUNK_END

        cv = _b3_compress(cv, words, ctr, B3_BLOCK_LEN, bflags)[:8]
        off += B3_BLOCK_LEN
        blocks_done += 1

    raise ScriptError("blake3 chunk loop unreachable")


def _blake3_ref(data: bytes, key_words: list[int] | None = None, flags: int = 0) -> bytes:
    kw = list(_B3_IV) if key_words is None else key_words
    if len(data) <= B3_CHUNK_LEN:
        cv, words, ctr, blen, bflags = _b3_chunk_output(kw, data, 0, flags)
        out_words = _b3_compress(cv, words, ctr, blen, bflags | _B3_ROOT)[:8]
        return struct.pack("<8I", *out_words)

    stack: list[list[int]] = []
    off = 0
    chunk_ctr = 0

    while len(data) - off > B3_CHUNK_LEN:
        cv, words, ctr, blen, bflags = _b3_chunk_output(
            kw, data[off : off + B3_CHUNK_LEN], chunk_ctr, flags
        )

        new_cv = _b3_compress(cv, words, ctr, blen, bflags)[:8]
        chunk_ctr += 1
        total = chunk_ctr

        while (total & 1) == 0:
            left = stack.pop()
            new_cv = _b3_compress(list(kw), left + new_cv, 0, B3_BLOCK_LEN, flags | _B3_PARENT)[:8]
            total >>= 1

        stack.append(new_cv)
        off += B3_CHUNK_LEN

    node_out = _b3_chunk_output(kw, data[off:], chunk_ctr, flags)
    while stack:
        left = stack.pop()
        right = _b3_compress(*node_out)[:8]
        node_out = (list(kw), left + right, 0, B3_BLOCK_LEN, flags | _B3_PARENT)

    out_words = _b3_compress(
        node_out[0], node_out[1], node_out[2], node_out[3], node_out[4] | _B3_ROOT
    )[:8]

    return struct.pack("<8I", *out_words)


class OracleClient:
    def __init__(self, binary: Path, extra_args: tuple[str, ...] = ()) -> None:
        self.proc = subprocess.Popen(
            [str(binary), *extra_args],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        )

    def call(self, op: int, payload: bytes) -> tuple[int, bytes]:
        stdin = self.proc.stdin
        if stdin is None:
            raise ScriptError("oracle stdin unavailable")

        stdin.write(struct.pack("<BI", op, len(payload)) + payload)
        stdin.flush()
        hdr = self._read_exact(5)
        status, out_len = struct.unpack("<BI", hdr)
        data = self._read_exact(out_len) if out_len > 0 else b""
        return status, data

    def _read_exact(self, n: int) -> bytes:
        stdout = self.proc.stdout
        if stdout is None:
            raise ScriptError("oracle stdout unavailable")

        chunks: list[bytes] = []
        got = 0
        while got < n:
            chunk = stdout.read(n - got)
            if not chunk:
                raise ScriptError("oracle process exited unexpectedly")

            chunks.append(chunk)
            got += len(chunk)

        return b"".join(chunks)

    def close(self) -> None:
        if self.proc.stdin is not None:
            self.proc.stdin.close()

        rc = self.proc.wait(timeout=15)
        if rc != 0:
            raise ScriptError(f"oracle process exited with status {rc}")


OPENSSL_C_SRC: Final[str] = r"""
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/core_names.h>
#include <openssl/x509.h>
#include <openssl/hmac.h>

static EVP_PKEY *g_hyb_kp = NULL;

static void die(const char *msg) {
    fprintf(stderr, "openssl-oracle error: %s\n", msg);
    exit(2);
}

static void read_exact(uint8_t *buf, size_t n) {
    size_t got = 0;
    while (got < n) {
        size_t r = fread(buf + got, 1, n - got, stdin);
        if (r == 0) exit(0);
        got += r;
    }
}

static uint32_t read_u32(const uint8_t *p, size_t *off) {
    uint32_t v = (uint32_t)p[*off] | ((uint32_t)p[*off + 1] << 8)
               | ((uint32_t)p[*off + 2] << 16) | ((uint32_t)p[*off + 3] << 24);
    *off += 4;
    return v;
}

static void write_reply(uint8_t status, const uint8_t *data, uint32_t len) {
    uint8_t hdr[5] = {
        status,
        (uint8_t)(len & 0xff),
        (uint8_t)((len >> 8) & 0xff),
        (uint8_t)((len >> 16) & 0xff),
        (uint8_t)((len >> 24) & 0xff),
    };
    fwrite(hdr, 1, 5, stdout);
    if (len > 0) fwrite(data, 1, len, stdout);
    fflush(stdout);
}

static void do_aead(
    const EVP_CIPHER *cipher, size_t key_len,
    const uint8_t *req, size_t req_len, uint8_t *out
) {
    size_t off = key_len;
    uint32_t iv_len = read_u32(req, &off);
    const uint8_t *iv = req + off; off += iv_len;
    uint32_t aad_len = read_u32(req, &off);
    const uint8_t *aad = req + off; off += aad_len;
    const uint8_t *pt = req + off;
    size_t pt_len = req_len - off;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) die("ctx");
    if (EVP_EncryptInit_ex(ctx, cipher, NULL, NULL, NULL) != 1) die("init1");
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, (int)iv_len, NULL) != 1) die("ivlen");
    if (EVP_EncryptInit_ex(ctx, NULL, NULL, req, iv) != 1) die("init2");
    int outl = 0, ct_len = 0, fin_len = 0;
    if (aad_len > 0 && EVP_EncryptUpdate(ctx, NULL, &outl, aad, (int)aad_len) != 1) die("aad");
    if (pt_len > 0 && EVP_EncryptUpdate(ctx, out, &ct_len, pt, (int)pt_len) != 1) die("upd");
    if (EVP_EncryptFinal_ex(ctx, out + ct_len, &fin_len) != 1) die("fin");
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, out + pt_len) != 1) die("tag");
    EVP_CIPHER_CTX_free(ctx);
    write_reply(0, out, (uint32_t)(pt_len + 16));
}

int main(void) {
    static uint8_t in_buf[256 * 1024];
    static uint8_t out_buf[256 * 1024];
    for (;;) {
        uint8_t hdr[5];
        read_exact(hdr, 5);
        uint8_t op = hdr[0];
        uint32_t len = (uint32_t)hdr[1] | ((uint32_t)hdr[2] << 8)
                     | ((uint32_t)hdr[3] << 16) | ((uint32_t)hdr[4] << 24);
        if (len > sizeof(in_buf)) die("req too big");
        if (len > 0) read_exact(in_buf, len);

        size_t off = 0;
        if (op == 12) {
            uint32_t t = read_u32(in_buf, &off);
            uint32_t m = read_u32(in_buf, &off);
            uint32_t p = read_u32(in_buf, &off);
            uint32_t olen = read_u32(in_buf, &off);
            uint32_t plen = read_u32(in_buf, &off);
            uint8_t *pwd = in_buf + off; off += plen;
            uint8_t *salt = in_buf + off; size_t slen = len - off;
            EVP_KDF *kdf = EVP_KDF_fetch(NULL, "ARGON2ID", NULL);
            EVP_KDF_CTX *kctx = EVP_KDF_CTX_new(kdf);
            uint32_t lanes = p, threads = 1;
            OSSL_PARAM params[] = {
                OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD, pwd, plen),
                OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, salt, slen),
                OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ITER, &t),
                OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_MEMCOST, &m),
                OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_LANES, &lanes),
                OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_THREADS, &threads),
                OSSL_PARAM_construct_end()
            };
            if (EVP_KDF_derive(kctx, out_buf, olen, params) != 1) die("argon2id");
            EVP_KDF_CTX_free(kctx); EVP_KDF_free(kdf);
            write_reply(0, out_buf, olen);
        } else if (op == 13) {
            static uint8_t tmp[256 * 1024];
            uint32_t twelve = 12;
            memcpy(tmp, in_buf, 32);
            memcpy(tmp + 32, &twelve, 4);
            memcpy(tmp + 36, in_buf + 32, 12);
            memcpy(tmp + 48, in_buf + 44, len - 44);
            do_aead(EVP_chacha20_poly1305(), 32, tmp, len + 4, out_buf);
        } else if (op == 14) {
            do_aead(EVP_aes_256_gcm(), 32, in_buf, len, out_buf);
        } else if (op == 15) {
            do_aead(EVP_aes_128_gcm(), 16, in_buf, len, out_buf);
        } else if (op == 16) {
            EVP_PKEY *sk = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, in_buf, 32);
            EVP_PKEY *pk = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, in_buf + 32, 32);
            EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new(sk, NULL);
            size_t slen = 32;
            int ok = EVP_PKEY_derive_init(pctx) == 1
                  && EVP_PKEY_derive_set_peer(pctx, pk) == 1
                  && EVP_PKEY_derive(pctx, out_buf, &slen) == 1;
            EVP_PKEY_CTX_free(pctx); EVP_PKEY_free(sk); EVP_PKEY_free(pk);
            if (ok) write_reply(0, out_buf, 32); else write_reply(1, NULL, 0);
        } else if (op == 17) {
            EVP_PKEY *sk = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, in_buf, 32);
            size_t pklen = 32, siglen = 64;
            if (EVP_PKEY_get_raw_public_key(sk, out_buf, &pklen) != 1) die("ed pk");
            EVP_MD_CTX *mctx = EVP_MD_CTX_new();
            if (EVP_DigestSignInit(mctx, NULL, NULL, NULL, sk) != 1) die("ed init");
            if (EVP_DigestSign(mctx, out_buf + 32, &siglen, in_buf + 32, len - 32) != 1)
                die("ed sign");
            EVP_MD_CTX_free(mctx); EVP_PKEY_free(sk);
            write_reply(0, out_buf, 96);
        } else if (op == 18) {
            EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
            EVP_PKEY *pkey = NULL;
            EVP_PKEY_keygen_init(kctx);
            EVP_PKEY_CTX_set_ec_paramgen_curve_nid(kctx, NID_X9_62_prime256v1);
            EVP_PKEY_keygen(kctx, &pkey);
            EVP_PKEY_CTX_free(kctx);
            uint8_t spki[256]; uint8_t *sp = spki;
            int spki_len = i2d_PUBKEY(pkey, &sp);
            EVP_MD_CTX *mctx = EVP_MD_CTX_new();
            size_t siglen = 128; uint8_t sig[128];
            if (EVP_DigestSignInit(mctx, NULL, EVP_sha256(), NULL, pkey) != 1) die("ec init");
            if (EVP_DigestSign(mctx, sig, &siglen, in_buf, len) != 1) die("ec sign");
            EVP_MD_CTX_free(mctx); EVP_PKEY_free(pkey);
            uint32_t sl = (uint32_t)spki_len, gl = (uint32_t)siglen;
            memcpy(out_buf, &sl, 4); memcpy(out_buf + 4, spki, sl);
            memcpy(out_buf + 4 + sl, &gl, 4); memcpy(out_buf + 8 + sl, sig, gl);
            write_reply(0, out_buf, 8 + sl + gl);
        } else if (op == 19) {
            uint8_t mode = in_buf[0];
            uint8_t pad = mode & 0x0F;
            uint8_t hid = (mode >> 4) & 0x0F;
            const EVP_MD *md = (hid == 1) ? EVP_sha384() : (hid == 2 ? EVP_sha512() : EVP_sha256());
            off = 1;
            uint32_t bits = read_u32(in_buf, &off);
            const uint8_t *msg = in_buf + off; size_t mlen = len - off;
            EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
            EVP_PKEY *pkey = NULL;
            EVP_PKEY_keygen_init(kctx);
            EVP_PKEY_CTX_set_rsa_keygen_bits(kctx, (int)bits);
            EVP_PKEY_keygen(kctx, &pkey);
            EVP_PKEY_CTX_free(kctx);
            uint8_t spki[1024]; uint8_t *sp = spki;
            int spki_len = i2d_PUBKEY(pkey, &sp);
            EVP_MD_CTX *mctx = EVP_MD_CTX_new();
            EVP_PKEY_CTX *sctx = NULL;
            if (EVP_DigestSignInit(mctx, &sctx, md, NULL, pkey) != 1) die("rsa init");
            if (pad == 1) {
                EVP_PKEY_CTX_set_rsa_padding(sctx, RSA_PKCS1_PSS_PADDING);
                EVP_PKEY_CTX_set_rsa_pss_saltlen(sctx, RSA_PSS_SALTLEN_DIGEST);
            }
            size_t siglen = 1024; uint8_t sig[1024];
            if (EVP_DigestSign(mctx, sig, &siglen, msg, mlen) != 1) die("rsa sign");
            EVP_MD_CTX_free(mctx); EVP_PKEY_free(pkey);
            uint32_t sl = (uint32_t)spki_len, gl = (uint32_t)siglen;
            memcpy(out_buf, &sl, 4); memcpy(out_buf + 4, spki, sl);
            memcpy(out_buf + 4 + sl, &gl, 4); memcpy(out_buf + 8 + sl, sig, gl);
            write_reply(0, out_buf, 8 + sl + gl);
        } else if (op == 20) {
            uint8_t variant = in_buf[0];
            const char *alg = (variant == 0) ? "ML-KEM-512"
                            : (variant == 1 ? "ML-KEM-768" : "ML-KEM-1024");
            off = 1;
            const uint8_t *seed64 = in_buf + off; off += 64;
            uint32_t rct_len = read_u32(in_buf, &off);
            const uint8_t *rct = in_buf + off;
            EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL);
            EVP_PKEY *pkey = NULL;
            OSSL_PARAM kparams[] = {
                OSSL_PARAM_construct_octet_string(
                    OSSL_PKEY_PARAM_ML_KEM_SEED, (void *)seed64, 64),
                OSSL_PARAM_construct_end()
            };
            if (EVP_PKEY_keygen_init(kctx) != 1
                || EVP_PKEY_CTX_set_params(kctx, kparams) != 1
                || EVP_PKEY_generate(kctx, &pkey) != 1) die("mlkem keygen");
            EVP_PKEY_CTX_free(kctx);

            size_t ek_len = 2048; uint8_t ek[2048];
            if (EVP_PKEY_get_octet_string_param(
                    pkey, OSSL_PKEY_PARAM_PUB_KEY, ek, sizeof(ek), &ek_len) != 1)
                die("mlkem ek");

            EVP_PKEY_CTX *ectx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
            size_t ct_len = 2048, ss_len = 32; uint8_t ct[2048], ss[32];
            if (EVP_PKEY_encapsulate_init(ectx, NULL) != 1
                || EVP_PKEY_encapsulate(ectx, ct, &ct_len, ss, &ss_len) != 1)
                die("mlkem enc");
            EVP_PKEY_CTX_free(ectx);

            EVP_PKEY_CTX *dctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
            size_t dss_len = 32; uint8_t dss[32];
            if (EVP_PKEY_decapsulate_init(dctx, NULL) != 1
                || EVP_PKEY_decapsulate(dctx, dss, &dss_len, rct, rct_len) != 1)
                die("mlkem dec");
            EVP_PKEY_CTX_free(dctx);
            EVP_PKEY_free(pkey);

            uint32_t el = (uint32_t)ek_len, cl = (uint32_t)ct_len;
            size_t p = 0;
            memcpy(out_buf + p, &el, 4); p += 4;
            memcpy(out_buf + p, ek, el); p += el;
            memcpy(out_buf + p, &cl, 4); p += 4;
            memcpy(out_buf + p, ct, cl); p += cl;
            memcpy(out_buf + p, ss, 32); p += 32;
            memcpy(out_buf + p, dss, 32); p += 32;
            write_reply(0, out_buf, (uint32_t)p);
        } else if (op == 22) {
            uint8_t variant = in_buf[0];
            const char *alg = (variant == 0) ? "ML-DSA-44"
                            : (variant == 1 ? "ML-DSA-65" : "ML-DSA-87");
            off = 1;
            const uint8_t *seed32 = in_buf + off; off += 32;
            uint32_t ctx_len = read_u32(in_buf, &off);
            const uint8_t *ctx_str = in_buf + off; off += ctx_len;
            uint32_t rsig_len = read_u32(in_buf, &off);
            const uint8_t *rsig = in_buf + off; off += rsig_len;
            const uint8_t *msg = in_buf + off; size_t mlen = len - off;

            EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL);
            EVP_PKEY *pkey = NULL;
            OSSL_PARAM kparams[] = {
                OSSL_PARAM_construct_octet_string(
                    OSSL_PKEY_PARAM_ML_DSA_SEED, (void *)seed32, 32),
                OSSL_PARAM_construct_end()
            };
            if (EVP_PKEY_keygen_init(kctx) != 1
                || EVP_PKEY_CTX_set_params(kctx, kparams) != 1
                || EVP_PKEY_generate(kctx, &pkey) != 1) die("mldsa keygen");
            EVP_PKEY_CTX_free(kctx);

            size_t pk_len = 4096; uint8_t pk[4096];
            if (EVP_PKEY_get_octet_string_param(
                    pkey, OSSL_PKEY_PARAM_PUB_KEY, pk, sizeof(pk), &pk_len) != 1)
                die("mldsa pk");

            EVP_PKEY_CTX *sctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
            EVP_SIGNATURE *sigalg = EVP_SIGNATURE_fetch(NULL, alg, NULL);
            int det = 1;
            OSSL_PARAM sparams[] = {
                OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_DETERMINISTIC, &det),
                OSSL_PARAM_construct_octet_string(
                    OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void *)ctx_str, ctx_len),
                OSSL_PARAM_construct_end()
            };
            size_t sig_len = 8192; uint8_t sig[8192];
            if (EVP_PKEY_sign_message_init(sctx, sigalg, sparams) != 1
                || EVP_PKEY_sign(sctx, sig, &sig_len, msg, mlen) != 1) die("mldsa sign");
            EVP_PKEY_CTX_free(sctx);

            EVP_PKEY_CTX *vctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
            OSSL_PARAM vparams[] = {
                OSSL_PARAM_construct_octet_string(
                    OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void *)ctx_str, ctx_len),
                OSSL_PARAM_construct_end()
            };
            uint8_t vok = 0;
            if (EVP_PKEY_verify_message_init(vctx, sigalg, vparams) == 1
                && EVP_PKEY_verify(vctx, rsig, rsig_len, msg, mlen) == 1) {
                vok = 1;
            }
            EVP_PKEY_CTX_free(vctx); EVP_SIGNATURE_free(sigalg); EVP_PKEY_free(pkey);

            uint32_t pl = (uint32_t)pk_len, sl = (uint32_t)sig_len;
            size_t p = 0;
            memcpy(out_buf + p, &pl, 4); p += 4;
            memcpy(out_buf + p, pk, pl); p += pl;
            memcpy(out_buf + p, &sl, 4); p += 4;
            memcpy(out_buf + p, sig, sl); p += sl;
            out_buf[p++] = vok;
            write_reply(0, out_buf, (uint32_t)p);
        } else if (op == 24) {
            // X25519MLKEM768 encapsulate to carbyne's 1216B RFC 10024 wire PK -> 1120B ct || 64B ss
            EVP_PKEY *pub = EVP_PKEY_new_raw_public_key_ex(
                NULL, "X25519MLKEM768", NULL, in_buf, len);
            if (!pub) die("x25519mlkem768 pub import");
            EVP_PKEY_CTX *ectx = EVP_PKEY_CTX_new_from_pkey(NULL, pub, NULL);
            size_t ct_len = 2048, ss_len = 128;
            uint8_t ct[2048], ss[128];
            if (!ectx || EVP_PKEY_encapsulate_init(ectx, NULL) != 1
                || EVP_PKEY_encapsulate(ectx, ct, &ct_len, ss, &ss_len) != 1)
                die("x25519mlkem768 encaps");
            EVP_PKEY_CTX_free(ectx); EVP_PKEY_free(pub);
            if (ct_len != 1120 || ss_len != 64) die("x25519mlkem768 sizes");
            memcpy(out_buf, ct, 1120);
            memcpy(out_buf + 1120, ss, 64);
            write_reply(0, out_buf, 1184);
        } else if (op == 25) {
            // X25519MLKEM768 OpenSSL keygen -> returns 1216B wire PK (saves kp in g_hyb_kp)
            if (g_hyb_kp) { EVP_PKEY_free(g_hyb_kp); g_hyb_kp = NULL; }
            g_hyb_kp = EVP_PKEY_Q_keygen(NULL, NULL, "X25519MLKEM768");
            if (!g_hyb_kp) die("x25519mlkem768 keygen");
            uint8_t *pub = NULL;
            size_t pub_len = EVP_PKEY_get1_encoded_public_key(g_hyb_kp, &pub);
            if (pub_len != 1216) die("x25519mlkem768 pub_len");
            memcpy(out_buf, pub, pub_len);
            OPENSSL_free(pub);
            write_reply(0, out_buf, (uint32_t)pub_len);
        } else if (op == 26) {
            // X25519MLKEM768 OpenSSL decapsulate carbyne's 1120B wire CT -> 64B ss
            if (!g_hyb_kp) die("x25519mlkem768 missing kp");
            EVP_PKEY_CTX *dctx = EVP_PKEY_CTX_new_from_pkey(NULL, g_hyb_kp, NULL);
            size_t ss_len = 128; uint8_t ss[128];
            if (!dctx || EVP_PKEY_decapsulate_init(dctx, NULL) != 1
                || EVP_PKEY_decapsulate(dctx, ss, &ss_len, in_buf, len) != 1)
                die("x25519mlkem768 decaps");
            EVP_PKEY_CTX_free(dctx);
            if (ss_len != 64) die("x25519mlkem768 ss_len");
            write_reply(0, ss, 64);
        } else if (op == 27) {
            // Export X.509 SPKI DER + raw PK for Ed25519 (0) / ML-DSA-44/65/87 (1/2/3)
            const char *algs[4] = {"ED25519", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"};
            uint8_t a = in_buf[0];
            EVP_PKEY *kp = EVP_PKEY_Q_keygen(NULL, NULL, algs[a & 3]);
            if (!kp) die("spki keygen");
            uint8_t raw_pk[4096]; size_t raw_len = sizeof(raw_pk);
            if (EVP_PKEY_get_raw_public_key(kp, raw_pk, &raw_len) != 1) die("spki raw_pk");
            uint8_t *spki = NULL;
            int spki_len = i2d_PUBKEY(kp, &spki);
            EVP_PKEY_free(kp);
            if (spki_len <= 0) die("i2d_PUBKEY");
            uint32_t sl = (uint32_t)spki_len, rl = (uint32_t)raw_len;
            size_t p = 0;
            memcpy(out_buf + p, &sl, 4); p += 4;
            memcpy(out_buf + p, spki, sl); p += sl;
            memcpy(out_buf + p, &rl, 4); p += 4;
            memcpy(out_buf + p, raw_pk, rl); p += rl;
            OPENSSL_free(spki);
            write_reply(0, out_buf, (uint32_t)p);
        } else if (op == 28) {
            // Fresh ECDSA-P384 keygen + SHA-384 DER sign -> spki + sig
            EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
            EVP_PKEY *pkey = NULL;
            EVP_PKEY_keygen_init(kctx);
            EVP_PKEY_CTX_set_ec_paramgen_curve_nid(kctx, NID_secp384r1);
            EVP_PKEY_keygen(kctx, &pkey);
            EVP_PKEY_CTX_free(kctx);
            uint8_t spki[256]; uint8_t *sp = spki;
            int spki_len = i2d_PUBKEY(pkey, &sp);
            EVP_MD_CTX *mctx = EVP_MD_CTX_new();
            size_t siglen = 160; uint8_t sig[160];
            if (EVP_DigestSignInit(mctx, NULL, EVP_sha384(), NULL, pkey) != 1) die("p384 init");
            if (EVP_DigestSign(mctx, sig, &siglen, in_buf, len) != 1) die("p384 sign");
            EVP_MD_CTX_free(mctx); EVP_PKEY_free(pkey);
            uint32_t sl = (uint32_t)spki_len, gl = (uint32_t)siglen;
            memcpy(out_buf, &sl, 4); memcpy(out_buf + 4, spki, sl);
            memcpy(out_buf + 4 + sl, &gl, 4); memcpy(out_buf + 8 + sl, sig, gl);
            write_reply(0, out_buf, 8 + sl + gl);
        } else {
            write_reply(1, NULL, 0);
        }
    }
}
"""

GO_ORACLE_SRC: Final[str] = r"""package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
)

type Case struct {
	MlKem768Seed  string `json:"mlkem768_seed"`
	MlKem1024Seed string `json:"mlkem1024_seed"`
	EdSeed        string `json:"ed_seed"`
	EdMsg         string `json:"ed_msg"`
	XScalar       string `json:"x_scalar"`
	XPeer         string `json:"x_peer"`
	AesKey        string `json:"aes_key"`
	AesIv         string `json:"aes_iv"`
	AesAad        string `json:"aes_aad"`
	AesPt         string `json:"aes_pt"`
	HkdfSalt      string `json:"hkdf_salt"`
	HkdfIkm       string `json:"hkdf_ikm"`
	HkdfInfo      string `json:"hkdf_info"`
	Sha3Data      string `json:"sha3_data"`
	P256Sk        string `json:"p256_sk"`
	P256PeerSec1  string `json:"p256_peer_sec1"`
	P256CarbyneSpki string `json:"p256_carbyne_spki"`
	P256CarbyneSig  string `json:"p256_carbyne_sig"`
	P384Sk        string `json:"p384_sk"`
	P384PeerSec1  string `json:"p384_peer_sec1"`
	P384CarbyneSpki string `json:"p384_carbyne_spki"`
	P384CarbyneSig  string `json:"p384_carbyne_sig"`
}

type Out struct {
	MlKem768Ek  string `json:"mlkem768_ek"`
	MlKem768Ct  string `json:"mlkem768_ct"`
	MlKem768Ss  string `json:"mlkem768_ss"`
	MlKem1024Ek string `json:"mlkem1024_ek"`
	MlKem1024Ct string `json:"mlkem1024_ct"`
	MlKem1024Ss string `json:"mlkem1024_ss"`
	EdPk        string `json:"ed_pk"`
	EdSig       string `json:"ed_sig"`
	XShared     string `json:"x_shared"`
	AesCtTag    string `json:"aes_ct_tag"`
	HkdfOut     string `json:"hkdf_out"`
	Sha3_256    string `json:"sha3_256"`
	Shake256_64 string `json:"shake256_64"`
	P256Ecdh    string `json:"p256_ecdh"`
	P256GoSpki  string `json:"p256_go_spki"`
	P256GoSig   string `json:"p256_go_sig"`
	P384Ecdh    string `json:"p384_ecdh"`
	P384GoSpki  string `json:"p384_go_spki"`
	P384GoSig   string `json:"p384_go_sig"`
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func main() {
	var cases []Case
	if err := json.NewDecoder(os.Stdin).Decode(&cases); err != nil {
		panic(err)
	}
	outs := make([]Out, len(cases))
	for i, c := range cases {
		dk768, err := mlkem.NewDecapsulationKey768(mustHex(c.MlKem768Seed))
		if err != nil {
			panic(err)
		}
		ek768 := dk768.EncapsulationKey()
		ss768, ct768 := ek768.Encapsulate()

		dk1024, err := mlkem.NewDecapsulationKey1024(mustHex(c.MlKem1024Seed))
		if err != nil {
			panic(err)
		}
		ek1024 := dk1024.EncapsulationKey()
		ss1024, ct1024 := ek1024.Encapsulate()

		edPriv := ed25519.NewKeyFromSeed(mustHex(c.EdSeed))
		edPub := edPriv.Public().(ed25519.PublicKey)
		edSig := ed25519.Sign(edPriv, mustHex(c.EdMsg))

		xPriv, err := ecdh.X25519().NewPrivateKey(mustHex(c.XScalar))
		if err != nil {
			panic(err)
		}
		xPub, err := ecdh.X25519().NewPublicKey(mustHex(c.XPeer))
		if err != nil {
			panic(err)
		}
		xShared, err := xPriv.ECDH(xPub)
		if err != nil {
			panic(err)
		}

		blk, err := aes.NewCipher(mustHex(c.AesKey))
		if err != nil {
			panic(err)
		}
		gcm, err := cipher.NewGCM(blk)
		if err != nil {
			panic(err)
		}
		ctTag := gcm.Seal(nil, mustHex(c.AesIv), mustHex(c.AesPt), mustHex(c.AesAad))

		hkdfOut, err := hkdf.Key(
			sha256.New, mustHex(c.HkdfIkm), mustHex(c.HkdfSalt), string(mustHex(c.HkdfInfo)), 42,
		)
		if err != nil {
			panic(err)
		}

		s3 := sha3.Sum256(mustHex(c.Sha3Data))
		sh := sha3.NewSHAKE256()
		_, _ = sh.Write(mustHex(c.Sha3Data))
		shOut := make([]byte, 64)
		_, _ = sh.Read(shOut)

		// Verify carbyne's ECDSA-P256 SPKI + DER sig and cross-check P-256 ECDH + Go -> carbyne!
		msgBytes := mustHex(c.EdMsg)
		h256 := sha256.Sum256(msgBytes)
		pub256Any, err := x509.ParsePKIXPublicKey(mustHex(c.P256CarbyneSpki))
		if err != nil {
			panic(err)
		}
		if !ecdsa.VerifyASN1(pub256Any.(*ecdsa.PublicKey), h256[:], mustHex(c.P256CarbyneSig)) {
			panic("Go failed to verify carbyne ECDSA-P256 signature")
		}
		p256DhSk, err := ecdh.P256().NewPrivateKey(mustHex(c.P256Sk))
		if err != nil {
			panic(err)
		}
		p256DhPeer, err := ecdh.P256().NewPublicKey(mustHex(c.P256PeerSec1))
		if err != nil {
			panic(err)
		}
		p256Shared, err := p256DhSk.ECDH(p256DhPeer)
		if err != nil {
			panic(err)
		}
		goPriv256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			panic(err)
		}
		goSpki256, err := x509.MarshalPKIXPublicKey(&goPriv256.PublicKey)
		if err != nil {
			panic(err)
		}
		goSig256, err := ecdsa.SignASN1(rand.Reader, goPriv256, h256[:])
		if err != nil {
			panic(err)
		}

		// Verify carbyne's ECDSA-P384 SPKI + DER sig and cross-check P-384 ECDH + Go -> carbyne!
		h384 := sha512.Sum384(msgBytes)
		pub384Any, err := x509.ParsePKIXPublicKey(mustHex(c.P384CarbyneSpki))
		if err != nil {
			panic(err)
		}
		if !ecdsa.VerifyASN1(pub384Any.(*ecdsa.PublicKey), h384[:], mustHex(c.P384CarbyneSig)) {
			panic("Go failed to verify carbyne ECDSA-P384 signature")
		}
		p384DhSk, err := ecdh.P384().NewPrivateKey(mustHex(c.P384Sk))
		if err != nil {
			panic(err)
		}
		p384DhPeer, err := ecdh.P384().NewPublicKey(mustHex(c.P384PeerSec1))
		if err != nil {
			panic(err)
		}
		p384Shared, err := p384DhSk.ECDH(p384DhPeer)
		if err != nil {
			panic(err)
		}
		goPriv384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			panic(err)
		}
		goSpki384, err := x509.MarshalPKIXPublicKey(&goPriv384.PublicKey)
		if err != nil {
			panic(err)
		}
		goSig384, err := ecdsa.SignASN1(rand.Reader, goPriv384, h384[:])
		if err != nil {
			panic(err)
		}

		outs[i] = Out{
			MlKem768Ek:  hex.EncodeToString(ek768.Bytes()),
			MlKem768Ct:  hex.EncodeToString(ct768),
			MlKem768Ss:  hex.EncodeToString(ss768),
			MlKem1024Ek: hex.EncodeToString(ek1024.Bytes()),
			MlKem1024Ct: hex.EncodeToString(ct1024),
			MlKem1024Ss: hex.EncodeToString(ss1024),
			EdPk:        hex.EncodeToString(edPub),
			EdSig:       hex.EncodeToString(edSig),
			XShared:     hex.EncodeToString(xShared),
			AesCtTag:    hex.EncodeToString(ctTag),
			HkdfOut:     hex.EncodeToString(hkdfOut),
			Sha3_256:    hex.EncodeToString(s3[:]),
			Shake256_64: hex.EncodeToString(shOut),
			P256Ecdh:    hex.EncodeToString(p256Shared),
			P256GoSpki:  hex.EncodeToString(goSpki256),
			P256GoSig:   hex.EncodeToString(goSig256),
			P384Ecdh:    hex.EncodeToString(p384Shared),
			P384GoSpki:  hex.EncodeToString(goSpki384),
			P384GoSig:   hex.EncodeToString(goSig384),
		}
	}
	if err := json.NewEncoder(os.Stdout).Encode(outs); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
"""


def _build_darwin_oracle_binary() -> Path:
    res = run_cmd(
        [
            "bash",
            "./scripts/with-nix-env.sh",
            "default",
            "clang",
            "cargo",
            "build",
            "--profile",
            "profiling",
            "-p",
            "carbyne-crypto",
            "--target",
            DARWIN_TARGET,
            "--example",
            "crypto_oracle",
            "--message-format=json-render-diagnostics",
        ]
    )
    bins = parse_cargo_binaries(res.stdout, target_triple=DARWIN_TARGET)
    oracle = bins.get("crypto_oracle")
    if oracle is None or not oracle.is_file():
        raise ScriptError("failed to locate Darwin crypto_oracle binary")
    return oracle


def _build_oracle_binaries() -> tuple[Path, Path]:
    cmd = [
        "bash",
        "./scripts/with-nix-env.sh",
        "default",
        "mold",
        "cargo",
        "build",
        "--profile",
        "profiling",
        "-p",
        "carbyne-crypto",
        "--target",
        "x86_64-unknown-linux-gnu",
        "--target",
        "aarch64-unknown-linux-gnu",
        "--example",
        "crypto_oracle",
    ]

    res = subprocess.run(cmd, cwd=REPO_ROOT, check=False)
    _expect(res.returncode == 0, "failed to build x86_64 + aarch64 crypto_oracle examples")
    return ORACLE_BIN, ARM64_ORACLE_BIN


def _gate1_wycheproof(*, is_darwin: bool = False) -> None:
    print("[Gate 1] NIST/RFC/FIPS 203/204 + Project Wycheproof adversarial vectors...")
    linker_probe = "clang" if is_darwin else "mold"
    target = DARWIN_TARGET if is_darwin else "x86_64-unknown-linux-gnu"
    cmd = [
        "bash",
        "./scripts/with-nix-env.sh",
        "default",
        linker_probe,
        "cargo",
        "test",
        "--profile",
        "fast-opt",
        "-p",
        "carbyne-crypto",
        "--target",
        target,
        "--tests",
    ]

    res = subprocess.run(cmd, cwd=REPO_ROOT, check=False)
    _expect(res.returncode == 0, "Gate 1 (crypto_suite) failed")
    print("  PASS: crypto_suite (NIST/RFC/FIPS + Wycheproof adversarial suite)")


def _find_openssl_flags() -> list[str]:
    inc_dir = require_env_path("CARBYNE_OPENSSL_INCLUDE_DIR")
    lib_dir = require_env_path("CARBYNE_OPENSSL_LIB_DIR")
    _expect(
        (inc_dir / "openssl" / "evp.h").is_file(),
        f"OpenSSL headers not found under $CARBYNE_OPENSSL_INCLUDE_DIR ({inc_dir})",
    )

    return [
        f"-I{inc_dir}",
        f"-L{lib_dir}",
        f"-Wl,-rpath,{lib_dir}",
        "-lcrypto",
    ]


def _resolve_llvm_objdump() -> str:
    rustc = require_tool("rustc")
    sysroot = Path(run_cmd([rustc, "--print", "sysroot"]).stdout.strip())
    vv_out = run_cmd([rustc, "-vV"]).stdout
    host_triple = ""

    for line in vv_out.splitlines():
        if line.startswith("host: "):
            host_triple = line.removeprefix("host: ").strip()
            break

    if not host_triple:
        raise ScriptError("failed to parse host triple from `rustc -vV`")

    objdump = sysroot / "lib" / "rustlib" / host_triple / "bin" / "llvm-objdump"
    if not objdump.is_file() or not os.access(objdump, os.X_OK):
        raise ScriptError(f"missing executable llvm-objdump in Rust sysroot: {objdump}")

    return str(objdump)


def _tool_version_line(cmd: list[str]) -> str:
    return run_cmd(cmd).stdout.strip().splitlines()[0]


def _diff_python(carbyne: OracleClient, rng: random.Random) -> None:
    py_cases = 0
    lengths = (
        0,
        1,
        7,
        15,
        16,
        31,
        32,
        63,
        64,
        65,
        127,
        128,
        511,
        1024,
        1025,
        4096,
        8192,
        9216,
        16385,
    )

    for length in lengths:
        data = rng.randbytes(length)
        _expect(carbyne.call(1, data) == (0, hashlib.sha256(data).digest()), "sha256 mismatch")
        _expect(carbyne.call(2, data) == (0, hashlib.sha384(data).digest()), "sha384 mismatch")
        _expect(carbyne.call(3, data) == (0, hashlib.sha512(data).digest()), "sha512 mismatch")
        _expect(carbyne.call(4, data) == (0, hashlib.sha3_256(data).digest()), "sha3_256 mismatch")
        _expect(carbyne.call(5, data) == (0, hashlib.sha3_512(data).digest()), "sha3_512 mismatch")
        xlen = rng.choice([0, 1, 32, 64, 168, 257])

        _expect(
            carbyne.call(6, struct.pack("<I", xlen) + data)
            == (0, hashlib.shake_128(data).digest(xlen)),
            "shake128 mismatch",
        )

        _expect(
            carbyne.call(7, struct.pack("<I", xlen) + data)
            == (0, hashlib.shake_256(data).digest(xlen)),
            "shake256 mismatch",
        )

        b2_out = rng.choice([1, 16, 32, 64])
        b2_key = rng.randbytes(rng.choice([0, 16, 32, 64]))
        _expect(
            carbyne.call(8, bytes([b2_out, len(b2_key)]) + b2_key + data)
            == (0, hashlib.blake2b(data, digest_size=b2_out, key=b2_key).digest()),
            "blake2b mismatch",
        )

        _expect(carbyne.call(9, b"\x00" + data) == (0, _blake3_ref(data)), "blake3 mismatch")
        hkey = rng.randbytes(rng.choice([0, 1, 32, 64, 100]))
        _expect(
            carbyne.call(10, struct.pack("<I", len(hkey)) + hkey + data)
            == (0, hmac.new(hkey, data, hashlib.sha256).digest()),
            "hmac-sha256 mismatch",
        )

        py_cases += 10

    for _ in range(10):
        key = rng.randbytes(32)
        msg = rng.randbytes(rng.randint(0, 10_000))
        kw = list(struct.unpack("<8I", key))

        _expect(
            carbyne.call(9, b"\x01" + key + msg) == (0, _blake3_ref(msg, kw, _B3_KEYED)),
            "blake3 keyed mismatch",
        )

        ctx_s = f"carbyne-ctx-{rng.randint(0, 9999)}".encode()
        ctx_k = list(struct.unpack("<8I", _blake3_ref(ctx_s, list(_B3_IV), _B3_DERIVE_CTX)))
        _expect(
            carbyne.call(9, bytes([2, len(ctx_s)]) + ctx_s + msg)
            == (0, _blake3_ref(msg, ctx_k, _B3_DERIVE_KEY)),
            "blake3 derive_key mismatch",
        )

        py_cases += 2

    print(f"  PASS: Python 3.14 + BLAKE3 spec ({py_cases} differential cases, 0 mismatches)")


def _diff_openssl_classical(carbyne: OracleClient, ossl: OracleClient, rng: random.Random) -> int:
    cases = 0
    for t_c, m_c, p_c, olen in ((1, 32, 1, 32), (2, 64, 2, 32), (3, 128, 4, 64)):
        pwd = rng.randbytes(rng.randint(1, 40))
        salt = rng.randbytes(rng.randint(8, 24))
        req = struct.pack("<5I", t_c, m_c, p_c, olen, len(pwd)) + pwd + salt
        _expect(carbyne.call(12, req) == ossl.call(12, req), "Argon2id mismatch vs OpenSSL")
        cases += 1

    cc_lens = [0, 1, 15, 16, 17, 63, 64, 65, 255, 511, 512, 513, 1024, 4096] + [
        rng.randint(0, 2048) for _ in range(36)
    ]

    for length in cc_lens:
        key = rng.randbytes(32)
        nonce = rng.randbytes(12)
        aad = rng.randbytes(rng.choice([0, 1, 15, 16, 17, 73]))
        pt = rng.randbytes(length)
        req = key + nonce + struct.pack("<I", len(aad)) + aad + pt
        _expect(carbyne.call(13, req) == ossl.call(13, req), "ChaCha20-Poly1305 mismatch")
        cases += 1

    for length in (0, 1, 15, 16, 63, 64, 65, 128, 256, 512, 1025):
        key = rng.randbytes(32)
        nonce24 = rng.randbytes(24)
        aad = rng.randbytes(rng.choice([0, 1, 16, 41]))
        pt = rng.randbytes(length)
        st, r_xout = carbyne.call(29, key + nonce24 + struct.pack("<I", len(aad)) + aad + pt)
        _expect(st == 0, "carbyne XChaCha20-Poly1305 failed")
        ref_subkey = _hchacha20_ref(key, nonce24[:16])
        _expect(r_xout[:32] == ref_subkey, "HChaCha20 subkey mismatch vs spec")
        subnonce = b"\x00\x00\x00\x00" + nonce24[16:24]
        st_o, o_ct_tag = ossl.call(
            13, ref_subkey + subnonce + struct.pack("<I", len(aad)) + aad + pt
        )

        _expect(st_o == 0 and r_xout[32:] == o_ct_tag, "XChaCha20-Poly1305 mismatch vs OpenSSL")
        cases += 1

    for iv_len in (1, 8, 12, 16, 60):
        for length in (0, 1, 15, 16, 17, 63, 64, 128, 255, 256, 257, 511, 512, 513, 1025):
            iv = rng.randbytes(iv_len)
            aad = rng.randbytes(rng.choice([0, 1, 16, 33]))
            pt = rng.randbytes(length)
            tail = struct.pack("<I", iv_len) + iv + struct.pack("<I", len(aad)) + aad + pt
            req256 = rng.randbytes(32) + tail
            _expect(carbyne.call(14, req256) == ossl.call(14, req256), "AES-256-GCM mismatch")
            req128 = rng.randbytes(16) + tail
            _expect(carbyne.call(15, req128) == ossl.call(15, req128), "AES-128-GCM mismatch")
            cases += 2

    for _ in range(25):
        req = rng.randbytes(64)
        _expect(carbyne.call(16, req) == ossl.call(16, req), "X25519 mismatch vs OpenSSL")
        cases += 1

    ed_lens = [0, 1, 31, 32, 64, 127, 500] + [rng.randint(0, 1024) for _ in range(18)]
    for length in ed_lens:
        req = rng.randbytes(32) + rng.randbytes(length)
        _expect(carbyne.call(17, req) == ossl.call(17, req), "Ed25519 mismatch vs OpenSSL")
        cases += 1

    return cases + _diff_openssl_ecdsa_rsa(carbyne, ossl, rng)


def _diff_openssl_ecdsa_rsa(carbyne: OracleClient, ossl: OracleClient, rng: random.Random) -> int:
    cases = 0
    for _ in range(15):
        msg = rng.randbytes(rng.randint(0, 512))
        st, resp = ossl.call(18, msg)
        _expect(st == 0, "openssl ecdsa sign failed")
        (spki_len,) = struct.unpack("<I", resp[:4])
        spki = resp[4 : 4 + spki_len]
        (sig_len,) = struct.unpack("<I", resp[4 + spki_len : 8 + spki_len])
        sig = resp[8 + spki_len : 8 + spki_len + sig_len]
        ver = struct.pack("<I", spki_len) + spki + struct.pack("<I", sig_len) + sig + msg
        _expect(carbyne.call(18, ver) == (0, b""), "ECDSA-P256 verify failed")
        cases += 1

    for _ in range(10):
        msg = rng.randbytes(rng.randint(0, 512))
        st, resp = ossl.call(28, msg)
        _expect(st == 0, "openssl ecdsa-p384 sign failed")
        (spki_len,) = struct.unpack("<I", resp[:4])
        spki = resp[4 : 4 + spki_len]
        (sig_len,) = struct.unpack("<I", resp[4 + spki_len : 8 + spki_len])
        sig = resp[8 + spki_len : 8 + spki_len + sig_len]
        ver = struct.pack("<I", spki_len) + spki + struct.pack("<I", sig_len) + sig + msg
        _expect(carbyne.call(27, ver) == (0, b""), "ECDSA-P384 verify failed")
        bad_ver = (
            struct.pack("<I", spki_len) + spki + struct.pack("<I", sig_len) + sig + msg + b"\x00"
        )

        _expect(carbyne.call(27, bad_ver)[0] != 0, "ECDSA-P384 accepted tampered msg")
        cases += 2

    for bits in (2048, 3072):
        for hid in (0, 1, 2):
            for pad in (0, 1):
                mode = (hid << 4) | pad
                msg = rng.randbytes(rng.randint(0, 256))
                st, resp = ossl.call(19, bytes([mode]) + struct.pack("<I", bits) + msg)
                _expect(st == 0, "openssl rsa sign failed")
                (spki_len,) = struct.unpack("<I", resp[:4])
                spki = resp[4 : 4 + spki_len]
                (sig_len,) = struct.unpack("<I", resp[4 + spki_len : 8 + spki_len])
                sig = resp[8 + spki_len : 8 + spki_len + sig_len]

                ver = (
                    bytes([mode])
                    + struct.pack("<I", spki_len)
                    + spki
                    + struct.pack("<I", sig_len)
                    + sig
                    + msg
                )

                _expect(
                    carbyne.call(19, ver) == (0, b""), f"RSA-{bits} mode={mode:#x} verify failed"
                )

                cases += 1

    return cases


def _diff_openssl_mlkem(carbyne: OracleClient, ossl: OracleClient, rng: random.Random) -> int:
    cases = 0
    for variant in (0, 1, 2):
        ek_l = _MLKEM_EK_LENS[variant]
        ct_l = _MLKEM_CT_LENS[variant]
        for _ in range(10):
            d = rng.randbytes(32)
            z = rng.randbytes(32)
            m = rng.randbytes(32)
            st, r_out = carbyne.call(20, bytes([variant]) + d + z + m)
            _expect(st == 0, "carbyne mlkem failed")
            r_ek, r_ct, r_ss = r_out[:ek_l], r_out[ek_l : ek_l + ct_l], r_out[ek_l + ct_l :]

            st, o_out = ossl.call(20, bytes([variant]) + d + z + struct.pack("<I", ct_l) + r_ct)
            _expect(st == 0, "openssl mlkem failed")
            off = 0
            (o_ek_l,) = struct.unpack("<I", o_out[off : off + 4])
            off += 4
            o_ek = o_out[off : off + o_ek_l]
            off += o_ek_l
            (o_ct_l,) = struct.unpack("<I", o_out[off : off + 4])
            off += 4
            o_ct = o_out[off : off + o_ct_l]
            off += o_ct_l
            o_ss = o_out[off : off + 32]
            o_dec_r_ss = o_out[off + 32 : off + 64]

            _expect(r_ek == o_ek, f"ML-KEM variant {variant} EK mismatch")
            _expect(o_dec_r_ss == r_ss, f"ML-KEM variant {variant} OpenSSL decaps mismatch")
            st, r_dec_o_ss = carbyne.call(21, bytes([variant]) + d + z + o_ct)
            _expect(st == 0, "carbyne mlkem decaps status")
            _expect(r_dec_o_ss == o_ss, f"ML-KEM variant {variant} carbyne decaps mismatch")
            cases += 3

    return cases


def _diff_openssl_mldsa(carbyne: OracleClient, ossl: OracleClient, rng: random.Random) -> int:
    cases = 0
    for variant in (0, 1, 2):
        pk_l = _MLDSA_PK_LENS[variant]
        for ctx in (b"", b"carbyne-fips204-ctx"):
            for _ in range(3):
                seed = rng.randbytes(32)
                msg = rng.randbytes(rng.randint(0, 512))
                req_r = (
                    bytes([variant]) + seed + bytes(32) + struct.pack("<I", len(ctx)) + ctx + msg
                )

                st, r_out = carbyne.call(22, req_r)
                _expect(st == 0, "carbyne mldsa failed")
                r_pk, r_sig = r_out[:pk_l], r_out[pk_l:]

                req_o = (
                    bytes([variant])
                    + seed
                    + struct.pack("<I", len(ctx))
                    + ctx
                    + struct.pack("<I", len(r_sig))
                    + r_sig
                    + msg
                )

                st, o_out = ossl.call(22, req_o)
                _expect(st == 0, "openssl mldsa failed")
                off = 0
                (o_pk_l,) = struct.unpack("<I", o_out[off : off + 4])
                off += 4
                o_pk = o_out[off : off + o_pk_l]
                off += o_pk_l
                (o_sig_l,) = struct.unpack("<I", o_out[off : off + 4])
                off += 4
                o_sig = o_out[off : off + o_sig_l]
                off += o_sig_l
                vok = o_out[off]

                _expect(r_pk == o_pk, f"ML-DSA variant {variant} PK mismatch")
                _expect(r_sig == o_sig, f"ML-DSA variant {variant} det sig mismatch")
                _expect(vok == 1, f"ML-DSA variant {variant} OpenSSL verify failed")

                req_v = (
                    bytes([variant])
                    + struct.pack("<I", len(o_pk))
                    + o_pk
                    + struct.pack("<I", len(o_sig))
                    + o_sig
                    + struct.pack("<I", len(ctx))
                    + ctx
                    + msg
                )

                st, _ = carbyne.call(23, req_v)
                _expect(st == 0, f"ML-DSA variant {variant} carbyne verify failed")
                cases += 4

    return cases


def _diff_openssl_tls_pq(carbyne: OracleClient, ossl: OracleClient, rng: random.Random) -> int:
    cases = 0
    hyb_pk_len = 1216
    hyb_ct_len = 1120
    hyb_enc_len = hyb_ct_len + 64

    # Bidirectional RFC 10024 X25519MLKEM768 (0x11EC) wire interoperability:
    # 1) carbyne client (1216B PK) -> OpenSSL server (1120B CT + 64B SS) -> carbyne decaps (64B SS)
    # 2) OpenSSL client (1216B PK) -> carbyne server (1120B CT + 64B SS) -> OpenSSL decaps (64B SS)
    for _ in range(8):
        seeds = rng.randbytes(96)
        st, r_pk = carbyne.call(24, seeds)
        _expect(st == 0 and len(r_pk) == hyb_pk_len, "carbyne X25519MLKEM768 keygen")
        st, o_enc = ossl.call(24, r_pk)
        _expect(st == 0 and len(o_enc) == hyb_enc_len, "openssl X25519MLKEM768 encaps")
        o_ct, o_ss = o_enc[:hyb_ct_len], o_enc[hyb_ct_len:]
        st, r_ss = carbyne.call(24, seeds + o_ct)
        _expect(st == 0 and r_ss == o_ss, "X25519MLKEM768 carbyne->OpenSSL SS mismatch")

        st, o_pk = ossl.call(25, b"")
        _expect(st == 0 and len(o_pk) == hyb_pk_len, "openssl X25519MLKEM768 keygen")
        st, r_enc = carbyne.call(25, struct.pack("<Q", rng.getrandbits(64)) + o_pk)
        _expect(st == 0 and len(r_enc) == hyb_enc_len, "carbyne X25519MLKEM768 encaps")
        r_ct, r_ss2 = r_enc[:hyb_ct_len], r_enc[hyb_ct_len:]
        st, o_ss2 = ossl.call(26, r_ct)
        _expect(st == 0 and o_ss2 == r_ss2, "X25519MLKEM768 OpenSSL->carbyne SS mismatch")
        cases += 2

    # RFC 8410 Ed25519 & RFC 9881 ML-DSA-44/65/87 X.509 SPKI DER cross-parsing
    for alg in (0, 1, 2, 3):
        st, o_spki_rep = ossl.call(27, bytes([alg]))
        _expect(st == 0, f"openssl spki export alg={alg}")
        (sl,) = struct.unpack("<I", o_spki_rep[0:4])
        spki = o_spki_rep[4 : 4 + sl]
        (rl,) = struct.unpack("<I", o_spki_rep[4 + sl : 8 + sl])
        raw_pk = o_spki_rep[8 + sl : 8 + sl + rl]
        st, r_raw = carbyne.call(26, bytes([alg]) + spki)
        _expect(st == 0 and r_raw == raw_pk, f"SPKI DER parse mismatch alg={alg}")
        cases += 1

    return cases


def _diff_openssl_pqc(carbyne: OracleClient, ossl: OracleClient, rng: random.Random) -> int:
    return (
        _diff_openssl_mlkem(carbyne, ossl, rng)
        + _diff_openssl_mldsa(carbyne, ossl, rng)
        + _diff_openssl_tls_pq(carbyne, ossl, rng)
    )


def _diff_openssl(carbyne: OracleClient, rng: random.Random) -> None:
    cc = require_tool("clang" if platform.system() == "Darwin" else "gcc")
    openssl_bin = require_tool("openssl")
    ossl_ver = _tool_version_line([openssl_bin, "version"]).split()[:2]
    ossl_label = " ".join(ossl_ver)

    with tempfile.TemporaryDirectory(prefix="carbyne_ossl_") as td:
        td_path = Path(td)
        c_src = td_path / "ossl_oracle.c"
        c_bin = td_path / "ossl_oracle"
        c_src.write_text(OPENSSL_C_SRC)

        res = subprocess.run(
            [cc, "-O2", str(c_src), "-o", str(c_bin), *_find_openssl_flags()],
            capture_output=True,
            text=True,
            check=False,
        )

        if res.returncode != 0:
            raise ScriptError(f"failed to compile OpenSSL oracle:\n{res.stderr}")

        ossl = OracleClient(c_bin)
        try:
            total = _diff_openssl_classical(carbyne, ossl, rng)
            total += _diff_openssl_pqc(carbyne, ossl, rng)
        finally:
            ossl.close()

    print(f"  PASS: {ossl_label} C oracle ({total} bidirectional cases, 0 mismatches)")


def _diff_go(carbyne: OracleClient, rng: random.Random) -> None:  # noqa: PLR0915
    go_bin = require_tool("go")
    go_ver = _tool_version_line([go_bin, "version"]).split()[2]
    g256_sec1 = bytes.fromhex(
        "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
        "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
    )

    g384_sec1 = bytes.fromhex(
        "04aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7"
        "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f"
    )

    go_cases_in = []
    carbyne_ecdh_expected: list[tuple[bytes, bytes, bytes]] = []
    for _ in range(10):
        ed_msg = rng.randbytes(rng.randint(0, 512))
        p256_sk = bytes([rng.randint(1, 0x7F)]) + rng.randbytes(31)
        p256_peer_sk = bytes([rng.randint(1, 0x7F)]) + rng.randbytes(31)
        st, peer256_rep = carbyne.call(28, p256_peer_sk + g256_sec1 + struct.pack("<Q", 1) + b"")
        _expect(st == 0, "carbyne p256 peer keygen")
        (sp_l,) = struct.unpack("<I", peer256_rep[:4])
        p256_peer_sec1 = peer256_rep[4 + sp_l : 4 + sp_l + 65]

        st, r256 = carbyne.call(
            28, p256_sk + p256_peer_sec1 + struct.pack("<Q", rng.getrandbits(64)) + ed_msg
        )

        _expect(st == 0, "carbyne p256 sign/ecdh")
        (sp256_l,) = struct.unpack("<I", r256[:4])
        r256_spki = r256[4 : 4 + sp256_l]
        r256_ecdh = r256[4 + sp256_l + 65 : 4 + sp256_l + 97]
        (sig256_l,) = struct.unpack("<I", r256[4 + sp256_l + 97 : 8 + sp256_l + 97])
        r256_sig = r256[8 + sp256_l + 97 : 8 + sp256_l + 97 + sig256_l]

        p384_sk = bytes([rng.randint(1, 0x7F)]) + rng.randbytes(47)
        p384_peer_sk = bytes([rng.randint(1, 0x7F)]) + rng.randbytes(47)
        st, peer384_rep = carbyne.call(30, p384_peer_sk + g384_sec1 + struct.pack("<Q", 1) + b"")
        _expect(st == 0, "carbyne p384 peer keygen")
        (sp3_l,) = struct.unpack("<I", peer384_rep[:4])
        p384_peer_sec1 = peer384_rep[4 + sp3_l : 4 + sp3_l + 97]

        st, r384 = carbyne.call(
            30, p384_sk + p384_peer_sec1 + struct.pack("<Q", rng.getrandbits(64)) + ed_msg
        )

        _expect(st == 0, "carbyne p384 sign/ecdh")
        (sp384_l,) = struct.unpack("<I", r384[:4])
        r384_spki = r384[4 : 4 + sp384_l]
        r384_ecdh = r384[4 + sp384_l + 97 : 4 + sp384_l + 145]
        (sig384_l,) = struct.unpack("<I", r384[4 + sp384_l + 145 : 8 + sp384_l + 145])
        r384_sig = r384[8 + sp384_l + 145 : 8 + sp384_l + 145 + sig384_l]

        carbyne_ecdh_expected.append((ed_msg, r256_ecdh, r384_ecdh))
        go_cases_in.append(
            {
                "mlkem768_seed": rng.randbytes(64).hex(),
                "mlkem1024_seed": rng.randbytes(64).hex(),
                "ed_seed": rng.randbytes(32).hex(),
                "ed_msg": ed_msg.hex(),
                "x_scalar": rng.randbytes(32).hex(),
                "x_peer": rng.randbytes(32).hex(),
                "aes_key": rng.randbytes(32).hex(),
                "aes_iv": rng.randbytes(12).hex(),
                "aes_aad": rng.randbytes(rng.randint(0, 64)).hex(),
                "aes_pt": rng.randbytes(rng.randint(0, 1024)).hex(),
                "hkdf_salt": rng.randbytes(rng.randint(1, 32)).hex(),
                "hkdf_ikm": rng.randbytes(32).hex(),
                "hkdf_info": rng.randbytes(16).hex(),
                "sha3_data": rng.randbytes(rng.randint(0, 1024)).hex(),
                "p256_sk": p256_sk.hex(),
                "p256_peer_sec1": p256_peer_sec1.hex(),
                "p256_carbyne_spki": r256_spki.hex(),
                "p256_carbyne_sig": r256_sig.hex(),
                "p384_sk": p384_sk.hex(),
                "p384_peer_sec1": p384_peer_sec1.hex(),
                "p384_carbyne_spki": r384_spki.hex(),
                "p384_carbyne_sig": r384_sig.hex(),
            }
        )

    with tempfile.TemporaryDirectory(prefix="carbyne_go_") as gtd:
        gpath = Path(gtd) / "main.go"
        gpath.write_text(GO_ORACLE_SRC)
        gres = subprocess.run(
            [go_bin, "run", str(gpath)],
            input=json.dumps(go_cases_in),
            capture_output=True,
            text=True,
            check=False,
        )

        if gres.returncode != 0:
            raise ScriptError(f"Go differential oracle failed:\n{gres.stderr}")

        go_outs = json.loads(gres.stdout)

    go_checks = 0
    for cin, gout, (ed_msg, exp_ecdh256, exp_ecdh384) in zip(
        go_cases_in, go_outs, carbyne_ecdh_expected, strict=True
    ):
        _expect(bytes.fromhex(gout["p256_ecdh"]) == exp_ecdh256, "go p256 ecdh")
        _expect(bytes.fromhex(gout["p384_ecdh"]) == exp_ecdh384, "go p384 ecdh")
        go_spki256 = bytes.fromhex(gout["p256_go_spki"])
        go_sig256 = bytes.fromhex(gout["p256_go_sig"])

        ver256 = (
            struct.pack("<I", len(go_spki256))
            + go_spki256
            + struct.pack("<I", len(go_sig256))
            + go_sig256
            + ed_msg
        )

        _expect(carbyne.call(18, ver256) == (0, b""), "carbyne verify go p256 sig")

        go_spki384 = bytes.fromhex(gout["p384_go_spki"])
        go_sig384 = bytes.fromhex(gout["p384_go_sig"])
        ver384 = (
            struct.pack("<I", len(go_spki384))
            + go_spki384
            + struct.pack("<I", len(go_sig384))
            + go_sig384
            + ed_msg
        )

        _expect(carbyne.call(27, ver384) == (0, b""), "carbyne verify go p384 sig")
        go_checks += 6

        s768 = bytes.fromhex(cin["mlkem768_seed"])
        st, r_out = carbyne.call(20, b"\x01" + s768 + bytes(32))
        _expect(st == 0, "go mlkem768 status")
        _expect(r_out[:1184] == bytes.fromhex(gout["mlkem768_ek"]), "go mlkem768 ek")
        st, r_ss = carbyne.call(21, b"\x01" + s768 + bytes.fromhex(gout["mlkem768_ct"]))
        _expect(st == 0, "go mlkem768 dec status")
        _expect(r_ss == bytes.fromhex(gout["mlkem768_ss"]), "go mlkem768 ss")

        s1024 = bytes.fromhex(cin["mlkem1024_seed"])
        st, r_out = carbyne.call(20, b"\x02" + s1024 + bytes(32))
        _expect(st == 0, "go mlkem1024 status")
        _expect(r_out[:1568] == bytes.fromhex(gout["mlkem1024_ek"]), "go mlkem1024 ek")
        st, r_ss = carbyne.call(21, b"\x02" + s1024 + bytes.fromhex(gout["mlkem1024_ct"]))
        _expect(st == 0, "go mlkem1024 dec status")
        _expect(r_ss == bytes.fromhex(gout["mlkem1024_ss"]), "go mlkem1024 ss")

        st, r_ed = carbyne.call(17, bytes.fromhex(cin["ed_seed"]) + bytes.fromhex(cin["ed_msg"]))
        _expect(st == 0, "go ed25519 status")
        _expect(r_ed == bytes.fromhex(gout["ed_pk"]) + bytes.fromhex(gout["ed_sig"]), "go ed25519")
        st, r_x = carbyne.call(16, bytes.fromhex(cin["x_scalar"]) + bytes.fromhex(cin["x_peer"]))
        _expect(st == 0, "go x25519 status")
        _expect(r_x == bytes.fromhex(gout["x_shared"]), "go x25519")

        iv = bytes.fromhex(cin["aes_iv"])
        aad = bytes.fromhex(cin["aes_aad"])
        pt = bytes.fromhex(cin["aes_pt"])

        gcm_req = (
            bytes.fromhex(cin["aes_key"])
            + struct.pack("<I", len(iv))
            + iv
            + struct.pack("<I", len(aad))
            + aad
            + pt
        )

        st, r_gcm = carbyne.call(14, gcm_req)
        _expect(st == 0, "go gcm status")
        _expect(r_gcm == bytes.fromhex(gout["aes_ct_tag"]), "go gcm")

        salt = bytes.fromhex(cin["hkdf_salt"])
        ikm = bytes.fromhex(cin["hkdf_ikm"])
        info = bytes.fromhex(cin["hkdf_info"])
        hkdf_req = (
            struct.pack("<II", 42, len(salt)) + salt + struct.pack("<I", len(ikm)) + ikm + info
        )

        st, r_hkdf = carbyne.call(11, hkdf_req)
        _expect(st == 0, "go hkdf status")
        _expect(r_hkdf == bytes.fromhex(gout["hkdf_out"]), "go hkdf")

        s3d = bytes.fromhex(cin["sha3_data"])
        _expect(carbyne.call(4, s3d) == (0, bytes.fromhex(gout["sha3_256"])), "go sha3-256")
        _expect(
            carbyne.call(7, struct.pack("<I", 64) + s3d) == (0, bytes.fromhex(gout["shake256_64"])),
            "go shake256",
        )

        go_checks += 10

    print(f"  PASS: {go_ver} crypto/* stdlib ({go_checks} differential cases, 0 mismatches)")


def _gate2_differential(oracle_bin: Path) -> None:
    print("[Gate 2] Multi-language differential fuzzing (OpenSSL + Go + Python)...")
    rng = random.Random(0x5243_4F52_4505)  # noqa: S311
    carbyne = OracleClient(oracle_bin, ("--oracle",))

    try:
        _diff_python(carbyne, rng)
        _diff_openssl(carbyne, rng)
        _diff_go(carbyne, rng)
    finally:
        carbyne.close()


def _arm64_memcheck_cmd(arm64_bin: Path, *extra_args: str) -> tuple[list[str], dict[str, str]]:
    env = dict(os.environ)
    if platform.machine() == "aarch64":
        valgrind = require_tool("valgrind")
        return [valgrind, *extra_args, str(arm64_bin)], env

    qemu_arm = require_tool("qemu-aarch64")
    vg_dir = require_env_path("CARBYNE_ARM64_VALGRIND_DIR")
    vg_lib = vg_dir / "libexec" / "valgrind"
    vg_bin = vg_dir / "bin" / "valgrind"
    memcheck = vg_lib / "memcheck-arm64-linux"
    _expect(memcheck.is_file(), f"missing Arm64 Valgrind memcheck tool at {memcheck}")
    env["VALGRIND_LIB"] = str(vg_lib)
    env["VALGRIND_LAUNCHER"] = str(vg_bin)
    return [qemu_arm, "-cpu", "max", str(memcheck), *extra_args, str(arm64_bin)], env


def _gate3_ctgrind(x86_oracle: Path, arm64_oracle: Path) -> None:
    print("[Gate 3] Dual-ISA (x86_64 + aarch64) Valgrind ctgrind secret-memory tainting audit...")
    valgrind = require_tool("valgrind")

    canary_x86 = subprocess.run(
        [
            valgrind,
            f"--error-exitcode={VALGRIND_ERR_EXIT}",
            "--quiet",
            str(x86_oracle),
            "--ctgrind-canary",
        ],
        capture_output=True,
        text=True,
        check=False,
    )

    _expect(
        canary_x86.returncode == VALGRIND_ERR_EXIT,
        f"x86_64 ctgrind canary failed to fire (got exit {canary_x86.returncode}, expected 99)",
    )

    audit_x86 = subprocess.run(
        [
            valgrind,
            f"--error-exitcode={VALGRIND_ERR_EXIT}",
            "--track-origins=yes",
            str(x86_oracle),
            "--ctgrind",
        ],
        capture_output=True,
        text=True,
        check=False,
    )

    _expect(
        audit_x86.returncode == 0 and "ERROR SUMMARY: 0 errors from 0 contexts" in audit_x86.stderr,
        f"x86_64 ctgrind audit failed (exit={audit_x86.returncode}):\n{audit_x86.stderr}",
    )

    arm_canary_cmd, arm_env = _arm64_memcheck_cmd(
        arm64_oracle,
        f"--error-exitcode={VALGRIND_ERR_EXIT}",
        "--quiet",
    )

    canary_arm = subprocess.run(
        [*arm_canary_cmd, "--ctgrind-canary"],
        env=arm_env,
        capture_output=True,
        text=True,
        check=False,
    )

    _expect(
        canary_arm.returncode == VALGRIND_ERR_EXIT,
        f"aarch64 ctgrind canary failed to fire (got exit {canary_arm.returncode}, expected 99)",
    )

    arm_audit_cmd, arm_env2 = _arm64_memcheck_cmd(
        arm64_oracle,
        f"--error-exitcode={VALGRIND_ERR_EXIT}",
        "--track-origins=yes",
    )

    audit_arm = subprocess.run(
        [*arm_audit_cmd, "--ctgrind"],
        env=arm_env2,
        capture_output=True,
        text=True,
        check=False,
    )

    _expect(
        audit_arm.returncode == 0 and "ERROR SUMMARY: 0 errors from 0 contexts" in audit_arm.stderr,
        f"aarch64 ctgrind audit failed (exit={audit_arm.returncode}):\n{audit_arm.stderr}",
    )

    print(
        "  PASS: x86_64 + aarch64 ctgrind canaries fired (exit 99) and both audits "
        "reported 0 errors from 0 contexts"
    )


def _disassemble_symbol(objdump: str, binary: Path, symbol_substr: str) -> list[str]:
    res = subprocess.run(
        [objdump, "-d", "--demangle", str(binary)],
        capture_output=True,
        text=True,
        check=True,
    )

    lines: list[str] = []
    capturing = False
    for line in res.stdout.splitlines():
        if re.match(r"^[0-9a-fA-F]+ <.*>:$", line):
            capturing = symbol_substr in line
            continue

        if capturing:
            if not line.strip():
                capturing = False
            else:
                lines.append(line)

    return lines


def _audit_x86_64_asm(objdump: str, x86_oracle: Path) -> None:
    cond_jumps = re.compile(r"\b(je|jne|jz|jnz|jl|jle|jg|jge|jb|jbe|ja|jae|js|jns|jo|jno|jp|jnp)\b")
    for sym in (
        "carbyne_audit_ct_eq",
        "carbyne_audit_ct_select_u64",
        "carbyne_audit_ct_cmov_32",
        "carbyne_audit_ct_lookup_16",
    ):
        insns = _disassemble_symbol(objdump, x86_oracle, sym)
        _expect(bool(insns), f"x86_64 audit anchor symbol not found in binary: {sym}")
        bad = [ln for ln in insns if cond_jumps.search(ln.split("\t")[-1])]

        if sym == "carbyne_audit_ct_lookup_16":
            jo_insns = [ln for ln in bad if re.search(r"\b(jo|jno)\b", ln.split("\t")[-1])]
            _expect(
                len(bad) <= 1 and not jo_insns,
                f"unexpected branches in x86_64 {sym}:\n" + "\n".join(bad),
            )
        else:
            _expect(not bad, f"conditional jump found in x86_64 {sym}:\n" + "\n".join(bad))

    div_re = re.compile(r"\b(div|idiv)[blqw]?\b")
    for sym in (
        "carbyne_audit_mlkem_poly",
        "__audit_mlkem_poly_ops",
        "carbyne_audit_mldsa_poly",
        "__audit_mldsa_poly_ops",
        "carbyne_audit_p256_sign",
        "__audit_p256_sign_ct",
        "carbyne_audit_p384_sign",
        "__audit_p384_sign_ct",
        "carbyne_audit_poly1305_mac",
        "carbyne_audit_x25519_dh",
        "carbyne_audit_rsa_verify",
    ):
        insns = _disassemble_symbol(objdump, x86_oracle, sym)
        _expect(bool(insns), f"x86_64 division-audit symbol missing from binary: {sym}")
        bad_div = [ln for ln in insns if div_re.search(ln.split("\t")[-1])]

        _expect(
            not bad_div,
            f"division instruction found in x86_64 {sym}:\n" + "\n".join(bad_div),
        )


def _audit_aarch64_asm(objdump: str, arm64_oracle: Path) -> None:
    arm_cond_br = re.compile(
        r"\b(b\.(?:eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le|al|nv)|cbz|cbnz|tbz|tbnz)\b"
    )

    for sym in (
        "carbyne_audit_ct_eq",
        "carbyne_audit_ct_select_u64",
        "carbyne_audit_ct_cmov_32",
        "carbyne_audit_ct_lookup_16",
        "subtle::ct_lookup::<[u8; 16]>",
    ):
        insns = _disassemble_symbol(objdump, arm64_oracle, sym)
        _expect(bool(insns), f"aarch64 audit anchor symbol not found in binary: {sym}")
        bad = [ln for ln in insns if arm_cond_br.search(ln.split("\t")[-1])]

        if "ct_lookup" in sym:
            ov_insns = [ln for ln in bad if re.search(r"\bb\.(?:vs|vc)\b", ln.split("\t")[-1])]
            _expect(
                len(bad) <= 1 and not ov_insns,
                f"unexpected branches in aarch64 {sym}:\n" + "\n".join(bad),
            )
        else:
            _expect(not bad, f"conditional branch found in aarch64 {sym}:\n" + "\n".join(bad))

    arm_div_re = re.compile(r"\b(udiv|sdiv)\b")
    for sym in (
        "carbyne_audit_mlkem_poly",
        "__audit_mlkem_poly_ops",
        "__carbyne_isa_arm_neon_mlkem_ntt",
        "__carbyne_isa_arm_neon_mlkem_inv_ntt",
        "__carbyne_isa_arm_neon_mlkem_mul_ntt_acc",
        "carbyne_audit_mldsa_poly",
        "__audit_mldsa_poly_ops",
        "__carbyne_isa_arm_neon_mldsa_ntt",
        "__carbyne_isa_arm_neon_mldsa_inv_ntt",
        "__carbyne_isa_arm_neon_mldsa_mul_ntt",
        "__carbyne_isa_arm_neon_mldsa_row_dot",
        "carbyne_audit_p256_sign",
        "__audit_p256_sign_ct",
        "carbyne_audit_p384_sign",
        "__audit_p384_sign_ct",
        "carbyne_audit_poly1305_mac",
        "__carbyne_isa_arm_neon_poly1305_quads",
        "carbyne_audit_x25519_dh",
        "carbyne_audit_rsa_verify",
    ):
        insns = _disassemble_symbol(objdump, arm64_oracle, sym)
        _expect(bool(insns), f"aarch64 division-audit symbol missing from binary: {sym}")
        bad_div = [ln for ln in insns if arm_div_re.search(ln.split("\t")[-1])]

        _expect(
            not bad_div,
            f"udiv/sdiv instruction found in aarch64 {sym}:\n" + "\n".join(bad_div),
        )


def _gate4_dudect_and_asm(x86_oracle: Path, arm64_oracle: Path) -> None:
    print(
        "[Gate 4] Dudect Welch's t-test timing + dual-ISA (x86_64 + aarch64) "
        "llvm-objdump ASM audit..."
    )

    # Allow 1 automatic retry if transient OS/VM jitter spikes Welch's t on a shared runner.
    max_attempts = 2
    for attempt in range(1, max_attempts + 1):
        dudect = subprocess.run(
            [str(x86_oracle), "--dudect"], capture_output=True, text=True, check=False
        )

        warn_lines: list[str] = []
        for line in dudect.stdout.splitlines():
            print(f"  {line}")
            if line.startswith("dudect ") and "WARN" in line:
                warn_lines.append(line)

        if dudect.returncode == 0 and not warn_lines:
            break

        reason = warn_lines[0] if warn_lines else f"exit={dudect.returncode}"
        if attempt < max_attempts:
            print(f"  RETRY: transient Dudect timing jitter ({reason}); re-measuring...")
        else:
            raise ScriptError(f"Dudect timing threshold exceeded: {reason}")

    objdump = _resolve_llvm_objdump()
    _audit_x86_64_asm(objdump, x86_oracle)
    _audit_aarch64_asm(objdump, arm64_oracle)

    print(
        "  PASS: llvm-objdump verified branchless subtle::* ops on x86_64 + aarch64 "
        "(zero secret/overflow branches)"
    )

    print(
        "  PASS: llvm-objdump verified ZERO div/idiv/udiv/sdiv instructions across "
        "x86_64 + aarch64 ML-KEM, ML-DSA, ECDSA-P256/P384, Poly1305, X25519 & RSA kernels"
    )


def _gate5_zeroize(x86_oracle: Path, arm64_oracle: Path) -> None:
    print(
        "[Gate 5] Dual-ISA (x86_64 + aarch64) volatile zeroization runtime + disassembly audit..."
    )

    res = subprocess.run([str(x86_oracle), "--zeroize"], capture_output=True, text=True, check=True)
    _expect("zeroize ok" in res.stdout, f"x86_64 zeroize check failed: {res.stdout}")
    if platform.machine() == "aarch64":
        arm_cmd = [str(arm64_oracle), "--zeroize"]
    else:
        qemu_arm = require_tool("qemu-aarch64")
        arm_cmd = [qemu_arm, "-cpu", "max", str(arm64_oracle), "--zeroize"]

    res_arm = subprocess.run(arm_cmd, capture_output=True, text=True, check=True)
    _expect("zeroize ok" in res_arm.stdout, f"aarch64 zeroize check failed: {res_arm.stdout}")

    objdump = _resolve_llvm_objdump()
    x86_stores = 0
    arm_stores = 0
    arm_store_re = re.compile(r"\b(strb|strh|str|stp|st1|zeroize_bytes)\b")

    for sym in (
        "carbyne_audit_zeroize_64",
        "carbyne_audit_secret_drop_32",
        "carbyne_audit_secure_rng_drop",
        "carbyne_audit_ecdsa_p256_zeroize",
    ):
        insns_x86 = _disassemble_symbol(objdump, x86_oracle, sym)
        _expect(bool(insns_x86), f"x86_64 {sym} not found in binary")
        stores_x86 = [
            ln
            for ln in insns_x86
            if "stos" in ln
            or "zeroize_bytes" in ln
            or ("mov" in ln and ("$0x0" in ln or "xmm" in ln or "ymm" in ln or "zmm" in ln))
        ]

        _expect(
            bool(stores_x86),
            f"x86_64 {sym} zeroization stores appear eliminated by DSE:\n" + "\n".join(insns_x86),
        )

        x86_stores += len(stores_x86)

        insns_arm = _disassemble_symbol(objdump, arm64_oracle, sym)
        _expect(bool(insns_arm), f"aarch64 {sym} not found in binary")
        stores_arm = [ln for ln in insns_arm if arm_store_re.search(ln)]

        _expect(
            bool(stores_arm),
            f"aarch64 {sym} zeroization stores appear eliminated by DSE:\n" + "\n".join(insns_arm),
        )

        arm_stores += len(stores_arm)

    print(
        f"  PASS: zeroize + SecretBytes/SecureRng drop verified on x86_64 ({x86_stores} ops) "
        f"and aarch64 ({arm_stores} ops)"
    )


def _gate3_darwin_dit(darwin_oracle: Path) -> None:
    print(
        "[Gate 3] Arm64 FEAT_DIT (PSTATE.DIT) runtime & disassembly audit "
        "(Valgrind ctgrind runs dual-ISA on Linux CI)..."
    )
    res = subprocess.run([str(darwin_oracle), "--dit"], capture_output=True, text=True, check=True)
    _expect("dit ok" in res.stdout, f"Darwin PSTATE.DIT check failed: {res.stdout}")

    objdump = _resolve_llvm_objdump()
    dit_read = _disassemble_symbol(objdump, darwin_oracle, "__carbyne_isa_arm64_dit_read")
    dit_write = _disassemble_symbol(objdump, darwin_oracle, "__carbyne_isa_arm64_dit_write")
    _expect(
        any("mrs" in ln for ln in dit_read),
        "missing `mrs` PSTATE.DIT read instruction in __carbyne_isa_arm64_dit_read",
    )
    _expect(
        any("msr" in ln for ln in dit_write),
        "missing `msr` PSTATE.DIT write instruction in __carbyne_isa_arm64_dit_write",
    )
    print("  PASS: Apple Silicon FEAT_DIT active (live PSTATE.DIT + mrs/msr disassembly verified)")


def _gate4_dudect_and_asm_darwin(darwin_oracle: Path) -> None:
    print("[Gate 4] Dudect Welch's t-test timing + aarch64 llvm-objdump ASM audit...")
    max_attempts = 2
    for attempt in range(1, max_attempts + 1):
        dudect = subprocess.run(
            [str(darwin_oracle), "--dudect"], capture_output=True, text=True, check=False
        )
        warn_lines: list[str] = []
        for line in dudect.stdout.splitlines():
            print(f"  {line}")
            if line.startswith("dudect ") and "WARN" in line:
                warn_lines.append(line)

        if dudect.returncode == 0 and not warn_lines:
            break

        reason = warn_lines[0] if warn_lines else f"exit={dudect.returncode}"
        if attempt < max_attempts:
            print(f"  RETRY: transient Dudect timing jitter ({reason}); re-measuring...")
        else:
            raise ScriptError(f"Dudect timing threshold exceeded: {reason}")

    objdump = _resolve_llvm_objdump()
    _audit_aarch64_asm(objdump, darwin_oracle)
    print("  PASS: llvm-objdump verified branchless subtle::* ops and zero udiv/sdiv on aarch64")


def _gate5_zeroize_darwin(darwin_oracle: Path) -> None:
    print("[Gate 5] aarch64 volatile zeroization runtime + disassembly audit...")
    res = subprocess.run(
        [str(darwin_oracle), "--zeroize"], capture_output=True, text=True, check=True
    )
    _expect("zeroize ok" in res.stdout, f"aarch64 zeroize check failed: {res.stdout}")

    objdump = _resolve_llvm_objdump()
    arm_stores = 0
    arm_store_re = re.compile(r"\b(strb|strh|str|stp|st1|zeroize_bytes)\b")
    for sym in (
        "carbyne_audit_zeroize_64",
        "carbyne_audit_secret_drop_32",
        "carbyne_audit_secure_rng_drop",
        "carbyne_audit_ecdsa_p256_zeroize",
    ):
        insns_arm = _disassemble_symbol(objdump, darwin_oracle, sym)
        _expect(bool(insns_arm), f"aarch64 {sym} not found in binary")
        stores_arm = [ln for ln in insns_arm if arm_store_re.search(ln)]
        _expect(
            bool(stores_arm),
            f"aarch64 {sym} zeroization stores appear eliminated by DSE:\n" + "\n".join(insns_arm),
        )
        arm_stores += len(stores_arm)

    print(f"  PASS: zeroize + SecretBytes/SecureRng drop verified on aarch64 ({arm_stores} ops)")


def main() -> int:
    os.chdir(REPO_ROOT)
    if platform.system() == "Darwin":
        _gate1_wycheproof(is_darwin=True)
        darwin_oracle = _build_darwin_oracle_binary()
        _gate2_differential(darwin_oracle)
        _gate3_darwin_dit(darwin_oracle)
        _gate4_dudect_and_asm_darwin(darwin_oracle)
        _gate5_zeroize_darwin(darwin_oracle)
        print("verify_crypto ok (4 Darwin gates + Arm64 FEAT_DIT passed on aarch64-apple-darwin)")
        return 0

    _gate1_wycheproof()
    x86_oracle, arm64_oracle = _build_oracle_binaries()
    _gate2_differential(x86_oracle)
    _gate3_ctgrind(x86_oracle, arm64_oracle)
    _gate4_dudect_and_asm(x86_oracle, arm64_oracle)
    _gate5_zeroize(x86_oracle, arm64_oracle)
    print("verify_crypto ok (all 5 gates passed across x86_64 + aarch64)")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ScriptError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
