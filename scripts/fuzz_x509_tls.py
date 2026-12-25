#!/usr/bin/env -S uv run --no-project --script
# /// script
# requires-python = ">=3.13"
# dependencies = []
# ///
"""Structure-aware X.509 ASN.1 DER differential fuzzer + stateful TLS 1.3 fuzzer runner.

Compares `carbyne-tls` (`x509_diff_oracle`, exercising both linear and hash-indexed `TrustStore`)
against OpenSSL 3.5 (`libcrypto` `X509_verify_cert`) and Go 1.27 (`crypto/x509.Certificate.Verify`)
across structure-mutated multi-certificate X.509 DAGs, then runs `tls_fuzz` across stateful
sans-I/O TLS 1.3 transcripts and record mutations.

Usage:
  uv run --no-project --script ./scripts/fuzz_x509_tls.py [--seed 0x...] [--x509-iters 10000]
"""

from __future__ import annotations

import argparse
import base64
import json
import platform
import random
import struct
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Final

from _lib import REPO_ROOT, ScriptError, cpu_workers, require_env_path, require_tool, run_cmd

if TYPE_CHECKING:
    from collections.abc import Sequence

HOST_ARCH: Final[str] = platform.machine()
HOST_TARGET: Final[str] = f"{HOST_ARCH}-unknown-linux-gnu"
NOW_UNIX: Final[int] = 1_750_000_000
BATCH_SIZE: Final[int] = 1_000

X509_ERROR_NAMES: Final[dict[int, str]] = {
    0: "Ok",
    1: "Der",
    2: "InvalidVersion",
    3: "AlgorithmMismatch",
    4: "UnsupportedAlgorithm",
    5: "InvalidTime",
    6: "NotYetValid",
    7: "Expired",
    8: "InvalidExtension",
    9: "DuplicateExtension",
    10: "UnknownCriticalExtension",
    11: "NotACa",
    12: "PathLenExceeded",
    13: "InvalidKeyUsage",
    14: "InvalidExtendedKeyUsage",
    15: "HostnameMismatch",
    16: "NameConstraintViolation",
    17: "InvalidPublicKey",
    18: "BadSignature",
    19: "UnknownIssuer",
    20: "ChainTooLong",
    21: "EmptyChain",
    22: "InvalidServerName",
    23: "CertificateRevoked",
    24: "OcspInvalid",
    25: "OcspUnknownStatus",
    26: "PemFormat",
    27: "BufferTooSmall",
    28: "FileUnreadable",
    29: "IncompleteIdentity",
}


@dataclass(frozen=True, slots=True)
class X509Case:
    label: str
    now_unix: int
    purpose: int  # 0 = ServerAuth, 1 = ClientAuth
    server_name: str
    anchors: tuple[bytes, ...]
    chain: tuple[bytes, ...]
    expect_valid: bool | None = None


@dataclass(frozen=True, slots=True)
class DerNode:
    offset: int
    hdr_len: int
    val_len: int
    tag: int

    @property
    def val_start(self) -> int:
        return self.offset + self.hdr_len

    @property
    def end(self) -> int:
        return self.offset + self.hdr_len + self.val_len


OPENSSL_X509_WORKER_C: Final[str] = r"""
#include <arpa/inet.h>
#include <openssl/err.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int read_exact(uint8_t *buf, size_t n) {
    size_t got = 0;
    while (got < n) {
        size_t r = fread(buf + got, 1, n - got, stdin);
        if (r == 0) return (got == 0) ? 0 : -1;
        got += r;
    }
    return 1;
}

static uint16_t rd_u16(const uint8_t *p, size_t *off) {
    uint16_t v = (uint16_t)p[*off] | ((uint16_t)p[*off + 1] << 8);
    *off += 2;
    return v;
}

static uint32_t rd_u32(const uint8_t *p, size_t *off) {
    uint32_t v = (uint32_t)p[*off] | ((uint32_t)p[*off + 1] << 8)
               | ((uint32_t)p[*off + 2] << 16) | ((uint32_t)p[*off + 3] << 24);
    *off += 4;
    return v;
}

static int64_t rd_i64(const uint8_t *p, size_t *off) {
    uint64_t lo = rd_u32(p, off);
    uint64_t hi = rd_u32(p, off);
    return (int64_t)(lo | (hi << 32));
}

static uint8_t verify_one(const uint8_t *buf, size_t buf_len, size_t *off) {
    int64_t now_unix = rd_i64(buf, off);
    uint8_t purpose = buf[(*off)++];
    uint16_t sn_len = rd_u16(buf, off);
    const uint8_t *sn_ptr = buf + *off;
    *off += sn_len;

    uint16_t anchor_cnt = rd_u16(buf, off);
    const uint8_t *anchor_ptrs[16];
    uint32_t anchor_lens[16];
    for (uint16_t i = 0; i < anchor_cnt; i++) {
        uint32_t l = rd_u32(buf, off);
        anchor_ptrs[i] = buf + *off;
        anchor_lens[i] = l;
        *off += l;
    }

    uint16_t chain_cnt = rd_u16(buf, off);
    const uint8_t *chain_ptrs[16];
    uint32_t chain_lens[16];
    for (uint16_t i = 0; i < chain_cnt; i++) {
        uint32_t l = rd_u32(buf, off);
        chain_ptrs[i] = buf + *off;
        chain_lens[i] = l;
        *off += l;
    }
    (void)buf_len;

    if (anchor_cnt == 0 || chain_cnt == 0) {
        return 1;
    }

    X509_STORE *store = X509_STORE_new();
    STACK_OF(X509) *untrusted = sk_X509_new_null();
    X509 *leaf = NULL;
    uint8_t status = 1;

    for (uint16_t i = 0; i < anchor_cnt; i++) {
        const unsigned char *p = anchor_ptrs[i];
        X509 *ca = d2i_X509(NULL, &p, (long)anchor_lens[i]);
        if (!ca || (size_t)(p - anchor_ptrs[i]) != anchor_lens[i]) {
            if (ca) X509_free(ca);
            goto cleanup;
        }
        X509_STORE_add_cert(store, ca);
        X509_free(ca);
    }

    for (uint16_t i = 0; i < chain_cnt; i++) {
        const unsigned char *p = chain_ptrs[i];
        X509 *c = d2i_X509(NULL, &p, (long)chain_lens[i]);
        if (!c || (size_t)(p - chain_ptrs[i]) != chain_lens[i]) {
            if (c) X509_free(c);
            goto cleanup;
        }
        if (i == 0) {
            leaf = c;
        } else {
            sk_X509_push(untrusted, c);
        }
    }

    X509_STORE_CTX *ctx = X509_STORE_CTX_new();
    if (!ctx || X509_STORE_CTX_init(ctx, store, leaf, untrusted) != 1) {
        if (ctx) X509_STORE_CTX_free(ctx);
        goto cleanup;
    }

    X509_VERIFY_PARAM *param = X509_STORE_CTX_get0_param(ctx);
    X509_VERIFY_PARAM_set_time(param, (time_t)now_unix);
    X509_VERIFY_PARAM_set_flags(
        param,
        X509_V_FLAG_PARTIAL_CHAIN | X509_V_FLAG_X509_STRICT
    );
    X509_STORE_CTX_set_purpose(
        ctx,
        (purpose == 0) ? X509_PURPOSE_SSL_SERVER : X509_PURPOSE_SSL_CLIENT
    );

    if (purpose == 0) {
        if (sn_len == 0 || sn_len > 255 || memchr(sn_ptr, '\0', sn_len) != NULL) {
            X509_STORE_CTX_free(ctx);
            goto cleanup;
        }
        char host_buf[256];
        memcpy(host_buf, sn_ptr, sn_len);
        host_buf[sn_len] = '\0';

        const char *ip_str = host_buf;
        char unbracketed[256];
        if (sn_len >= 2 && host_buf[0] == '[' && host_buf[sn_len - 1] == ']') {
            memcpy(unbracketed, host_buf + 1, sn_len - 2);
            unbracketed[sn_len - 2] = '\0';
            ip_str = unbracketed;
        }

        unsigned char ip_raw[16];
        if (inet_pton(AF_INET, host_buf, ip_raw) == 1) {
            if (X509_VERIFY_PARAM_set1_ip(param, ip_raw, 4) != 1) {
                X509_STORE_CTX_free(ctx);
                goto cleanup;
            }
        } else if (inet_pton(AF_INET6, ip_str, ip_raw) == 1) {
            if (X509_VERIFY_PARAM_set1_ip(param, ip_raw, 16) != 1) {
                X509_STORE_CTX_free(ctx);
                goto cleanup;
            }
        } else {
            X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
            if (X509_VERIFY_PARAM_set1_host(param, host_buf, sn_len) != 1) {
                X509_STORE_CTX_free(ctx);
                goto cleanup;
            }
        }
    }

    if (X509_verify_cert(ctx) == 1) {
        status = 0;
    }
    X509_STORE_CTX_free(ctx);

cleanup:
    ERR_clear_error();
    if (leaf) X509_free(leaf);
    sk_X509_pop_free(untrusted, X509_free);
    X509_STORE_free(store);
    return status;
}

int main(void) {
    static uint8_t in_buf[8 * 1024 * 1024];
    static uint8_t out_buf[256 * 1024];
    for (;;) {
        uint8_t hdr[4];
        int r = read_exact(hdr, 4);
        if (r == 0) return 0;
        if (r < 0) return 2;
        size_t off0 = 0;
        uint32_t batch_len = rd_u32(hdr, &off0);
        if (batch_len == 0) return 0;
        if (batch_len > sizeof(in_buf)) return 3;
        if (read_exact(in_buf, batch_len) != 1) return 4;

        size_t off = 0;
        uint32_t count = rd_u32(in_buf, &off);
        if (4 + count > sizeof(out_buf)) return 5;
        memcpy(out_buf, &count, 4);
        for (uint32_t i = 0; i < count; i++) {
            out_buf[4 + i] = verify_one(in_buf, batch_len, &off);
        }
        fwrite(out_buf, 1, 4 + count, stdout);
        fflush(stdout);
    }
}
"""


GO_X509_WORKER_SRC: Final[str] = r"""package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"os"
	"strings"
	"time"
)

type CorpusFixture struct {
	Label       string   `json:"label"`
	NowUnix     int64    `json:"now_unix"`
	Purpose     int      `json:"purpose"`
	ServerName  string   `json:"server_name"`
	AnchorsHex  [][]byte `json:"anchors"`
	ChainHex    [][]byte `json:"chain"`
	ExpectValid bool     `json:"expect_valid"`
}

type detReader struct {
	state uint64
}

func (d *detReader) Read(p []byte) (int, error) {
	for i := range p {
		d.state ^= d.state << 13
		d.state ^= d.state >> 7
		d.state ^= d.state << 17
		p[i] = byte(d.state)
	}
	return len(p), nil
}

func skiOf(pub crypto.PublicKey) []byte {
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		panic(err)
	}
	sum := sha256.Sum256(spki)
	return sum[:20]
}

func signCert(tmpl, parent *x509.Certificate, pub crypto.PublicKey, priv crypto.Signer) []byte {
	tmpl.SubjectKeyId = skiOf(pub)
	if parent != tmpl {
		tmpl.AuthorityKeyId = skiOf(parent.PublicKey)
	} else {
		tmpl.AuthorityKeyId = tmpl.SubjectKeyId
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, priv)
	if err != nil {
		panic(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}
	*tmpl = *parsed
	return der
}

func emitCorpus() {
	dr := &detReader{state: 0x52434F5245583530}
	nb := time.Unix(1750000000-86400*10, 0).UTC()
	na := time.Unix(1750000000+86400*30, 0).UTC()

	_, edRootPriv, _ := ed25519.GenerateKey(dr)
	_, edInterPriv, _ := ed25519.GenerateKey(dr)
	_, edLeafPriv, _ := ed25519.GenerateKey(dr)
	p256RootPriv, _ := ecdsa.GenerateKey(elliptic.P256(), dr)
	p256InterPriv, _ := ecdsa.GenerateKey(elliptic.P256(), dr)
	p256LeafPriv, _ := ecdsa.GenerateKey(elliptic.P256(), dr)
	p384RootPriv, _ := ecdsa.GenerateKey(elliptic.P384(), dr)
	p384LeafPriv, _ := ecdsa.GenerateKey(elliptic.P384(), dr)
	rsaRootPriv, _ := rsa.GenerateKey(dr, 2048)
	rsaLeafPriv, _ := rsa.GenerateKey(dr, 2048)

	// 1. Ed25519 3-tier chain (`pathLen = 1` on root, `0` on inter)
	edRootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               pkix.Name{CommonName: "Corpus Ed25519 Root"},
		NotBefore:             nb,
		NotAfter:              na,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}
	edRootDer := signCert(edRootTmpl, edRootTmpl, edRootPriv.Public(), edRootPriv)

	edInterTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(101),
		Subject:               pkix.Name{CommonName: "Corpus Ed25519 Inter"},
		NotBefore:             nb,
		NotAfter:              na,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	edInterDer := signCert(edInterTmpl, edRootTmpl, edInterPriv.Public(), edRootPriv)

	edLeafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(102),
		Subject:      pkix.Name{CommonName: "api.corpus.example.test"},
		NotBefore:    nb,
		NotAfter:     na,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"api.corpus.example.test", "*.wild.corpus.example.test"},
		IPAddresses:  []net.IP{net.IPv4(10, 20, 30, 40), net.ParseIP("2001:db8::42")},
	}
	edLeafDer := signCert(edLeafTmpl, edInterTmpl, edLeafPriv.Public(), edInterPriv)

	// 2. ECDSA-P256 NameConstraints CA (`PermittedDNSDomains: ["nc.example.test"]`,
	//    `ExcludedDNSDomains: ["secret.nc.example.test"]`, IPv4 `10.10.0.0/16`)
	_, ipNetPerm, _ := net.ParseCIDR("10.10.0.0/16")
	_, ipNetExcl, _ := net.ParseCIDR("10.10.99.0/24")
	p256RootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(200),
		Subject:               pkix.Name{CommonName: "Corpus P256 NC Root"},
		NotBefore:             nb,
		NotAfter:              na,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            2,
	}
	p256RootDer := signCert(p256RootTmpl, p256RootTmpl, &p256RootPriv.PublicKey, p256RootPriv)

	p256InterTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(201),
		Subject:               pkix.Name{CommonName: "Corpus P256 NC Inter"},
		NotBefore:             nb,
		NotAfter:              na,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:   []string{"nc.example.test", ".nc.example.test"},
		ExcludedDNSDomains:    []string{"secret.nc.example.test"},
		PermittedIPRanges:     []*net.IPNet{ipNetPerm},
		ExcludedIPRanges:      []*net.IPNet{ipNetExcl},
	}
	p256InterDer := signCert(p256InterTmpl, p256RootTmpl, &p256InterPriv.PublicKey, p256RootPriv)

	p256LeafOkTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(202),
		Subject:      pkix.Name{CommonName: "app.nc.example.test"},
		NotBefore:    nb,
		NotAfter:     na,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"app.nc.example.test"},
		IPAddresses:  []net.IP{net.IPv4(10, 10, 1, 5)},
	}
	p256LeafOkDer := signCert(p256LeafOkTmpl, p256InterTmpl, &p256LeafPriv.PublicKey, p256InterPriv)

	p256LeafBadNcTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(203),
		Subject:      pkix.Name{CommonName: "api.secret.nc.example.test"},
		NotBefore:    nb,
		NotAfter:     na,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"api.secret.nc.example.test"},
	}
	p256LeafBadNcDer := signCert(
		p256LeafBadNcTmpl, p256InterTmpl, &p256LeafPriv.PublicKey, p256InterPriv,
	)

	// 3. Key-rollover cross-sign DAG: wrong-key inter sharing Subject DN with valid inter!
	p256WrongInterPriv, _ := ecdsa.GenerateKey(elliptic.P256(), dr)
	p256WrongInterTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(209),
		Subject:               pkix.Name{CommonName: "Corpus P256 NC Inter"},
		NotBefore:             nb,
		NotAfter:              na,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	p256WrongInterDer := signCert(
		p256WrongInterTmpl, p256RootTmpl, &p256WrongInterPriv.PublicKey, p256RootPriv,
	)

	// 4. ECDSA-P384 GeneralizedTime (>2050) + ClientAuth chain
	na2055 := time.Date(2055, 6, 1, 0, 0, 0, 0, time.UTC)
	p384RootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(300),
		Subject:               pkix.Name{CommonName: "Corpus P384 Root"},
		NotBefore:             nb,
		NotAfter:              na2055,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	p384RootDer := signCert(p384RootTmpl, p384RootTmpl, &p384RootPriv.PublicKey, p384RootPriv)

	p384ClientLeafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(301),
		Subject:      pkix.Name{CommonName: "svc-client"},
		NotBefore:    nb,
		NotAfter:     na2055,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		DNSNames:     []string{"svc-client.corpus.example.test"},
	}
	p384ClientLeafDer := signCert(
		p384ClientLeafTmpl, p384RootTmpl, &p384LeafPriv.PublicKey, p384RootPriv,
	)

	// 5. RSA-2048 PSS (`SHA256WithRSAPSS`) chain
	rsaRootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(400),
		Subject:               pkix.Name{CommonName: "Corpus RSA PSS Root"},
		SignatureAlgorithm:    x509.SHA256WithRSAPSS,
		NotBefore:             nb,
		NotAfter:              na,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rsaRootDer := signCert(rsaRootTmpl, rsaRootTmpl, &rsaRootPriv.PublicKey, rsaRootPriv)

	rsaLeafTmpl := &x509.Certificate{
		SerialNumber:       big.NewInt(401),
		Subject:            pkix.Name{CommonName: "pss.corpus.example.test"},
		SignatureAlgorithm: x509.SHA256WithRSAPSS,
		NotBefore:          nb,
		NotAfter:           na,
		KeyUsage:           x509.KeyUsageDigitalSignature,
		ExtKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:           []string{"pss.corpus.example.test"},
	}
	rsaLeafDer := signCert(rsaLeafTmpl, rsaRootTmpl, &rsaLeafPriv.PublicKey, rsaRootPriv)

	corpus := []CorpusFixture{
		{
			Label:       "ed25519_3tier_dns",
			NowUnix:     1750000000,
			Purpose:     0,
			ServerName:  "api.corpus.example.test",
			AnchorsHex:  [][]byte{edRootDer},
			ChainHex:    [][]byte{edLeafDer, edInterDer},
			ExpectValid: true,
		},
		{
			Label:       "ed25519_wildcard_match",
			NowUnix:     1750000000,
			Purpose:     0,
			ServerName:  "edge.wild.corpus.example.test",
			AnchorsHex:  [][]byte{edRootDer},
			ChainHex:    [][]byte{edLeafDer, edInterDer},
			ExpectValid: true,
		},
		{
			Label:       "ed25519_ipv4_san",
			NowUnix:     1750000000,
			Purpose:     0,
			ServerName:  "10.20.30.40",
			AnchorsHex:  [][]byte{edRootDer},
			ChainHex:    [][]byte{edLeafDer, edInterDer},
			ExpectValid: true,
		},
		{
			Label:       "ed25519_ipv6_san",
			NowUnix:     1750000000,
			Purpose:     0,
			ServerName:  "2001:db8::42",
			AnchorsHex:  [][]byte{edRootDer},
			ChainHex:    [][]byte{edLeafDer, edInterDer},
			ExpectValid: true,
		},
		{
			Label:       "p256_name_constraints_permitted",
			NowUnix:     1750000000,
			Purpose:     0,
			ServerName:  "app.nc.example.test",
			AnchorsHex:  [][]byte{p256RootDer},
			ChainHex:    [][]byte{p256LeafOkDer, p256InterDer},
			ExpectValid: true,
		},
		{
			Label:       "p256_dag_rollover_backtrack",
			NowUnix:     1750000000,
			Purpose:     0,
			ServerName:  "app.nc.example.test",
			AnchorsHex:  [][]byte{p256RootDer, edRootDer},
			ChainHex:    [][]byte{p256LeafOkDer, p256WrongInterDer, p256InterDer},
			ExpectValid: true,
		},
		{
			Label:       "p256_name_constraints_excluded_reject",
			NowUnix:     1750000000,
			Purpose:     0,
			ServerName:  "api.secret.nc.example.test",
			AnchorsHex:  [][]byte{p256RootDer},
			ChainHex:    [][]byte{p256LeafBadNcDer, p256InterDer},
			ExpectValid: false,
		},
		{
			Label:       "p384_client_auth_2055_gentime",
			NowUnix:     1750000000,
			Purpose:     1,
			ServerName:  "",
			AnchorsHex:  [][]byte{p384RootDer},
			ChainHex:    [][]byte{p384ClientLeafDer},
			ExpectValid: true,
		},
		{
			Label:       "p384_client_cert_rejected_for_server_auth",
			NowUnix:     1750000000,
			Purpose:     0,
			ServerName:  "svc-client.corpus.example.test",
			AnchorsHex:  [][]byte{p384RootDer},
			ChainHex:    [][]byte{p384ClientLeafDer},
			ExpectValid: false,
		},
		{
			Label:       "rsa2048_pss_sha256_valid",
			NowUnix:     1750000000,
			Purpose:     0,
			ServerName:  "pss.corpus.example.test",
			AnchorsHex:  [][]byte{rsaRootDer},
			ChainHex:    [][]byte{rsaLeafDer},
			ExpectValid: true,
		},
	}

	if err := json.NewEncoder(os.Stdout).Encode(corpus); err != nil {
		panic(err)
	}
}

func verifyOne(buf []byte, off *int) byte {
	nowUnix := int64(binary.LittleEndian.Uint64(buf[*off : *off+8]))
	*off += 8
	purpose := buf[*off]
	*off++
	snLen := int(binary.LittleEndian.Uint16(buf[*off : *off+2]))
	*off += 2
	sn := string(buf[*off : *off+snLen])
	*off += snLen

	anchorCnt := int(binary.LittleEndian.Uint16(buf[*off : *off+2]))
	*off += 2
	anchors := make([][]byte, anchorCnt)
	for i := 0; i < anchorCnt; i++ {
		l := int(binary.LittleEndian.Uint32(buf[*off : *off+4]))
		*off += 4
		anchors[i] = buf[*off : *off+l]
		*off += l
	}

	chainCnt := int(binary.LittleEndian.Uint16(buf[*off : *off+2]))
	*off += 2
	chain := make([][]byte, chainCnt)
	for i := 0; i < chainCnt; i++ {
		l := int(binary.LittleEndian.Uint32(buf[*off : *off+4]))
		*off += 4
		chain[i] = buf[*off : *off+l]
		*off += l
	}

	if anchorCnt == 0 || chainCnt == 0 {
		return 1
	}

	roots := x509.NewCertPool()
	for _, a := range anchors {
		ca, err := x509.ParseCertificate(a)
		if err != nil {
			return 1
		}
		roots.AddCert(ca)
	}

	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return 1
	}
	inters := x509.NewCertPool()
	for _, ic := range chain[1:] {
		c, err := x509.ParseCertificate(ic)
		if err != nil {
			return 1
		}
		inters.AddCert(c)
	}

	dnsName := sn
	if strings.HasPrefix(dnsName, "[") && strings.HasSuffix(dnsName, "]") {
		inner := dnsName[1 : len(dnsName)-1]
		if ip := net.ParseIP(inner); ip != nil && ip.To4() == nil {
			dnsName = inner
		}
	}

	opts := x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inters,
		CurrentTime:   time.Unix(nowUnix, 0).UTC(),
	}
	if purpose == 0 {
		if dnsName == "" {
			return 1
		}
		opts.DNSName = dnsName
		opts.KeyUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	} else {
		opts.KeyUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}

	if _, err := leaf.Verify(opts); err != nil {
		return 1
	}
	return 0
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "--emit-corpus" {
		emitCorpus()
		return
	}
	var hdr [4]byte
	for {
		_, err := io.ReadFull(os.Stdin, hdr[:])
		if err == io.EOF {
			return
		}
		if err != nil {
			os.Exit(2)
		}
		batchLen := int(binary.LittleEndian.Uint32(hdr[:]))
		if batchLen == 0 {
			return
		}
		inBuf := make([]byte, batchLen)
		if _, err := io.ReadFull(os.Stdin, inBuf); err != nil {
			os.Exit(3)
		}
		off := 0
		count := int(binary.LittleEndian.Uint32(inBuf[0:4]))
		off = 4
		out := make([]byte, 4+count)
		binary.LittleEndian.PutUint32(out[0:4], uint32(count))
		for i := 0; i < count; i++ {
			out[4+i] = verifyOne(inBuf, &off)
		}
		if _, err := os.Stdout.Write(out); err != nil {
			os.Exit(4)
		}
	}
}
"""


class BatchOracleWorker:
    def __init__(self, name: str, cmd: Sequence[str]) -> None:
        self.name = name
        self.proc = subprocess.Popen(
            list(cmd),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

    def eval_batch(self, batch_frame: bytes, expected_count: int) -> bytes:
        if self.proc.stdin is None or self.proc.stdout is None:
            raise ScriptError(f"{self.name} pipes unavailable")

        self.proc.stdin.write(batch_frame)
        self.proc.stdin.flush()

        want = 4 + expected_count
        chunks: list[bytes] = []
        got = 0

        while got < want:
            chunk = self.proc.stdout.read(want - got)
            if not chunk:
                err = (
                    self.proc.stderr.read().decode("utf-8", "replace")
                    if self.proc.stderr is not None
                    else ""
                )

                rc = self.proc.wait()
                raise ScriptError(f"{self.name} crashed/exited unexpectedly (rc={rc}):\n{err}")

            chunks.append(chunk)
            got += len(chunk)

        reply = b"".join(chunks)
        (got_count,) = struct.unpack_from("<I", reply, 0)
        if got_count != expected_count:
            raise ScriptError(f"{self.name} returned count {got_count} != {expected_count}")

        return reply[4:]

    def close(self) -> None:
        if self.proc.stdin is not None:
            try:
                self.proc.stdin.write(struct.pack("<I", 0))
                self.proc.stdin.flush()
            except BrokenPipeError:
                pass

            self.proc.stdin.close()

        rc = self.proc.wait(timeout=10)
        if rc != 0:
            err = (
                self.proc.stderr.read().decode("utf-8", "replace")
                if self.proc.stderr is not None
                else ""
            )

            raise ScriptError(f"{self.name} exited with non-zero code {rc}:\n{err}")


def encode_batch(cases: Sequence[X509Case]) -> bytes:
    parts: list[bytes] = [struct.pack("<I", len(cases))]
    for c in cases:
        sn_bytes = c.server_name.encode("utf-8", "surrogatepass")
        parts.append(struct.pack("<qBH", c.now_unix, c.purpose, len(sn_bytes)))
        parts.append(sn_bytes)
        parts.append(struct.pack("<H", len(c.anchors)))
        for a in c.anchors:
            parts.append(struct.pack("<I", len(a)))
            parts.append(a)

        parts.append(struct.pack("<H", len(c.chain)))
        for cert in c.chain:
            parts.append(struct.pack("<I", len(cert)))
            parts.append(cert)

    body = b"".join(parts)
    return struct.pack("<I", len(body)) + body


DER_SHORT_LEN_LIMIT: Final[int] = 0x80
DER_MAX_LONG_LEN_TAG: Final[int] = 0x84
DER_TAG_BOOLEAN: Final[int] = 0x01
DER_TAG_INTEGER: Final[int] = 0x02
DER_TAG_BIT_STRING: Final[int] = 0x03
DER_TAG_OCTET_STRING: Final[int] = 0x04
DER_TAG_OID: Final[int] = 0x06
DER_TAG_UTC_TIME: Final[int] = 0x17
DER_TAG_GEN_TIME: Final[int] = 0x18
DER_TAG_SEQUENCE: Final[int] = 0x30
DER_TAG_SAN_DNS: Final[int] = 0x82
DER_TAG_SAN_IP: Final[int] = 0x87
DER_MIN_TLV_BYTES: Final[int] = 2


def scan_der_nodes(der: bytes, max_nodes: int = 128) -> list[DerNode]:
    nodes: list[DerNode] = []
    stack: list[tuple[int, int]] = [(0, len(der))]
    while stack and len(nodes) < max_nodes:
        pos, end = stack.pop()
        while pos + DER_MIN_TLV_BYTES <= end and len(nodes) < max_nodes:
            tag = der[pos]
            b1 = der[pos + 1]
            if b1 < DER_SHORT_LEN_LIMIT:
                hdr_len = 2
                val_len = b1
            elif b1 == DER_SHORT_LEN_LIMIT or b1 > DER_MAX_LONG_LEN_TAG:
                break
            else:
                n_len = b1 & 0x7F
                if pos + 2 + n_len > end:
                    break

                val_len = int.from_bytes(der[pos + 2 : pos + 2 + n_len], "big")
                hdr_len = 2 + n_len

            node_end = pos + hdr_len + val_len
            if node_end > end:
                break

            node = DerNode(offset=pos, hdr_len=hdr_len, val_len=val_len, tag=tag)
            nodes.append(node)
            # Recurse into constructed TLVs and X.509 extension `OCTET STRING` wrappers.
            if (tag & 0x20) != 0 or (
                tag == DER_TAG_OCTET_STRING
                and val_len >= DER_MIN_TLV_BYTES
                and der[node.val_start] == DER_TAG_SEQUENCE
            ):
                stack.append((node.val_start, node_end))

            pos = node_end

    return nodes


def _encode_der_len(length: int) -> bytes:
    if length < DER_SHORT_LEN_LIMIT:
        return bytes([length])

    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([DER_SHORT_LEN_LIMIT | len(raw)]) + raw


DER_MIN_OID_BYTES: Final[int] = 3
DER_MIN_TIME_BYTES: Final[int] = 10
DER_MIN_TRUNC_BYTES: Final[int] = 8
DER_SIG_TAIL_BYTES: Final[int] = 32


def mutate_cert_der(  # noqa: C901, PLR0911, PLR0912, PLR0915
    cert: bytes, rng: random.Random
) -> tuple[bytes, str]:
    nodes = scan_der_nodes(cert)
    op = rng.randrange(14)

    match op:
        case 0 if nodes:
            nd = rng.choice(nodes)
            if nd.val_len < DER_SHORT_LEN_LIMIT:
                new_len_bytes = bytes([0x81, nd.val_len])
            else:
                new_len_bytes = bytes([0x83, 0x00, (nd.val_len >> 8) & 0xFF, nd.val_len & 0xFF])

            mutated = (
                cert[: nd.offset + 1] + new_len_bytes + cert[nd.val_start : nd.end] + cert[nd.end :]
            )

            return mutated, "overlong_der_len"

        case 1 if nodes:
            nd = rng.choice(nodes)
            mutated = (
                cert[: nd.offset + 1]
                + b"\x80"
                + cert[nd.val_start : nd.end]
                + b"\x00\x00"
                + cert[nd.end :]
            )

            return mutated, "indefinite_ber_len"

        case 2:
            extra = rng.choice((b"\x00", b"\x05\x00", b"\x30\x00"))
            return cert + extra, "trailing_outer_bytes"

        case 3:
            ints = [n for n in nodes if n.tag == DER_TAG_INTEGER and n.val_len >= 1]
            if ints:
                nd = rng.choice(ints)
                val = cert[nd.val_start : nd.end]
                match rng.randrange(4):
                    case 0:
                        new_val = bytes([val[0] | 0x80]) + val[1:]
                    case 1:
                        new_val = b"\x00\x00" + val
                    case 2:
                        new_val = b"\x00"
                    case _:
                        new_val = b""

                mutated = (
                    cert[: nd.offset]
                    + bytes([DER_TAG_INTEGER])
                    + _encode_der_len(len(new_val))
                    + new_val
                    + cert[nd.end :]
                )

                return mutated, "integer_canonicality"

        case 4:
            bits = [
                n for n in nodes if n.tag == DER_TAG_BIT_STRING and n.val_len >= DER_MIN_TLV_BYTES
            ]

            if bits:
                nd = rng.choice(bits)
                ba = bytearray(cert)
                ba[nd.val_start] = rng.choice((1, 3, 7, 8, 255))
                return bytes(ba), "bitstring_unused_bits"

        case 5:
            bools = [n for n in nodes if n.tag == DER_TAG_BOOLEAN and n.val_len == 1]
            if bools:
                nd = rng.choice(bools)
                ba = bytearray(cert)
                ba[nd.val_start] = rng.choice((0x00, 0x01, 0x7F))
                return bytes(ba), "boolean_noncanonical_or_ca_flip"

        case 6:
            times = [
                n
                for n in nodes
                if n.tag in (DER_TAG_UTC_TIME, DER_TAG_GEN_TIME) and n.val_len >= DER_MIN_TIME_BYTES
            ]

            if times:
                nd = rng.choice(times)
                wrong_century = (
                    b"20490101000000Z" if nd.tag == DER_TAG_UTC_TIME else b"490101000000Z"
                )

                bad_time = rng.choice(
                    (
                        b"250229000000Z",
                        b"251301000000Z",
                        b"250601250000Z",
                        b"2506011200+0000",
                        b"20250601120000.5Z",
                        wrong_century,
                    )
                )

                new_tag = rng.choice((nd.tag, DER_TAG_UTC_TIME, DER_TAG_GEN_TIME))
                mutated = (
                    cert[: nd.offset]
                    + bytes([new_tag])
                    + _encode_der_len(len(bad_time))
                    + bad_time
                    + cert[nd.end :]
                )

                return mutated, "x509_time_mutation"

        case 7 if nodes:
            nd = rng.choice(nodes)
            ba = bytearray(cert)
            ba[nd.offset] = rng.choice((0x30, 0x31, 0x04, 0x05, 0x13, 0x0C, 0x16, 0xA0, 0xA3, 0x82))
            return bytes(ba), "asn1_tag_swap"

        case 8:
            oids = [n for n in nodes if n.tag == DER_TAG_OID and n.val_len >= DER_MIN_OID_BYTES]
            if oids:
                nd = rng.choice(oids)
                ba = bytearray(cert)
                idx = rng.randrange(nd.val_start, nd.end)
                ba[idx] ^= 1 << rng.randrange(7)
                return bytes(ba), "oid_bitflip"

        case 9:
            sans = [n for n in nodes if n.tag in (DER_TAG_SAN_DNS, DER_TAG_SAN_IP)]
            if sans:
                nd = rng.choice(sans)
                if nd.tag == DER_TAG_SAN_DNS:
                    bad_dns = rng.choice(
                        (
                            b"*.com",
                            b"*a.corpus.example.test",
                            b"a.*.corpus.example.test",
                            b"*.*.corpus.example.test",
                            b"xn--_invalid.example.test",
                            b"nul\x00.example.test",
                            b"",
                        )
                    )

                    mutated = (
                        cert[: nd.offset]
                        + b"\x82"
                        + _encode_der_len(len(bad_dns))
                        + bad_dns
                        + cert[nd.end :]
                    )
                else:
                    bad_ip = rng.choice((b"\x7f\x00\x00", b"\x7f\x00\x00\x01\x01", bytes(15)))
                    mutated = (
                        cert[: nd.offset]
                        + b"\x87"
                        + _encode_der_len(len(bad_ip))
                        + bad_ip
                        + cert[nd.end :]
                    )

                return mutated, "san_edge_mutation"

        case 10 if len(cert) > DER_MIN_TRUNC_BYTES:
            cut = rng.randrange(1, len(cert))
            return cert[:cut], "truncated_der"

        case 11 if nodes:
            nd = rng.choice(nodes)
            inflated = min(nd.val_len + rng.randint(1, 64), 65535)
            mutated = cert[: nd.offset + 1] + _encode_der_len(inflated) + cert[nd.val_start :]
            return mutated, "inflated_tlv_len"

        case 12 if len(cert) > DER_SIG_TAIL_BYTES:
            ba = bytearray(cert)
            idx = len(ba) - 1 - rng.randrange(min(DER_SIG_TAIL_BYTES, len(ba) - 1))
            ba[idx] ^= 1 << rng.randrange(8)
            return bytes(ba), "signature_bitflip"

        case _:
            pass

    ba = bytearray(cert)
    idx = rng.randrange(len(ba))
    ba[idx] ^= 1 << rng.randrange(8)
    return bytes(ba), "raw_byte_bitflip"


def mutate_x509_case(base: X509Case, rng: random.Random) -> X509Case:
    anchors = list(base.anchors)
    chain = list(base.chain)
    now_unix = base.now_unix
    purpose = base.purpose
    server_name = base.server_name
    tag = "mut"

    match rng.randrange(10):
        case 0 | 1 | 2 | 3 if chain:
            chain[0], tag = mutate_cert_der(chain[0], rng)
        case 4 | 5 if chain:
            c_idx = rng.randrange(len(chain))
            chain[c_idx], tag = mutate_cert_der(chain[c_idx], rng)
        case 6 if anchors:
            a_idx = rng.randrange(len(anchors))
            anchors[a_idx], tag = mutate_cert_der(anchors[a_idx], rng)
        case 7:
            now_unix = rng.choice(
                (
                    NOW_UNIX - 86_400 * 10 - 1,
                    NOW_UNIX - 86_400 * 10,
                    NOW_UNIX + 86_400 * 30,
                    NOW_UNIX + 86_400 * 30 + 1,
                    0,
                    4_102_444_800,
                )
            )

            tag = "timestamp_boundary"
        case 8:
            server_name = rng.choice(
                (
                    "wrong.corpus.example.test",
                    "a.b.wild.corpus.example.test",
                    "wild.corpus.example.test",
                    "sub.app.nc.example.test",
                    "evil.secret.nc.example.test",
                    "10.10.99.5",
                    "10.10.2.9",
                    "192.168.1.1",
                    "[2001:db8::99]",
                    "xn--_bad.corpus.example.test",
                    "",
                    "bad..host",
                )
            )

            tag = "server_name_mutation"
        case _:
            topo = rng.randrange(5)
            match topo:
                case 0 if len(chain) > 1:
                    chain = chain[:1]
                case 1:
                    chain = list(reversed(chain))
                case 2 if chain:
                    chain = chain + [chain[0]] * rng.randint(1, 7)
                case 3:
                    purpose = 1 - purpose
                case _:
                    chain = []

            tag = f"topology_{topo}"

    return X509Case(
        label=f"{base.label}:{tag}",
        now_unix=now_unix,
        purpose=purpose,
        server_name=server_name,
        anchors=tuple(anchors),
        chain=tuple(chain),
    )


def _build_carbyne_examples() -> tuple[Path, Path]:
    run_cmd(
        [
            "cargo",
            "build",
            "--release",
            "-p",
            "carbyne-tls",
            "--example",
            "x509_diff_oracle",
            "--example",
            "tls_fuzz",
            "--target",
            HOST_TARGET,
        ]
    )

    rel_dir = REPO_ROOT / "target" / HOST_TARGET / "release" / "examples"
    x509_bin = rel_dir / "x509_diff_oracle"
    tls_bin = rel_dir / "tls_fuzz"
    if not x509_bin.is_file() or not tls_bin.is_file():
        raise ScriptError("failed to build x509_diff_oracle / tls_fuzz release examples")

    return x509_bin, tls_bin


def _compile_openssl_worker(tmp_dir: Path) -> Path:
    cc = require_tool("cc")
    inc_dir = require_env_path("CARBYNE_OPENSSL_INCLUDE_DIR")
    lib_dir = require_env_path("CARBYNE_OPENSSL_LIB_DIR")
    c_src = tmp_dir / "openssl_x509_worker.c"
    out_bin = tmp_dir / "openssl_x509_worker"
    c_src.write_text(OPENSSL_X509_WORKER_C, encoding="utf-8")

    run_cmd(
        [
            cc,
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            str(c_src),
            f"-I{inc_dir}",
            f"-L{lib_dir}",
            f"-Wl,-rpath,{lib_dir}",
            "-lcrypto",
            "-o",
            str(out_bin),
        ]
    )

    return out_bin


def _compile_go_worker(tmp_dir: Path) -> tuple[Path, list[X509Case]]:
    go_bin = require_tool("go")
    go_src = tmp_dir / "go_x509_worker.go"
    out_bin = tmp_dir / "go_x509_worker"
    go_src.write_text(GO_X509_WORKER_SRC, encoding="utf-8")
    run_cmd([go_bin, "build", "-o", str(out_bin), str(go_src)])

    corpus_json = run_cmd([str(out_bin), "--emit-corpus"]).stdout
    raw_list = json.loads(corpus_json)
    corpus = [
        X509Case(
            label=str(item["label"]),
            now_unix=int(item["now_unix"]),
            purpose=int(item["purpose"]),
            server_name=str(item["server_name"]),
            anchors=tuple(base64.b64decode(a) for a in item["anchors"]),
            chain=tuple(base64.b64decode(c) for c in item["chain"]),
            expect_valid=bool(item["expect_valid"]),
        )
        for item in raw_list
    ]

    return out_bin, corpus


@dataclass(frozen=True, slots=True)
class X509ShardJob:
    x509_oracle_bin: Path
    ossl_bin: Path
    go_bin: Path
    corpus: list[X509Case]
    seed: int
    start_idx: int
    end_idx: int
    reproduce_case: int | None


def _eval_x509_worker_shard(job: X509ShardJob) -> tuple[int, int, int]:
    carbyne_w = BatchOracleWorker("carbyne-x509", [str(job.x509_oracle_bin)])
    ossl_w = BatchOracleWorker("openssl-3.5-x509", [str(job.ossl_bin)])
    go_w = BatchOracleWorker("go-1.27-x509", [str(job.go_bin)])
    agreed_accept = 0
    agreed_reject = 0
    stricter_carbyne = 0

    try:
        done = job.start_idx
        while done < job.end_idx:
            take = min(BATCH_SIZE, job.end_idx - done)
            batch: list[X509Case] = []
            for k in range(take):
                global_idx = done + k
                case_rng = random.Random(  # noqa: S311
                    job.seed ^ ((global_idx + 1) * 0x9E37_79B9_7F4A_7C15)
                )

                base_case = job.corpus[global_idx % len(job.corpus)]
                batch.append(mutate_x509_case(base_case, case_rng))

            frame = encode_batch(batch)
            r_res = carbyne_w.eval_batch(frame, take)
            o_res = ossl_w.eval_batch(frame, take)
            g_res = go_w.eval_batch(frame, take)

            for k, case in enumerate(batch):
                global_idx = done + k
                r_ok = r_res[k] == 0
                o_ok = o_res[k] == 0
                g_ok = g_res[k] == 0

                if job.reproduce_case == global_idx:
                    r_name = X509_ERROR_NAMES.get(r_res[k], str(r_res[k]))
                    print(
                        f"REPRO case={global_idx} label={case.label} "
                        f"carbyne={r_ok}({r_name}) openssl={o_ok} go={g_ok}"
                    )

                if r_ok and not o_ok and not g_ok:
                    raise ScriptError(
                        f"PERMISSIVE X.509 FALSE-ACCEPT at case #{global_idx} (`{case.label}`)!\n"
                        f"  carbyne-tls = Ok, OpenSSL 3.5 = Reject, Go 1.27 = Reject\n"
                        f"  Reproduce: uv run --no-project --script ./scripts/fuzz_x509_tls.py "
                        f"--seed {job.seed:#x} --x509-iters {global_idx + 1} "
                        f"--reproduce-case {global_idx}"
                    )

                if r_ok:
                    agreed_accept += 1
                elif not o_ok or not g_ok:
                    agreed_reject += 1
                else:
                    stricter_carbyne += 1

            done += take
    finally:
        carbyne_w.close()
        ossl_w.close()
        go_w.close()

    return agreed_accept, agreed_reject, stricter_carbyne


def run_x509_differential_fuzz(
    x509_oracle_bin: Path,
    *,
    seed: int,
    iters: int,
    reproduce_case: int | None = None,
) -> None:
    t0 = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="carbyne_x509_fuzz_") as td:
        tmp_dir = Path(td)
        ossl_bin = _compile_openssl_worker(tmp_dir)
        go_bin, corpus = _compile_go_worker(tmp_dir)

        # 1. Verify golden baseline corpus agreement across all 3 implementations!
        carbyne_w = BatchOracleWorker("carbyne-x509", [str(x509_oracle_bin)])
        ossl_w = BatchOracleWorker("openssl-3.5-x509", [str(ossl_bin)])
        go_w = BatchOracleWorker("go-1.27-x509", [str(go_bin)])

        try:
            base_frame = encode_batch(corpus)
            r_base = carbyne_w.eval_batch(base_frame, len(corpus))
            o_base = ossl_w.eval_batch(base_frame, len(corpus))
            g_base = go_w.eval_batch(base_frame, len(corpus))

            for idx, case in enumerate(corpus):
                want_ok = bool(case.expect_valid)
                r_ok = r_base[idx] == 0
                o_ok = o_base[idx] == 0
                g_ok = g_base[idx] == 0

                if (r_ok, o_ok, g_ok) != (want_ok, want_ok, want_ok):
                    r_name = X509_ERROR_NAMES.get(r_base[idx], str(r_base[idx]))
                    raise ScriptError(
                        f"baseline corpus disagreement on `{case.label}`: "
                        f"expected={want_ok}, carbyne={r_ok}({r_name}), openssl={o_ok}, go={g_ok}"
                    )
        finally:
            carbyne_w.close()
            ossl_w.close()
            go_w.close()

        # 2. Run structure-aware ASN.1 DER differential fuzzing campaign in parallel!
        t_fuzz0 = time.monotonic()
        if reproduce_case is not None:
            shards = [(reproduce_case, min(reproduce_case + 1, iters))]
        else:
            workers = max(1, min(cpu_workers(), 8, (iters + BATCH_SIZE - 1) // BATCH_SIZE))
            chunk = (iters + workers - 1) // workers
            shards = [
                (w * chunk, min((w + 1) * chunk, iters))
                for w in range(workers)
                if w * chunk < iters
            ]

        agreed_accept = 0
        agreed_reject = 0
        stricter_carbyne = 0

        with ThreadPoolExecutor(max_workers=len(shards)) as pool:
            futs = [
                pool.submit(
                    _eval_x509_worker_shard,
                    X509ShardJob(
                        x509_oracle_bin=x509_oracle_bin,
                        ossl_bin=ossl_bin,
                        go_bin=go_bin,
                        corpus=corpus,
                        seed=seed,
                        start_idx=s_start,
                        end_idx=s_end,
                        reproduce_case=reproduce_case,
                    ),
                )
                for s_start, s_end in shards
            ]

            for fut in futs:
                acc, rej, st = fut.result()
                agreed_accept += acc
                agreed_reject += rej
                stricter_carbyne += st

    dt_total = time.monotonic() - t0
    dt_fuzz = time.monotonic() - t_fuzz0
    rate = iters / max(dt_fuzz, 1e-6)

    print(
        f"  PASS: X.509 differential fuzzing ({iters} mutated chains in {dt_fuzz:.2f}s "
        f"[{dt_total:.2f}s incl worker compile], {rate:,.0f} chains/s; "
        f"accept={agreed_accept}, reject={agreed_reject}, stricter={stricter_carbyne}, "
        f"permissive_false_accepts=0)"
    )


def run_tls_stateful_fuzz(tls_fuzz_bin: Path, *, seed: int, iters: int) -> None:
    t0 = time.monotonic()
    res = run_cmd([str(tls_fuzz_bin), "--seed", hex(seed), "--iters", str(iters)])
    dt = time.monotonic() - t0
    rate = iters / max(dt, 1e-6)
    summary = res.stdout.strip()
    print(f"  PASS: Stateful TLS 1.3 fuzzing ({summary} in {dt:.2f}s, {rate:,.0f} sessions/s)")


def main() -> int:
    parser = argparse.ArgumentParser(description="X.509 differential & stateful TLS 1.3 fuzzer")
    parser.add_argument("--seed", type=lambda s: int(s, 0), default=0x5243_4F52_455F_465A)
    parser.add_argument("--x509-iters", type=int, default=10_000)
    parser.add_argument("--tls-iters", type=int, default=25_000)
    parser.add_argument("--reproduce-case", type=int, default=None)
    args = parser.parse_args()

    x509_bin, tls_bin = _build_carbyne_examples()
    if args.x509_iters > 0:
        run_x509_differential_fuzz(
            x509_bin,
            seed=args.seed,
            iters=args.x509_iters,
            reproduce_case=args.reproduce_case,
        )

    if args.tls_iters > 0:
        run_tls_stateful_fuzz(tls_bin, seed=args.seed, iters=args.tls_iters)

    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ScriptError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
