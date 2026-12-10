"""PQC-Defense: Multi-family hybrid post-quantum and crypto-agile defense package."""
from __future__ import annotations

__version__ = "1.0.0"

from pqc_defense.aead import HybridWebAEAD
from pqc_defense.agility import CryptoAgilityController
from pqc_defense.combiner import HybridKEMSuite, HybridSignatureSuite
from pqc_defense.edge_configs import render_edge_bundle
from pqc_defense.fleet_scan import (
    build_cbom,
    build_pqc_client_hello,
    build_sarif,
    check_tls_regression,
    parse_tls_server_hello_pqc,
    sign_posture_receipt,
    validate_target_policy,
    verify_posture_receipt,
)
from pqc_defense.manifests import build_manifest, hash_file_sha512, sign_manifest, verify_manifest
from pqc_defense.mcp_guard import MCPGuardProxy, canonicalize_tools, diff_tools, seal_mcp_manifest, verify_mcp_manifest
from pqc_defense.primitives import (
    kem_decap,
    kem_encap,
    kem_keygen,
    openssl_available,
    sig_keygen,
    sig_sign,
    sig_verify,
    zeroize,
)
from pqc_defense.web_tokens import WebTokenAuthority

__all__ = [
    "CryptoAgilityController",
    "HybridKEMSuite",
    "HybridWebAEAD",
    "HybridSignatureSuite",
    "MCPGuardProxy",
    "WebTokenAuthority",
    "build_cbom",
    "build_manifest",
    "build_pqc_client_hello",
    "build_sarif",
    "canonicalize_tools",
    "check_tls_regression",
    "diff_tools",
    "hash_file_sha512",
    "kem_decap",
    "kem_encap",
    "kem_keygen",
    "openssl_available",
    "parse_tls_server_hello_pqc",
    "render_edge_bundle",
    "seal_mcp_manifest",
    "sig_keygen",
    "sig_sign",
    "sig_verify",
    "sign_manifest",
    "sign_posture_receipt",
    "validate_target_policy",
    "verify_manifest",
    "verify_mcp_manifest",
    "verify_posture_receipt",
    "zeroize",
]
