"""PQC-Web-Defense: Multi-family hybrid post-quantum and crypto-agile web defense package."""
from __future__ import annotations

__version__ = "0.1.0"

from pqc_defense.aead import HybridWebAEAD
from pqc_defense.agility import CryptoAgilityController
from pqc_defense.combiner import HybridKEMSuite, HybridSignatureSuite
from pqc_defense.edge_configs import render_edge_bundle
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
    "WebTokenAuthority",
    "kem_decap",
    "kem_encap",
    "kem_keygen",
    "openssl_available",
    "render_edge_bundle",
    "sig_keygen",
    "sig_sign",
    "sig_verify",
    "zeroize",
]
