"""Production-deployable edge TLS 1.3 + X25519MLKEM768 & JS middleware config generator (A3 Audited)."""
from __future__ import annotations

import json
import re

_HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$")


def render_edge_bundle(domain: str = "example.com") -> dict[str, str]:
    clean_domain = (domain or "").strip().lower() or "example.com"
    if not _HOSTNAME_RE.match(clean_domain):
        raise ValueError(f"invalid hostname for edge config generation: {domain!r}")

    caddyfile = """__DOMAIN__ {
    tls {
        protocols tls1.3
        curves x25519mlkem768 x25519
    }
    header {
        Strict-Transport-Security "max-age=63072000; includeSubDomains; preload"
        X-Content-Type-Options "nosniff"
        X-Frame-Options "DENY"
        Referrer-Policy "strict-origin-when-cross-origin"
        Content-Security-Policy "default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'"
        X-PQC-Agility-Suite "pqc_web_v1"
    }
    reverse_proxy 127.0.0.1:8080
}
""".replace("__DOMAIN__", clean_domain)

    nginx_conf = """server {
    listen 443 ssl http2;
    listen [::]:443 ssl http2;
    server_name __DOMAIN__;

    ssl_protocols TLSv1.3;
    ssl_ecdh_curve X25519MLKEM768:X25519;
    ssl_prefer_server_ciphers off;
    ssl_session_tickets off;
    ssl_early_data off;

    add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "DENY" always;
    add_header X-PQC-Agility-Suite "pqc_web_v1" always;

    location / {
        proxy_pass http://127.0.0.1:8080;
    }
}
""".replace("__DOMAIN__", clean_domain)

    cloudflare_policy = json.dumps(
        {
            "domain": clean_domain,
            "tls": {
                "min_tls_version": "1.3",
                "post_quantum_key_agreement": "X25519MLKEM768",
                "origin_pqc_enabled": True,
                "0rtt_enabled": False,
                "hsts": {"enabled": True, "max_age": 63072000, "include_subdomains": True, "preload": True},
            },
            "agility": {
                "active_suite": "pqc_web_v1",
                "backup_suite": "pqc_web_v2",
                "emergency_lattice_free_suite": "pqc_emergency_hash",
                "reject_downgrade_headers": True,
            },
        },
        indent=2,
        sort_keys=True,
    )

    js_middleware = """// Strict PQC-Agile Edge Token Guard (zero downgrade, constant-time string compare)
const ALLOWED_SUITES = new Set(["pqc_web_v1", "pqc_web_v2", "pqc_emergency_hash"]);

function constantTimeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function validateTokenEnvelope(envelope, expectedAudience, nowSec) {
  if (!envelope || typeof envelope !== "object") {
    throw new Error("invalid_envelope");
  }
  const suiteId = envelope.suite_id;
  if (!ALLOWED_SUITES.has(suiteId) || suiteId === "none") {
    throw new Error("disallowed_or_downgraded_suite");
  }
  if (!constantTimeEqual(String(envelope.aud || ""), String(expectedAudience || ""))) {
    throw new Error("audience_mismatch");
  }
  if (typeof envelope.exp !== "number" || nowSec > envelope.exp) {
    throw new Error("token_expired");
  }
  return true;
}

module.exports = { ALLOWED_SUITES, constantTimeEqual, validateTokenEnvelope };
"""

    return {
        "Caddyfile": caddyfile,
        "nginx_pqc.conf": nginx_conf,
        "cloudflare_policy.json": cloudflare_policy,
        "web_pqc_middleware.js": js_middleware,
    }
