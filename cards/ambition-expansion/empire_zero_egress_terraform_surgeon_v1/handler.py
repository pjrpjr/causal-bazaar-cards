#!/usr/bin/env python3
"""Causal Hand: Zero-Egress Terraform Surgeon & Exact Savings Proof (pure Python 3.12 stdlib)."""

from __future__ import annotations

from fractions import Fraction
import hashlib
import ipaddress
import json
import re
from typing import Any
from urllib.parse import urlparse

_SOURCE_CLOUDS: dict[str, dict[str, Fraction]] = {
    # Published on-demand internet egress, cross-AZ, NAT, and storage list rates (USD/GB).
    "aws_s3_cloudfront": {
        "egress_per_gb": Fraction("0.085"),
        "cross_az_per_gb": Fraction("0.02"),
        "nat_per_gb": Fraction("0.045"),
        "storage_per_gb": Fraction("0.023"),
    },
    "gcp_gcs": {
        "egress_per_gb": Fraction("0.11"),
        "cross_az_per_gb": Fraction("0.01"),
        "nat_per_gb": Fraction("0.045"),
        "storage_per_gb": Fraction("0.020"),
    },
    "azure_blob": {
        "egress_per_gb": Fraction("0.087"),
        "cross_az_per_gb": Fraction("0.02"),
        "nat_per_gb": Fraction("0.045"),
        "storage_per_gb": Fraction("0.0184"),
    },
}

_TARGET_RAILS: dict[str, dict[str, Fraction]] = {
    "cloudflare_r2": {
        "egress_per_gb": Fraction("0"),
        "cross_az_per_gb": Fraction("0"),
        "nat_per_gb": Fraction("0"),
        "storage_per_gb": Fraction("0.015"),
    },
    "backblaze_b2_cf": {
        "egress_per_gb": Fraction("0"),
        "cross_az_per_gb": Fraction("0"),
        "nat_per_gb": Fraction("0"),
        "storage_per_gb": Fraction("0.006"),
    },
    "tigris": {
        "egress_per_gb": Fraction("0"),
        "cross_az_per_gb": Fraction("0"),
        "nat_per_gb": Fraction("0"),
        "storage_per_gb": Fraction("0.020"),
    },
}

_DOMAIN_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{1,126}$")


def _ssrf_check_optional_url(url: str) -> tuple[bool, str]:
    parsed = urlparse(url.strip())
    if parsed.scheme not in ("http", "https"):
        return False, "scheme_must_be_http_or_https"
    host = (parsed.hostname or "").strip().lower()
    if not host or host in ("localhost", "localhost.localdomain") or host.endswith(".local") or host.endswith(".internal"):
        return False, "loopback_or_internal_hostname_blocked"
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            return False, "non_public_ip_blocked"
    except ValueError:
        pass
    return True, "ok"


def _nonneg_fraction(val: Any, name: str, *, allow_zero: bool = True) -> tuple[Fraction | None, str | None]:
    if val is None:
        return Fraction(0, 1), None
    if isinstance(val, bool):
        return None, f"{name}_must_be_numeric"
    try:
        f = Fraction(str(val))
    except Exception:
        return None, f"{name}_invalid_numeric"
    if f < 0 or (not allow_zero and f <= 0):
        return None, f"{name}_must_be_{'non_negative' if allow_zero else 'positive'}"
    return f, None


def _usd(f: Fraction) -> str:
    return f"{float(f):.2f}"


def handle(inputs: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    del ctx
    if not isinstance(inputs, dict):
        return {"ok": False, "error": "inputs_must_be_dict"}

    source_cloud = str(inputs.get("source_cloud") or "aws_s3_cloudfront").strip().lower()
    if source_cloud not in _SOURCE_CLOUDS:
        return {"ok": False, "error": f"unsupported_source_cloud:{source_cloud}"}

    target_rail = str(inputs.get("target_rail") or "cloudflare_r2").strip().lower()
    if target_rail not in _TARGET_RAILS:
        return {"ok": False, "error": f"unsupported_target_rail:{target_rail}"}

    webhook_url = inputs.get("webhook_url") or inputs.get("origin_url")
    if webhook_url is not None:
        ok_u, err_u = _ssrf_check_optional_url(str(webhook_url))
        if not ok_u:
            return {"ok": False, "error": f"ssrf_blocked:{err_u}"}

    egress_gb, err = _nonneg_fraction(inputs.get("monthly_egress_gb"), "monthly_egress_gb", allow_zero=False)
    if err or egress_gb is None:
        return {"ok": False, "error": err or "monthly_egress_gb_required"}
    cross_az_gb, err = _nonneg_fraction(inputs.get("monthly_cross_az_gb"), "monthly_cross_az_gb")
    if err or cross_az_gb is None:
        return {"ok": False, "error": err}
    nat_gb, err = _nonneg_fraction(inputs.get("monthly_nat_gb"), "monthly_nat_gb")
    if err or nat_gb is None:
        return {"ok": False, "error": err}
    storage_gb, err = _nonneg_fraction(inputs.get("storage_gb"), "storage_gb")
    if err or storage_gb is None:
        return {"ok": False, "error": err}

    bucket_or_domain = str(inputs.get("bucket_or_domain") or "").strip()
    if not bucket_or_domain or not _DOMAIN_RE.match(bucket_or_domain):
        return {"ok": False, "error": "valid_bucket_or_domain_required"}

    src = _SOURCE_CLOUDS[source_cloud]
    dst = _TARGET_RAILS[target_rail]

    base_egress = egress_gb * src["egress_per_gb"]
    base_az = cross_az_gb * src["cross_az_per_gb"]
    base_nat = nat_gb * src["nat_per_gb"]
    base_storage = storage_gb * src["storage_per_gb"]
    baseline_total = base_egress + base_az + base_nat + base_storage

    target_total = storage_gb * dst["storage_per_gb"]
    monthly_savings = baseline_total - target_total
    annual_savings = monthly_savings * 12
    collapse_pct = float((monthly_savings / baseline_total) * 100) if baseline_total > 0 else 0.0

    slug = re.sub(r"[^a-zA-Z0-9_-]", "-", bucket_or_domain).strip("-") or "empire-zero-egress"
    if target_rail == "cloudflare_r2":
        terraform_hcl = (
            f'resource "cloudflare_r2_bucket" "{slug.replace("-", "_")}_zero_egress" {{\n'
            f'  account_id = var.cloudflare_account_id\n'
            f'  name       = "{slug}"\n'
            f'  location   = "WNAM"\n'
            f'}}\n'
        )
        rclone_cmd = f"rclone sync src:{bucket_or_domain} r2:{slug} --transfers=32 --fast-list"
    else:
        terraform_hcl = (
            f'# Zero-egress custom domain proxy via Bandwidth Alliance -> {target_rail}\n'
            f'resource "cloudflare_record" "{slug.replace("-", "_")}_alias" {{\n'
            f'  zone_id = var.cloudflare_zone_id\n'
            f'  name    = "{slug}"\n'
            f'  type    = "CNAME"\n'
            f'  value   = var.{target_rail}_origin_host\n'
            f'  proxied = true\n'
            f'}}\n'
        )
        rclone_cmd = f"rclone sync src:{bucket_or_domain} {target_rail}:{slug} --transfers=32"

    worker_snippet = (
        "export default {\n"
        "  async fetch(request, env) {\n"
        f'    const key = new URL(request.url).pathname.slice(1) || "index.html";\n'
        "    const obj = await env.ZERO_EGRESS_BUCKET.get(key);\n"
        '    if (!obj) return new Response("Not Found", { status: 404 });\n'
        "    return new Response(obj.body, { headers: { \"Cache-Control\": \"public, max-age=86400\" } });\n"
        "  },\n"
        "};\n"
    )

    proof_payload = {
        "source_cloud": source_cloud,
        "target_rail": target_rail,
        "bucket_or_domain": bucket_or_domain,
        "baseline_monthly_usd": _usd(baseline_total),
        "target_monthly_usd": _usd(target_total),
        "monthly_savings_usd": _usd(monthly_savings),
        "annual_savings_usd": _usd(annual_savings),
    }
    proof_sha256 = hashlib.sha256(
        json.dumps(proof_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    return {
        "ok": True,
        "source_cloud": source_cloud,
        "target_rail": target_rail,
        "bucket_or_domain": bucket_or_domain,
        "baseline_monthly_usd": _usd(baseline_total),
        "baseline_breakdown_usd": {
            "egress": _usd(base_egress),
            "cross_az": _usd(base_az),
            "nat_gateway": _usd(base_nat),
            "storage": _usd(base_storage),
        },
        "target_monthly_usd": _usd(target_total),
        "monthly_savings_usd": _usd(monthly_savings),
        "annual_savings_usd": _usd(annual_savings),
        "egress_collapse_pct": round(collapse_pct, 2),
        "patches": {
            "terraform_hcl": terraform_hcl,
            "rclone_migration_cmd": rclone_cmd,
            "cloudflare_worker_js": worker_snippet,
        },
        "savings_proof_sha256": proof_sha256,
    }
