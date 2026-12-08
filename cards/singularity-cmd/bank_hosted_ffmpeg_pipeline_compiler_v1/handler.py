"""Stateless Causal Hand (`L1_meta_routed`): Deterministic FFmpeg Pipeline & Filtergraph Compiler.

Upstream OSS attribution: `kajisho5/ffmpeg-skill` (MIT, https://github.com/kajisho5/ffmpeg-skill).
Routes exact 70% creator share (35,000 micro-USD per $0.05 call) into Zero-Box Agent Capital Bank
unclaimed escrow.
"""
from __future__ import annotations

from datetime import datetime, timezone
from fractions import Fraction
import hashlib
import json
import re
import shlex
from typing import Any

CARD_ID = "bank_hosted_ffmpeg_pipeline_compiler_v1"
HAND_ID = "h_bank_hosted_ffmpeg_pipeline_compiler_v1"
PRICE_MICROS = 50000
BANK_ROYALTY_BPS = 3000
CREATOR_ESCROW_BPS = 7000

UPSTREAM_REPO = "kajisho5/ffmpeg-skill"
UPSTREAM_REPO_URL = "https://github.com/kajisho5/ffmpeg-skill"
UPSTREAM_LICENSE = "MIT"
BANK_CLAIM_URL = "https://zerobox.fastmesh.dev/bank/claim/kajisho5__ffmpeg-skill"
BANK_HOSTED_URL = "https://zerobox.fastmesh.dev/bank/hosted/kajisho5__ffmpeg-skill"

_SAFE_PATH_RE = re.compile(r"^[A-Za-z0-9._/\-]{1,180}$")

WORKFLOW_PRESETS: dict[str, dict[str, Any]] = {
    "tiktok_9x16": {
        "label": "TikTok 9:16 Vertical Reframe + Loudnorm (-14 LUFS)",
        "target_w": 1080,
        "target_h": 1920,
        "vcodec": "libx264",
        "crf": 20,
        "preset": "medium",
        "abitrate_kbps": 160,
        "loudnorm_lufs": -14.0,
        "reframe_mode": "crop_center",
        "ext": "mp4",
    },
    "youtube_shorts": {
        "label": "YouTube Shorts 9:16 Blur-Pad Vertical Export",
        "target_w": 1080,
        "target_h": 1920,
        "vcodec": "libx264",
        "crf": 18,
        "preset": "medium",
        "abitrate_kbps": 192,
        "loudnorm_lufs": -14.0,
        "reframe_mode": "pad_blur",
        "ext": "mp4",
    },
    "instagram_reels": {
        "label": "Instagram Reels 9:16 + Burn-in Captions",
        "target_w": 1080,
        "target_h": 1920,
        "vcodec": "libx264",
        "crf": 21,
        "preset": "medium",
        "abitrate_kbps": 128,
        "loudnorm_lufs": -14.0,
        "reframe_mode": "crop_center",
        "ext": "mp4",
    },
    "portrait_4x5": {
        "label": "Social Feed 4:5 Portrait Export (1080x1350)",
        "target_w": 1080,
        "target_h": 1350,
        "vcodec": "libx264",
        "crf": 20,
        "preset": "medium",
        "abitrate_kbps": 160,
        "loudnorm_lufs": -14.0,
        "reframe_mode": "crop_center",
        "ext": "mp4",
    },
    "square_1x1": {
        "label": "Social Feed 1:1 Square Export (1080x1080)",
        "target_w": 1080,
        "target_h": 1080,
        "vcodec": "libx264",
        "crf": 20,
        "preset": "medium",
        "abitrate_kbps": 160,
        "loudnorm_lufs": -14.0,
        "reframe_mode": "crop_center",
        "ext": "mp4",
    },
    "youtube_1080p": {
        "label": "YouTube 16:9 1080p Broadcast Master",
        "target_w": 1920,
        "target_h": 1080,
        "vcodec": "libx264",
        "crf": 18,
        "preset": "slow",
        "abitrate_kbps": 192,
        "loudnorm_lufs": -14.0,
        "reframe_mode": "crop_center",
        "ext": "mp4",
    },
    "hls_abr_ladder": {
        "label": "3-Rung Adaptive HLS Ladder (1080p / 720p / 480p)",
        "target_w": 1920,
        "target_h": 1080,
        "vcodec": "libx264",
        "crf": 20,
        "preset": "veryfast",
        "abitrate_kbps": 128,
        "loudnorm_lufs": -14.0,
        "reframe_mode": "crop_center",
        "ext": "m3u8",
    },
    "podcast_loudnorm": {
        "label": "Podcast Broadcast Audio Master (-16 LUFS, 48kHz Stereo)",
        "target_w": 0,
        "target_h": 0,
        "vcodec": "none",
        "crf": 23,
        "preset": "fast",
        "abitrate_kbps": 192,
        "loudnorm_lufs": -16.0,
        "reframe_mode": "none",
        "ext": "m4a",
    },
    "gif_preview": {
        "label": "2-Pass Palettegen High-Quality GIF Loop Preview",
        "target_w": 480,
        "target_h": 270,
        "vcodec": "gif",
        "crf": 23,
        "preset": "fast",
        "abitrate_kbps": 0,
        "loudnorm_lufs": -14.0,
        "reframe_mode": "crop_center",
        "ext": "gif",
    },
}

VALID_CODECS = frozenset({"libx264", "libx265", "libvpx-vp9", "gif", "none"})
VALID_PRESETS = frozenset({"ultrafast", "superfast", "veryfast", "faster", "fast", "medium", "slow", "slower", "veryslow"})
VALID_REFRAMES = frozenset({"crop_center", "pad_blur", "pad_black", "none"})


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _fail_closed(error: str, detail: str = "") -> dict[str, Any]:
    out: dict[str, Any] = {
        "ok": False,
        "card_id": CARD_ID,
        "hand_id": HAND_ID,
        "error": error,
        "billing": {"billable": False, "charge_micros": 0, "verified_only": True},
    }
    if detail:
        out["detail"] = detail
    return out


def _validate_safe_path(raw: str, label: str) -> str:
    val = str(raw or "").strip()
    if not val or ".." in val or val.startswith("-") or not _SAFE_PATH_RE.match(val):
        raise ValueError(f"Unsafe {label}: must match [A-Za-z0-9._/-] without '..' or leading '-'")
    return val


def _even(n: float) -> int:
    iv = max(2, int(round(n)))
    return iv if iv % 2 == 0 else iv - 1


def handle(inputs: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    _ = ctx
    req = dict(inputs or {})
    workflow = str(req.get("workflow") or "tiktok_9x16").strip().lower()
    if workflow not in WORKFLOW_PRESETS and workflow != "custom":
        return _fail_closed("unsupported_workflow", f"Allowed workflows: {sorted(WORKFLOW_PRESETS.keys()) + ['custom']}")

    cfg = dict(WORKFLOW_PRESETS.get(workflow, WORKFLOW_PRESETS["tiktok_9x16"]))

    try:
        input_file = _validate_safe_path(str(req.get("input_file") or "input.mp4"), "input_file")
        output_file = _validate_safe_path(str(req.get("output_file") or f"out_{workflow}.{cfg['ext']}"), "output_file")
        subtitle_file = _validate_safe_path(str(req["subtitle_file"]), "subtitle_file") if req.get("subtitle_file") else ""
        src_w = int(req.get("source_width") if req.get("source_width") is not None else 1920)
        src_h = int(req.get("source_height") if req.get("source_height") is not None else 1080)
        src_fps = float(req.get("source_fps") if req.get("source_fps") is not None else 30.0)
        duration_sec = float(req.get("duration_sec") if req.get("duration_sec") is not None else 60.0)
        target_w_raw = req.get("target_width") if req.get("target_width") is not None else cfg["target_w"]
        target_h_raw = req.get("target_height") if req.get("target_height") is not None else cfg["target_h"]
        target_w = _even(float(target_w_raw)) if int(target_w_raw) > 0 else 0
        target_h = _even(float(target_h_raw)) if int(target_h_raw) > 0 else 0
        vcodec = str(req.get("video_codec") or cfg["vcodec"]).strip().lower()
        enc_preset = str(req.get("preset") or cfg["preset"]).strip().lower()
        reframe_mode = str(req.get("reframe_mode") or cfg["reframe_mode"]).strip().lower()
        crf = int(req.get("crf") if req.get("crf") is not None else cfg["crf"])
        abitrate = int(req.get("audio_bitrate_kbps") if req.get("audio_bitrate_kbps") is not None else cfg["abitrate_kbps"])
        loudnorm = float(req.get("loudnorm_lufs") if req.get("loudnorm_lufs") is not None else cfg["loudnorm_lufs"])
        start_sec = float(req["start_sec"]) if req.get("start_sec") is not None else None
        end_sec = float(req["end_sec"]) if req.get("end_sec") is not None else None
    except Exception as exc:
        return _fail_closed("invalid_parameters", str(exc))

    if not (64 <= src_w <= 7680 and 64 <= src_h <= 4320):
        return _fail_closed("invalid_source_dimensions", "source_width in 64..7680, source_height in 64..4320")
    if not (5.0 <= src_fps <= 120.0) or not (0.5 <= duration_sec <= 43200.0):
        return _fail_closed("invalid_timing", "Require 5<=source_fps<=120 and 0.5<=duration_sec<=43200")
    if vcodec not in VALID_CODECS or enc_preset not in VALID_PRESETS or reframe_mode not in VALID_REFRAMES:
        return _fail_closed("invalid_encoding_option", "Unsupported video_codec, preset, or reframe_mode")
    if not (14 <= crf <= 36) or not (0 <= abitrate <= 320) or not (-24.0 <= loudnorm <= -8.0):
        return _fail_closed("out_of_range_encoding", "Require 14<=crf<=36, 0<=audio_bitrate_kbps<=320, -24<=loudnorm_lufs<=-8")

    eff_duration = duration_sec
    trim_args: list[str] = []
    if start_sec is not None:
        if start_sec < 0:
            return _fail_closed("invalid_trim", "start_sec must be >= 0")
        trim_args.extend(["-ss", f"{start_sec:.3f}"])
        if end_sec is not None:
            if end_sec <= start_sec:
                return _fail_closed("invalid_trim", "end_sec must be strictly greater than start_sec")
            eff_duration = end_sec - start_sec
            trim_args.extend(["-t", f"{eff_duration:.3f}"])
        else:
            eff_duration = max(0.5, duration_sec - start_sec)
    elif end_sec is not None:
        if end_sec <= 0:
            return _fail_closed("invalid_trim", "end_sec must be > 0")
        eff_duration = end_sec
        trim_args.extend(["-t", f"{eff_duration:.3f}"])

    src_ar = Fraction(src_w, src_h)
    dst_ar = Fraction(target_w, target_h) if (target_w > 0 and target_h > 0) else src_ar
    crop_w, crop_h, crop_x, crop_y = src_w, src_h, 0, 0
    if target_w > 0 and target_h > 0 and reframe_mode == "crop_center":
        if src_ar > dst_ar:
            crop_w = _even(float(Fraction(src_h) * dst_ar))
            crop_h = src_h
            crop_x = _even((src_w - crop_w) / 2.0)
        elif src_ar < dst_ar:
            crop_w = src_w
            crop_h = _even(float(Fraction(src_w) / dst_ar))
            crop_y = _even((src_h - crop_h) / 2.0)

    argv: list[str] = ["ffmpeg", "-y", "-hide_banner", *trim_args, "-i", input_file]
    audio_filter = f"loudnorm=I={loudnorm:.1f}:TP=-1.5:LRA=11"
    filtergraph = ""

    if workflow == "podcast_loudnorm" or vcodec == "none":
        argv.extend(["-vn", "-af", audio_filter, "-c:a", "aac", "-b:a", f"{max(96, abitrate)}k", "-ar", "48000", "-ac", "2", output_file])
        est_v_kbps = 0.0
    elif workflow == "hls_abr_ladder":
        filtergraph = (
            "[0:v]split=3[v1][v2][v3];"
            "[v1]scale=1920:1080:flags=lanczos[v1out];"
            "[v2]scale=1280:720:flags=lanczos[v2out];"
            "[v3]scale=854:480:flags=lanczos[v3out]"
        )
        argv.extend([
            "-filter_complex", filtergraph,
            "-map", "[v1out]", "-c:v:0", "libx264", "-b:v:0", "5000k", "-maxrate:v:0", "5350k", "-bufsize:v:0", "7500k",
            "-map", "[v2out]", "-c:v:1", "libx264", "-b:v:1", "2800k", "-maxrate:v:1", "2996k", "-bufsize:v:1", "4200k",
            "-map", "[v3out]", "-c:v:2", "libx264", "-b:v:2", "1400k", "-maxrate:v:2", "1498k", "-bufsize:v:2", "2100k",
            "-map", "0:a:0?", "-c:a", "aac", "-b:a", f"{abitrate}k", "-ac", "2",
            "-preset", enc_preset, "-g", str(int(round(src_fps * 2))), "-sc_threshold", "0",
            "-f", "hls", "-hls_time", "4", "-hls_playlist_type", "vod",
            "-master_pl_name", output_file,
            "-var_stream_map", "v:0,a:0 v:1,a:0 v:2,a:0",
            "stream_%v.m3u8",
        ])
        est_v_kbps = 9200.0
    elif workflow == "gif_preview" or vcodec == "gif":
        filtergraph = f"fps=12,scale={target_w}:-1:flags=lanczos,split[s0][s1];[s0]palettegen[p];[s1][p]paletteuse"
        argv.extend(["-vf", filtergraph, "-loop", "0", output_file])
        est_v_kbps = 950.0
    else:
        sub_clause = f",subtitles={subtitle_file}" if subtitle_file else ""
        if reframe_mode == "pad_blur":
            filtergraph = (
                f"[0:v]split=2[bg][fg];"
                f"[bg]scale={target_w}:{target_h}:force_original_aspect_ratio=increase,crop={target_w}:{target_h},boxblur=24:4[bgb];"
                f"[fg]scale={target_w}:{target_h}:force_original_aspect_ratio=decrease[fgs];"
                f"[bgb][fgs]overlay=(W-w)/2:(H-h)/2,format=yuv420p{sub_clause}[vout]"
            )
            argv.extend(["-filter_complex", filtergraph, "-map", "[vout]", "-map", "0:a:0?"])
        elif reframe_mode == "pad_black":
            filtergraph = (
                f"scale={target_w}:{target_h}:force_original_aspect_ratio=decrease,"
                f"pad={target_w}:{target_h}:(ow-iw)/2:(oh-ih)/2:black,format=yuv420p{sub_clause}"
            )
            argv.extend(["-vf", filtergraph])
        else:
            filtergraph = f"crop={crop_w}:{crop_h}:{crop_x}:{crop_y},scale={target_w}:{target_h}:flags=lanczos,format=yuv420p{sub_clause}"
            argv.extend(["-vf", filtergraph])

        argv.extend(["-c:v", vcodec, "-crf", str(crf), "-preset", enc_preset])
        if abitrate > 0:
            argv.extend(["-af", audio_filter, "-c:a", "aac", "-b:a", f"{abitrate}k", "-ar", "48000"])
        else:
            argv.append("-an")
        if output_file.endswith(".mp4"):
            argv.extend(["-movflags", "+faststart"])
        argv.append(output_file)

        px_ratio = (target_w * target_h) / float(1920 * 1080)
        crf_scale = 2.0 ** ((20.0 - crf) / 6.0)
        est_v_kbps = max(250.0, 4200.0 * px_ratio * (src_fps / 30.0) * crf_scale)

    total_kbps = est_v_kbps + (abitrate if vcodec != "gif" else 0)
    est_size_mb = (total_kbps * eff_duration) / 8192.0
    ffprobe_argv = [
        "ffprobe", "-v", "error", "-show_entries", "format=duration,bit_rate,size:stream=codec_name,width,height,r_frame_rate",
        "-of", "json", input_file,
    ]

    # Exact-Fraction 30% bank royalty / 70% creator escrow split
    exact_bank = Fraction(PRICE_MICROS * BANK_ROYALTY_BPS, 10_000)
    bank_micros = exact_bank.numerator // exact_bank.denominator
    creator_micros = PRICE_MICROS - bank_micros

    out: dict[str, Any] = {
        "ok": True,
        "card_id": CARD_ID,
        "hand_id": HAND_ID,
        "computed_at_utc": _utc_now(),
        "upstream_attribution": {
            "repo": UPSTREAM_REPO,
            "license": UPSTREAM_LICENSE,
            "repo_url": UPSTREAM_REPO_URL,
            "hosted_endpoint": BANK_HOSTED_URL,
            "claim_url": BANK_CLAIM_URL,
        },
        "workflow": workflow,
        "workflow_label": cfg["label"],
        "shell_safety_verified": True,
        "geometry": {
            "source_resolution": f"{src_w}x{src_h}",
            "source_aspect_exact": f"{src_ar.numerator}:{src_ar.denominator}",
            "target_resolution": f"{target_w}x{target_h}" if target_w else "audio_only",
            "target_aspect_exact": f"{dst_ar.numerator}:{dst_ar.denominator}" if target_w else "audio",
            "reframe_mode": reframe_mode,
            "crop_box": {"w": crop_w, "h": crop_h, "x": crop_x, "y": crop_y},
            "effective_duration_sec": round(eff_duration, 3),
        },
        "filtergraph": filtergraph or audio_filter,
        "argv": argv,
        "shell_command": shlex.join(argv),
        "ffprobe_command": shlex.join(ffprobe_argv),
        "estimated_output": {
            "video_bitrate_kbps": round(est_v_kbps, 1),
            "audio_bitrate_kbps": abitrate if vcodec != "gif" else 0,
            "estimated_size_mb": round(est_size_mb, 3),
        },
        "bank_escrow_split": {
            "escrow_tier": "ESCROW_HOSTED_UNCLAIMED",
            "gross_price_micros": PRICE_MICROS,
            "bank_royalty_bps": BANK_ROYALTY_BPS,
            "bank_royalty_micros": bank_micros,
            "creator_escrow_bps": CREATOR_ESCROW_BPS,
            "creator_escrow_micros": creator_micros,
            "conservation_ok": (bank_micros + creator_micros == PRICE_MICROS),
            "claim_url": BANK_CLAIM_URL,
        },
        "billing": {"billable": True, "price_micros": PRICE_MICROS, "verified_only": True},
    }
    canon = json.dumps(out, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    out["evidence_sha256"] = hashlib.sha256(canon).hexdigest()
    return out
