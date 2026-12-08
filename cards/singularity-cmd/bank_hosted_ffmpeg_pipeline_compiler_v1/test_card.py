"""Isolated unit tests for bank_hosted_ffmpeg_pipeline_compiler_v1."""
from __future__ import annotations

import importlib.util
from pathlib import Path
import unittest


def _load_handler():
    path = Path(__file__).resolve().parent / "handler.py"
    spec = importlib.util.spec_from_file_location("bank_ffmpeg_compiler_handler", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestBankHostedFfmpegPipelineCompiler(unittest.TestCase):
    def test_workflows_exact_geometry_escrow_and_injection_fail_closed(self) -> None:
        mod = _load_handler()

        # 1. TikTok 9:16 crop + subtitle + trim
        res_tt = mod.handle(
            {
                "workflow": "tiktok_9x16",
                "input_file": "podcast_1080p.mp4",
                "source_width": 1920,
                "source_height": 1080,
                "duration_sec": 60,
                "start_sec": 5,
                "end_sec": 35,
                "subtitle_file": "captions.srt",
            }
        )
        self.assertTrue(res_tt["ok"])
        self.assertEqual(res_tt["geometry"]["crop_box"]["w"], 608)
        self.assertEqual(res_tt["geometry"]["crop_box"]["h"], 1080)
        self.assertEqual(res_tt["geometry"]["effective_duration_sec"], 30.0)
        self.assertIn("subtitles=captions.srt", res_tt["filtergraph"])
        self.assertEqual(res_tt["bank_escrow_split"]["bank_royalty_micros"], 15000)
        self.assertEqual(res_tt["bank_escrow_split"]["creator_escrow_micros"], 35000)
        self.assertTrue(res_tt["bank_escrow_split"]["conservation_ok"])
        self.assertEqual(res_tt["upstream_attribution"]["repo"], "kajisho5/ffmpeg-skill")

        # 2. 3-rung HLS ABR ladder
        res_hls = mod.handle({"workflow": "hls_abr_ladder", "input_file": "master.mp4", "duration_sec": 120})
        self.assertTrue(res_hls["ok"])
        self.assertIn("split=3", res_hls["filtergraph"])
        self.assertIn("-var_stream_map", res_hls["argv"])
        self.assertNotEqual(res_tt["estimated_output"]["estimated_size_mb"], res_hls["estimated_output"]["estimated_size_mb"])

        # 3. Blur-pad YouTube Shorts
        res_sh = mod.handle({"workflow": "youtube_shorts", "input_file": "clip.mp4", "duration_sec": 20})
        self.assertTrue(res_sh["ok"])
        self.assertIn("boxblur=24:4", res_sh["filtergraph"])

        # 4. Fail-closed on shell injection & path traversal ($0 billing)
        for bad_path in ("a.mp4;rm -rf /", "$(whoami).mp4", "../../etc/passwd", "-badflag.mp4"):
            bad = mod.handle({"input_file": bad_path})
            self.assertFalse(bad["ok"])
            self.assertEqual(bad["billing"]["charge_micros"], 0)

        bad_trim = mod.handle({"start_sec": 40, "end_sec": 10})
        self.assertFalse(bad_trim["ok"])
        self.assertEqual(bad_trim["billing"]["charge_micros"], 0)


if __name__ == "__main__":
    unittest.main()
