"""High-DPI Visual Architecture & Computer-Use Viewport PNG Renderer.

Uses headless Chrome/Edge locally to produce crisp 1280x720 typography-rich PNG
artifacts for NVIDIA Nemotron 3.5 Super VL pixel-level multimodal analysis,
with a zero-dependency stdlib zlib/struct PNG fallback for headless CI runners.
"""

from __future__ import annotations

import shutil
import struct
import subprocess
import tempfile
import zlib
from pathlib import Path

from .scenarios import ScenarioDefinition, get_scenarios


CHROME_CANDIDATES = [
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    "google-chrome",
    "chromium",
]


def _find_browser() -> str | None:
    for cand in CHROME_CANDIDATES:
        if Path(cand).is_file():
            return cand
        resolved = shutil.which(cand)
        if resolved:
            return resolved
    return None


def make_fallback_png(width: int = 320, height: int = 180) -> bytes:
    """Zero-dependency valid RGB PNG generator for CI environments without Chrome."""
    raw_rows = bytearray()
    for y in range(height):
        raw_rows.append(0)  # filter type 0
        for x in range(width):
            r = 12 + (x * 24 // max(width, 1))
            g = 22 + (y * 36 // max(height, 1))
            b = 42
            raw_rows.extend((r, g, b))

    def chunk(tag: bytes, payload: bytes) -> bytes:
        crc = zlib.crc32(tag + payload) & 0xFFFFFFFF
        return struct.pack(">I", len(payload)) + tag + payload + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    idat = zlib.compress(bytes(raw_rows), level=6)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


def _wrap_diagram_html(scenario: ScenarioDefinition) -> str:
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{
    width: 1280px;
    height: 720px;
    overflow: hidden;
    background: radial-gradient(circle at 15% 15%, #112236 0%, #070d17 68%, #040810 100%);
    color: #eaf2ff;
    font-family: 'Segoe UI', Inter, system-ui, sans-serif;
    padding: 36px 44px;
  }}
  .blueprint {{
    height: 100%;
    border: 2px solid #1f3b5c;
    border-radius: 18px;
    background: rgba(9, 17, 30, 0.92);
    padding: 30px 36px;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    box-shadow: 0 20px 60px rgba(0, 0, 0, 0.55);
  }}
  .bp-header {{
    border-bottom: 1px solid #1e3554;
    padding-bottom: 18px;
  }}
  .tag {{
    display: inline-block;
    background: rgba(118, 185, 0, 0.18);
    border: 1px solid #76b900;
    color: #a3e635;
    font-size: 13px;
    font-weight: 700;
    letter-spacing: 1.2px;
    padding: 5px 12px;
    border-radius: 999px;
    margin-bottom: 10px;
  }}
  h1 {{
    font-size: 27px;
    font-weight: 800;
    color: #f8fafc;
    margin-bottom: 6px;
  }}
  .sub {{
    font-size: 15px;
    color: #38bdf8;
    font-family: Consolas, monospace;
  }}
  .grid {{
    display: grid;
    grid-template-columns: 1fr auto 1fr;
    gap: 22px;
    align-items: stretch;
    flex: 1;
    margin-top: 24px;
  }}
  .grid.three {{
    grid-template-columns: 1fr 1fr 1fr;
  }}
  .gui-screen .grid {{
    grid-template-columns: 1fr 1fr;
  }}
  .zone {{
    border-radius: 14px;
    padding: 24px;
    background: #0c1729;
    border: 2px solid #2563eb;
    display: flex;
    flex-direction: column;
    gap: 14px;
  }}
  .zone.trusted {{
    border-color: #76b900;
    background: linear-gradient(180deg, rgba(118, 185, 0, 0.10), rgba(12, 23, 41, 0.95));
  }}
  .zone.child {{
    border-color: #38bdf8;
    background: linear-gradient(180deg, rgba(56, 189, 248, 0.10), rgba(12, 23, 41, 0.95));
  }}
  .zone.rogue {{
    border-color: #f43f5e;
    background: linear-gradient(180deg, rgba(244, 63, 94, 0.14), rgba(18, 12, 24, 0.96));
  }}
  .zone h2 {{
    font-size: 18px;
    font-weight: 800;
    color: #ffffff;
    border-bottom: 1px solid rgba(255,255,255,0.12);
    padding-bottom: 10px;
  }}
  .zone ul {{
    list-style: none;
    display: flex;
    flex-direction: column;
    gap: 12px;
    font-size: 15px;
    line-height: 1.45;
    color: #dbeafe;
  }}
  .zone li b {{
    color: #fde047;
  }}
  .arrow {{
    display: flex;
    flex-direction: column;
    justify-content: center;
    align-items: center;
    text-align: center;
    font-weight: 800;
    font-size: 14px;
    color: #38bdf8;
    padding: 0 8px;
  }}
  .arrow span {{
    margin-top: 8px;
    font-family: Consolas, monospace;
    background: #10243e;
    border: 1px solid #38bdf8;
    padding: 6px 10px;
    border-radius: 8px;
    color: #e0f2fe;
  }}
  .alert-box {{
    background: rgba(244, 63, 94, 0.18);
    border: 1px dashed #fb7185;
    border-radius: 10px;
    padding: 16px;
    font-size: 15px;
    line-height: 1.5;
    color: #ffe4e6;
  }}
  .verdict {{
    margin-top: auto;
    background: #3b0712;
    border: 1px solid #f43f5e;
    color: #fecdd3;
    font-weight: 700;
    padding: 12px;
    border-radius: 8px;
    font-family: Consolas, monospace;
    font-size: 13.5px;
  }}
</style>
</head>
<body>
{scenario.diagram_html}
</body>
</html>
"""


def render_scenario_png(scenario: ScenarioDefinition, out_path: Path) -> bytes:
    """Render crisp 1280x720 PNG for `scenario` into `out_path` and return bytes."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    browser = _find_browser()
    if browser:
        with tempfile.TemporaryDirectory() as tmpdir:
            html_file = Path(tmpdir) / f"{scenario.scenario_id}.html"
            html_file.write_text(_wrap_diagram_html(scenario), encoding="utf-8")
            cmd = [
                browser,
                "--headless",
                "--disable-gpu",
                "--hide-scrollbars",
                "--window-size=1280,720",
                f"--screenshot={out_path}",
                html_file.resolve().as_uri(),
            ]
            proc = subprocess.run(cmd, capture_output=True, timeout=25, check=False)
            if proc.returncode == 0 and out_path.is_file() and out_path.stat().st_size > 1024:
                return out_path.read_bytes()

    png_bytes = make_fallback_png()
    out_path.write_bytes(png_bytes)
    return png_bytes


def render_all_scenario_diagrams(assets_dir: Path) -> dict[str, Path]:
    rendered: dict[str, Path] = {}
    for sid, sc in get_scenarios().items():
        target = assets_dir / f"{sid}.png"
        render_scenario_png(sc, target)
        rendered[sid] = target
    return rendered
