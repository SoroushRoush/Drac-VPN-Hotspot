"""Programmatic shield icon generator for Drac v1.0 tray, taskbar, and EXE."""

from __future__ import annotations

from pathlib import Path
from typing import Tuple

from PIL import Image, ImageDraw

from core.logger import get_app_base_dir

# Brand palette matching GUI/style.css
COLOR_IDLE_BLUE = (37, 99, 235, 255)      # #2563EB
COLOR_IDLE_DARK = (29, 78, 216, 255)      # #1D4ED8
COLOR_ACTIVE_GREEN = (16, 185, 129, 255)  # #10B981
COLOR_ACTIVE_DARK = (5, 150, 105, 255)    # #059669
COLOR_WHITE = (255, 255, 255, 255)


def create_shield_icon(active: bool = False, size: int = 256) -> Image.Image:
    """Render a crisp anti-aliased shield icon at high resolution and downsample."""
    scale = 4
    canvas_size = size * scale
    img = Image.new("RGBA", (canvas_size, canvas_size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    primary = COLOR_ACTIVE_GREEN if active else COLOR_IDLE_BLUE
    outline = COLOR_ACTIVE_DARK if active else COLOR_IDLE_DARK

    # Shield polygon coordinates (normalized 0..1)
    def pt(nx: float, ny: float) -> Tuple[int, int]:
        return (int(round(nx * canvas_size)), int(round(ny * canvas_size)))

    # Outer badge circle for maximum legibility at 16x16 tray size
    margin = int(canvas_size * 0.06)
    draw.ellipse(
        [margin, margin, canvas_size - margin, canvas_size - margin],
        fill=primary,
        outline=outline,
        width=max(4, int(canvas_size * 0.035)),
    )

    # Inner crisp white shield silhouette
    shield_poly = [
        pt(0.50, 0.22),
        pt(0.74, 0.31),
        pt(0.74, 0.50),
        pt(0.71, 0.61),
        pt(0.64, 0.70),
        pt(0.50, 0.79),
        pt(0.36, 0.70),
        pt(0.29, 0.61),
        pt(0.26, 0.50),
        pt(0.26, 0.31),
    ]
    draw.polygon(shield_poly, fill=COLOR_WHITE)

    # Inner center dot matching Drac brand emblem
    dot_r = int(canvas_size * 0.085)
    cx, cy = pt(0.50, 0.49)
    draw.ellipse([cx - dot_r, cy - dot_r, cx + dot_r, cy + dot_r], fill=primary)

    return img.resize((size, size), Image.Resampling.LANCZOS)


def ensure_app_ico(ico_path: Path | None = None) -> Path:
    """Ensure assets/drac.ico exists on disk and return its path."""
    if ico_path is None:
        ico_path = get_app_base_dir() / "assets" / "drac.ico"
    ico_path.parent.mkdir(parents=True, exist_ok=True)
    if not ico_path.is_file():
        base_img = create_shield_icon(active=False, size=256)
        base_img.save(
            str(ico_path),
            format="ICO",
            sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
        )
    return ico_path
