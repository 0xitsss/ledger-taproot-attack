#!/usr/bin/env python3
"""Render README performance plots from docs/performance/lattice-benchmarks.csv."""

from __future__ import annotations

import csv
import json
import math
import statistics
import sys
from collections import defaultdict
from pathlib import Path

try:
    from PIL import Image, ImageDraw, ImageFont
except ModuleNotFoundError as exc:  # pragma: no cover - developer helper
    raise SystemExit(
        "This plotting script needs Pillow: python3 -m pip install pillow"
    ) from exc

# Final image size and supersampling factor for smooth lines and text.
WIDTH = 1400
HEIGHT = 820
SCALE = 2

BG = "#ffffff"
INK = "#0f172a"
MUTED = "#475569"
FAINT = "#64748b"
GRID = "#e2e8f0"
AXIS = "#94a3b8"
BLUE = "#1d4ed8"
TEAL = "#0f766e"
ORANGE = "#c2410c"

FONT_CANDIDATES = {
    False: [
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/Library/Fonts/Arial.ttf",
        "C:/Windows/Fonts/arial.ttf",
    ],
    True: [
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
        "/Library/Fonts/Arial Bold.ttf",
        "C:/Windows/Fonts/arialbd.ttf",
    ],
}


def scaled(value: float) -> int:
    return int(round(value * SCALE))


def load_font(size: float, bold: bool = False):
    for candidate in FONT_CANDIDATES[bold]:
        if Path(candidate).exists():
            return ImageFont.truetype(candidate, scaled(size))
    return ImageFont.load_default(size=scaled(size))


def text_size(draw: ImageDraw.ImageDraw, text: str, font) -> tuple[int, int]:
    box = draw.textbbox((0, 0), text, font=font)
    return box[2] - box[0], box[3] - box[1]


def draw_text(
    draw: ImageDraw.ImageDraw,
    x: float,
    y: float,
    text: str,
    font,
    fill: str = INK,
    anchor: str = "la",
) -> None:
    draw.text((scaled(x), scaled(y)), text, font=font, fill=fill, anchor=anchor)


def dashed_line(
    draw: ImageDraw.ImageDraw,
    x1: float,
    y1: float,
    x2: float,
    y2: float,
    fill: str,
    width: float = 2.0,
    dash: float = 12.0,
    gap: float = 9.0,
) -> None:
    length = math.hypot(x2 - x1, y2 - y1)
    if length <= 0:
        return
    ux = (x2 - x1) / length
    uy = (y2 - y1) / length
    pos = 0.0
    while pos < length:
        end = min(pos + dash, length)
        draw.line(
            [
                scaled(x1 + ux * pos),
                scaled(y1 + uy * pos),
                scaled(x1 + ux * end),
                scaled(y1 + uy * end),
            ],
            fill=fill,
            width=max(1, scaled(width)),
        )
        pos += dash + gap


def nice_step(raw: float) -> float:
    if raw <= 0 or not math.isfinite(raw):
        return 1.0
    exponent = math.floor(math.log10(raw))
    power = 10.0**exponent
    fraction = raw / power
    for candidate in (1.0, 2.0, 2.5, 5.0, 10.0):
        if fraction <= candidate:
            return candidate * power
    return 10.0 * power


def nice_axis(maximum: float, target_ticks: int = 5) -> tuple[float, list[float]]:
    maximum = max(maximum, 1e-9)
    step = nice_step(maximum / target_ticks)
    top = math.ceil(maximum / step) * step
    ticks = []
    value = 0.0
    while value <= top + step * 1e-6:
        ticks.append(round(value, 10))
        value += step
    return top, ticks


def format_number(value: float) -> str:
    if value >= 100:
        return f"{value:.0f}"
    if value >= 10:
        return f"{value:.1f}"
    if value >= 1:
        return f"{value:.2f}".rstrip("0").rstrip(".")
    return f"{value:.3f}".rstrip("0").rstrip(".")


def create_canvas():
    image = Image.new("RGB", (scaled(WIDTH), scaled(HEIGHT)), BG)
    return image, ImageDraw.Draw(image)


def finish_canvas(image, path: Path) -> None:
    image = image.resize((WIDTH, HEIGHT), Image.Resampling.LANCZOS)
    image.save(path, format="PNG", optimize=True)


def draw_header(draw, title: str, subtitle: str) -> None:
    draw_text(draw, 112, 38, title, load_font(34, bold=True), INK)
    draw_text(draw, 112, 90, subtitle, load_font(19), MUTED)


def draw_footer(draw, source_name: str) -> None:
    draw_text(
        draw,
        112,
        HEIGHT - 34,
        "In-process run_lattice wall time; fixture generation excluded. "
        f"Source: docs/performance/{source_name}",
        load_font(14),
        FAINT,
    )


def draw_table(
    draw: ImageDraw.ImageDraw,
    x: float,
    y: float,
    headers: list[str],
    rows: list[list[str]],
    column_widths: list[float],
    first_column_bold: bool = True,
) -> None:
    padding_x = 16.0
    header_height = 36.0
    row_height = 30.0
    width = sum(column_widths) + padding_x * 2
    height = header_height + len(rows) * row_height + 12.0
    draw.rounded_rectangle(
        [scaled(x), scaled(y), scaled(x + width), scaled(y + height)],
        radius=scaled(10),
        fill=BG,
        outline="#cbd5e1",
        width=max(1, scaled(1.5)),
    )
    header_font = load_font(14, bold=True)
    cell_font = load_font(16)
    bold_cell_font = load_font(16, bold=True)
    cursor_x = x + padding_x
    header_y = y + header_height / 2
    for header, column_width in zip(headers, column_widths):
        draw_text(draw, cursor_x, header_y, header, header_font, FAINT, anchor="lm")
        cursor_x += column_width
    draw.line(
        [
            scaled(x + padding_x * 0.6),
            scaled(y + header_height - 4),
            scaled(x + width - padding_x * 0.6),
            scaled(y + header_height - 4),
        ],
        fill=GRID,
        width=max(1, scaled(1)),
    )
    for row_index, row in enumerate(rows):
        cursor_x = x + padding_x
        row_y = y + header_height + 8 + row_index * row_height + row_height / 2
        for column_index, (value, column_width) in enumerate(zip(row, column_widths)):
            font = (
                bold_cell_font if first_column_bold and column_index == 0 else cell_font
            )
            draw_text(draw, cursor_x, row_y, value, font, INK, anchor="lm")
            cursor_x += column_width


def draw_axes(
    draw,
    *,
    left: float,
    right: float,
    top: float,
    bottom: float,
    y_top: float,
    y_ticks: list[float],
    x_label: str,
    y_label: str,
) -> None:
    for tick in y_ticks:
        y = bottom - (tick / y_top) * (bottom - top)
        draw.line(
            [scaled(left), scaled(y), scaled(right), scaled(y)],
            fill=GRID,
            width=max(1, scaled(1)),
        )
        draw_text(
            draw,
            left - 18,
            y,
            format_number(tick),
            load_font(17),
            MUTED,
            anchor="rm",
        )
    draw.line(
        [scaled(left), scaled(top), scaled(left), scaled(bottom)],
        fill=AXIS,
        width=max(1, scaled(1.5)),
    )
    draw.line(
        [scaled(left), scaled(bottom), scaled(right), scaled(bottom)],
        fill=AXIS,
        width=max(1, scaled(1.5)),
    )
    draw_text(
        draw,
        (left + right) / 2,
        HEIGHT - 82,
        x_label,
        load_font(19),
        MUTED,
        anchor="mm",
    )
    # Rotated y-axis label.
    label_font = load_font(19)
    label_width, label_height = text_size(draw, y_label, label_font)
    label_image = Image.new("RGBA", (label_width + 8, label_height + 12), (0, 0, 0, 0))
    label_draw = ImageDraw.Draw(label_image)
    label_draw.text((4, 2), y_label, font=label_font, fill=MUTED)
    rotated = label_image.rotate(90, expand=True, resample=Image.Resampling.BICUBIC)
    # Save/restore via the owning canvas is awkward; return the rotated label
    # for the caller to paste before final resize.
    return rotated, (
        scaled(left - 90),
        scaled((top + bottom) / 2) - rotated.height // 2,
    )


def paste_y_label(image, draw_result) -> None:
    if draw_result is None:
        return
    rotated, position = draw_result
    image.paste(rotated, position, rotated)


def read_rows(csv_path: Path) -> list[dict]:
    with csv_path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def metadata_for(csv_path: Path) -> dict:
    meta_path = csv_path.parent / "benchmark-environment.json"
    if meta_path.exists():
        try:
            return json.loads(meta_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            pass
    return {}


def plot_thread_scaling(rows: list[dict], meta: dict, out_path: Path) -> None:
    selected = [row for row in rows if row["benchmark"] == "thread_scaling"]
    if not selected:
        return
    selected.sort(key=lambda row: int(row["threads"]))
    threads = [int(row["threads"]) for row in selected]
    walls = [float(row["wall_seconds"]) for row in selected]
    baseline = walls[0]
    speedups = [baseline / wall for wall in walls]
    ideal_max = max(threads)
    measured_max = max(speedups)
    y_top, y_ticks = nice_axis(max(ideal_max, measured_max) * 1.03)

    image, draw = create_canvas()
    cpus = meta.get("logical_cpus", 16)
    draw_header(
        draw,
        "Parallel speed-up across worker threads",
        "16 synthetic keys, 52 weak signatures per key (b=6, m=52), single run per point · "
        f"{cpus} logical CPUs",
    )
    left, right, top, bottom = 122.0, 1328.0, 158.0, 690.0
    x_max = max(threads) * 1.08
    y_result = draw_axes(
        draw,
        left=left,
        right=right,
        top=top,
        bottom=bottom,
        y_top=y_top,
        y_ticks=y_ticks,
        x_label="Worker threads (Rayon)",
        y_label="Speed-up relative to 1 worker (×)",
    )

    def x_pos(value: float) -> float:
        return left + (value / x_max) * (right - left)

    def y_pos(value: float) -> float:
        return bottom - (value / y_top) * (bottom - top)

    # Ideal linear speed-up reference.
    dashed_line(
        draw,
        x_pos(0),
        y_pos(0),
        x_pos(ideal_max),
        y_pos(ideal_max),
        fill="#94a3b8",
        width=2.0,
    )
    draw_text(
        draw,
        x_pos(ideal_max * 0.62) + 10,
        y_pos(ideal_max * 0.62) - 12,
        "ideal linear speed-up",
        load_font(16),
        FAINT,
        anchor="lb",
    )

    for tick in threads:
        x = x_pos(tick)
        draw.line(
            [scaled(x), scaled(bottom), scaled(x), scaled(bottom + 8)],
            fill=AXIS,
            width=max(1, scaled(1.5)),
        )
        draw_text(draw, x, bottom + 22, str(tick), load_font(18), MUTED, anchor="mm")

    points = [(x_pos(t), y_pos(s)) for t, s in zip(threads, speedups)]
    draw.line(
        [
            coordinate
            for point in points
            for coordinate in (scaled(point[0]), scaled(point[1]))
        ],
        fill=BLUE,
        width=scaled(3.5),
        joint="curve",
    )
    for index, (x, y) in enumerate(points):
        draw.ellipse(
            [scaled(x - 9), scaled(y - 9), scaled(x + 9), scaled(y + 9)],
            fill=BG,
        )
        draw.ellipse(
            [scaled(x - 6), scaled(y - 6), scaled(x + 6), scaled(y + 6)],
            fill=BLUE,
        )
    table_rows = [
        [
            str(thread),
            f"{wall:.1f} s",
            f"{speedup:.2f}×",
            f"{speedup / thread * 100.0:.0f}%",
        ]
        for thread, wall, speedup in zip(threads, walls, speedups)
    ]
    draw_table(
        draw,
        left + 28,
        top + 24,
        ["Threads", "Wall time", "Speed-up", "Efficiency"],
        table_rows,
        [90.0, 120.0, 110.0, 100.0],
    )

    paste_y_label(image, y_result)
    draw_footer(draw, "lattice-benchmarks.csv")
    finish_canvas(image, out_path)


def plot_key_scaling(rows: list[dict], meta: dict, out_path: Path) -> None:
    selected = [row for row in rows if row["benchmark"] == "key_scaling"]
    if not selected:
        return
    selected.sort(key=lambda row: int(row["keys"]))
    keys = [int(row["keys"]) for row in selected]
    walls = [float(row["wall_seconds"]) for row in selected]
    y_top, y_ticks = nice_axis(max(walls) * 1.08)

    image, draw = create_canvas()
    draw_header(
        draw,
        "Recovery time grows linearly with the number of keys",
        "8 worker threads, one 52-signature window per key (b=6, m=52) · "
        "dashed line = linear reference through the 8-key batch",
    )
    left, right, top, bottom = 122.0, 1328.0, 158.0, 690.0
    x_max = max(keys) * 1.08
    y_result = draw_axes(
        draw,
        left=left,
        right=right,
        top=top,
        bottom=bottom,
        y_top=y_top,
        y_ticks=y_ticks,
        x_label="Distinct public keys in the batch",
        y_label="Wall time (seconds)",
    )

    def x_pos(value: float) -> float:
        return left + (value / x_max) * (right - left)

    def y_pos(value: float) -> float:
        return bottom - (value / y_top) * (bottom - top)

    # Linear reference anchored at the smallest batch.
    slope = walls[0] / keys[0]
    dashed_line(
        draw,
        x_pos(0),
        y_pos(0),
        x_pos(max(keys)),
        y_pos(slope * max(keys)),
        fill="#94a3b8",
        width=2.0,
    )

    for tick in keys:
        x = x_pos(tick)
        draw.line(
            [scaled(x), scaled(bottom), scaled(x), scaled(bottom + 8)],
            fill=AXIS,
            width=max(1, scaled(1.5)),
        )
        draw_text(draw, x, bottom + 22, str(tick), load_font(18), MUTED, anchor="mm")

    points = [(x_pos(k), y_pos(w)) for k, w in zip(keys, walls)]
    draw.line(
        [
            coordinate
            for point in points
            for coordinate in (scaled(point[0]), scaled(point[1]))
        ],
        fill=BLUE,
        width=scaled(3.5),
        joint="curve",
    )
    for index, (x, y) in enumerate(points):
        draw.ellipse(
            [scaled(x - 9), scaled(y - 9), scaled(x + 9), scaled(y + 9)],
            fill=BG,
        )
        draw.ellipse(
            [scaled(x - 6), scaled(y - 6), scaled(x + 6), scaled(y + 6)],
            fill=BLUE,
        )
    table_rows = [
        [str(key), f"{wall:.1f} s", f"{key / wall:.2f} keys/s"]
        for key, wall in zip(keys, walls)
    ]
    draw_table(
        draw,
        left + 28,
        top + 24,
        ["Keys", "Wall time", "Throughput"],
        table_rows,
        [90.0, 130.0, 150.0],
    )

    paste_y_label(image, y_result)
    draw_footer(draw, "lattice-benchmarks.csv")
    finish_canvas(image, out_path)


def plot_window_size(rows: list[dict], meta: dict, out_path: Path) -> None:
    selected = [row for row in rows if row["benchmark"] == "window_size"]
    if not selected:
        return
    grouped: dict[tuple[int, int], list[float]] = defaultdict(list)
    for row in selected:
        grouped[(int(row["bias_bits"]), int(row["m"]))].append(
            float(row["wall_seconds"])
        )
    cases = sorted(grouped)
    medians = [statistics.median(grouped[case]) for case in cases]
    minimums = [min(grouped[case]) for case in cases]
    maximums = [max(grouped[case]) for case in cases]
    y_top, y_ticks = nice_axis(max(maximums) * 1.18)

    image, draw = create_canvas()
    draw_header(
        draw,
        "Larger zero-suffix bias needs fewer signatures and less time",
        "8 keys in parallel on 8 threads, median of 3 runs (whisker = min–max) · "
        "bias b and paper threshold m below each bar",
    )
    left, right, top, bottom = 122.0, 1328.0, 158.0, 632.0
    y_result = draw_axes(
        draw,
        left=left,
        right=right,
        top=top,
        bottom=bottom,
        y_top=y_top,
        y_ticks=y_ticks,
        x_label="Zero-suffix bias b and required window m",
        y_label="8-key batch wall time (seconds)",
    )

    colors = [BLUE, TEAL, ORANGE]
    slot = (right - left) / len(cases)
    bar_width = min(190.0, slot * 0.48)
    for index, ((bias, m), median) in enumerate(zip(cases, medians)):
        center_x = left + slot * (index + 0.5)
        x0 = center_x - bar_width / 2
        x1 = center_x + bar_width / 2
        y_bar = bottom - (median / y_top) * (bottom - top)
        draw.rounded_rectangle(
            [scaled(x0), scaled(y_bar), scaled(x1), scaled(bottom)],
            radius=scaled(7),
            fill=colors[index % len(colors)],
        )
        # Square off the bottom of the bar against the x-axis.
        draw.rectangle(
            [scaled(x0), scaled(bottom - 8), scaled(x1), scaled(bottom)],
            fill=colors[index % len(colors)],
        )
        # Min-max whisker.
        y_min = bottom - (minimums[index] / y_top) * (bottom - top)
        y_max = bottom - (maximums[index] / y_top) * (bottom - top)
        cap = 20.0
        draw.line(
            [scaled(center_x), scaled(y_min), scaled(center_x), scaled(y_max)],
            fill=INK,
            width=scaled(2),
        )
        for y_cap in (y_min, y_max):
            draw.line(
                [
                    scaled(center_x - cap),
                    scaled(y_cap),
                    scaled(center_x + cap),
                    scaled(y_cap),
                ],
                fill=INK,
                width=scaled(2),
            )
        draw_text(
            draw,
            center_x,
            min(y_bar, y_max) - 18,
            f"{median:.2f} s",
            load_font(21, bold=True),
            INK,
            anchor="mb",
        )
        draw_text(
            draw,
            center_x,
            bottom + 28,
            f"{bias} bits",
            load_font(19, bold=True),
            INK,
            anchor="mm",
        )
        draw_text(
            draw,
            center_x,
            bottom + 55,
            f"m = {m}",
            load_font(17),
            MUTED,
            anchor="mm",
        )
        draw.line(
            [scaled(center_x), scaled(bottom), scaled(center_x), scaled(bottom + 8)],
            fill=AXIS,
            width=max(1, scaled(1.5)),
        )

    paste_y_label(image, y_result)
    draw_footer(draw, "lattice-benchmarks.csv")
    finish_canvas(image, out_path)


def main() -> None:
    if len(sys.argv) > 2:
        print(
            "usage: plot_lattice_benchmarks.py [docs/performance/lattice-benchmarks.csv]",
            file=sys.stderr,
        )
        raise SystemExit(2)
    csv_path = (
        Path(sys.argv[1])
        if len(sys.argv) == 2
        else Path(__file__).resolve().parent.parent
        / "docs"
        / "performance"
        / "lattice-benchmarks.csv"
    )
    rows = read_rows(csv_path)
    meta = metadata_for(csv_path)
    out_dir = csv_path.parent
    outputs = {
        "thread-scaling.png": plot_thread_scaling,
        "key-scaling.png": plot_key_scaling,
        "window-size.png": plot_window_size,
    }
    for name, plotter in outputs.items():
        path = out_dir / name
        plotter(rows, meta, path)
        print(f"wrote {path}")


if __name__ == "__main__":
    main()
