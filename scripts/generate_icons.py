#!/usr/bin/env python3
"""Generates crisp PNG shield icons (16, 32, 48, 128 px) using Python stdlib only."""
import os
import struct
import zlib

OUT_DIR = os.path.join(os.path.dirname(__file__), "..", "extension", "common", "icons")
os.makedirs(OUT_DIR, exist_ok=True)


def write_png(path: str, width: int, height: int, rgba_rows: list[bytes]) -> None:
    def chunk(tag: bytes, data: bytes) -> bytes:
        return (
            struct.pack("!I", len(data))
            + tag
            + data
            + struct.pack("!I", zlib.crc32(tag + data) & 0xFFFFFFFF)
        )

    raw = b"".join(b"\x00" + row for row in rgba_rows)
    ihdr = struct.pack("!IIBBBBB", width, height, 8, 6, 0, 0, 0)
    png = (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(raw, 9))
        + chunk(b"IEND", b"")
    )
    with open(path, "wb") as f:
        f.write(png)


def render_shield_icon(size: int) -> list[bytes]:
    rows: list[bytes] = []
    cx = (size - 1) / 2.0
    for y in range(size):
        ny = (y + 0.5) / size  # 0..1 top to bottom
        row = bytearray()
        for x in range(size):
            nx = (x + 0.5 - cx) / (size * 0.5)  # -1..1
            ax = abs(nx)

            # Shield silhouette
            top_curve = 0.08 + 0.07 * (ax * ax)
            if ny < 0.56:
                half_w = 0.82
            else:
                t = (ny - 0.56) / 0.38
                half_w = 0.82 * max(0.0, 1.0 - t * t)

            in_outer = (ny >= top_curve) and (ny <= 0.94) and (ax <= half_w)
            in_inner = (ny >= top_curve + 0.07) and (ny <= 0.86) and (ax <= half_w - 0.10)

            # Checkmark inside shield
            # Segment 1: (-0.28, 0.50) -> (-0.06, 0.68)
            # Segment 2: (-0.06, 0.68) -> (0.34, 0.34)
            def dist_seg(px: float, py: float, x1: float, y1: float, x2: float, y2: float) -> float:
                dx, dy = x2 - x1, y2 - y1
                l2 = dx * dx + dy * dy
                t = max(0.0, min(1.0, ((px - x1) * dx + (py - y1) * dy) / l2))
                qx, qy = x1 + t * dx, y1 + t * dy
                return ((px - qx) ** 2 + (py - qy) ** 2) ** 0.5

            d1 = dist_seg(nx, ny, -0.32, 0.51, -0.06, 0.68)
            d2 = dist_seg(nx, ny, -0.06, 0.68, 0.34, 0.35)
            in_check = min(d1, d2) <= 0.095

            if in_check and in_inner:
                r, g, b, a = 255, 255, 255, 255
            elif in_inner:
                # Deep emerald-blue gradient
                r = int(14 + 16 * ny)
                g = int(116 + 48 * (1.0 - ny))
                b = int(180 + 40 * (1.0 - ny))
                a = 255
            elif in_outer:
                # Warm gold/amber protective border
                r, g, b, a = 245, 158, 11, 255
            else:
                r, g, b, a = 0, 0, 0, 0

            row.extend((r, g, b, a))
        rows.append(bytes(row))
    return rows


if __name__ == "__main__":
    for sz in (16, 32, 48, 128):
        out_path = os.path.join(OUT_DIR, f"icon{sz}.png")
        write_png(out_path, sz, sz, render_shield_icon(sz))
        print(f"Generated {out_path}")
