"""Generate packaging/pentoolkit.ico with pure stdlib (no Pillow).

A dark rounded tile with a green radar/crosshair motif. Renders each size at 2x
and box-filters down for smooth edges, then packs BMP(DIB) entries into an ICO.
"""
import math, struct, os

NAVY = (13, 27, 42)
MINT = (80, 250, 160)
SIZES = [256, 128, 64, 48, 32, 16]
SS = 2


def _lerp(a, b, t):
    return tuple(int(round(a[i] + (b[i] - a[i]) * t)) for i in range(3))


def render_rgba(size):
    S = size * SS
    big = bytearray(S * S * 4)
    cx = cy = (S - 1) / 2.0
    R = S / 2.0
    margin = S * 0.055
    cr = S * 0.20
    t = max(1.0, S * 0.028)             # stroke half-thickness
    rings = [0.36 * R, 0.56 * R, 0.76 * R]

    def rounded_inside(x, y):
        lo, hi = margin, S - 1 - margin
        if x < lo or x > hi or y < lo or y > hi:
            return False
        dx = max(lo + cr - x, 0, x - (hi - cr))
        dy = max(lo + cr - y, 0, y - (hi - cr))
        return dx * dx + dy * dy <= cr * cr

    for y in range(S):
        for x in range(S):
            i = (y * S + x) * 4
            if not rounded_inside(x, y):
                continue
            r, g, b, a = NAVY[0], NAVY[1], NAVY[2], 255
            d = math.hypot(x - cx, y - cy)
            on = False
            for rr in rings:
                if abs(d - rr) < t:
                    on = True
                    break
            if (abs(x - cx) < t or abs(y - cy) < t) and 0.10 * R < d < 0.82 * R:
                on = True
            if d < S * 0.035:
                on = True
            if on:
                r, g, b = MINT
            big[i:i + 4] = bytes((r, g, b, a))

    # box-filter down SSxSS -> size
    out = bytearray(size * size * 4)
    for y in range(size):
        for x in range(size):
            rs = gs = bs = as_ = 0
            for dy in range(SS):
                for dx in range(SS):
                    j = ((y * SS + dy) * S + (x * SS + dx)) * 4
                    rs += big[j]; gs += big[j + 1]; bs += big[j + 2]; as_ += big[j + 3]
            n = SS * SS
            o = (y * size + x) * 4
            out[o:o + 4] = bytes((rs // n, gs // n, bs // n, as_ // n))
    return bytes(out)


def bmp_entry(size, rgba):
    # BITMAPINFOHEADER with height doubled (XOR + AND mask), 32bpp BGRA, bottom-up.
    hdr = struct.pack("<IiiHHIIiiII", 40, size, size * 2, 1, 32, 0, 0, 0, 0, 0, 0)
    xor = bytearray()
    for y in range(size - 1, -1, -1):
        row = bytearray()
        for x in range(size):
            o = (y * size + x) * 4
            r, g, b, a = rgba[o], rgba[o + 1], rgba[o + 2], rgba[o + 3]
            row += bytes((b, g, r, a))
        xor += row
    and_row = ((size + 31) // 32) * 4
    and_mask = bytes(and_row * size)        # all zero (alpha carries transparency)
    return hdr + bytes(xor) + and_mask


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    out_path = os.path.join(here, "pentoolkit.ico")
    images = [(s, bmp_entry(s, render_rgba(s))) for s in SIZES]
    n = len(images)
    header = struct.pack("<HHH", 0, 1, n)
    offset = 6 + 16 * n
    entries = bytearray()
    blobs = bytearray()
    for size, data in images:
        w = 0 if size >= 256 else size
        entries += struct.pack("<BBBBHHII", w, w, 0, 0, 1, 32, len(data), offset)
        blobs += data
        offset += len(data)
    with open(out_path, "wb") as f:
        f.write(header + bytes(entries) + bytes(blobs))
    print("wrote", out_path, os.path.getsize(out_path), "bytes,", n, "sizes")


if __name__ == "__main__":
    main()
