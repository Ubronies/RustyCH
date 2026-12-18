"""Значки из логотипа: py -I ui/assets/make_icons.py (из корня проекта).
logo-source.png (1024, с прозрачностью) -> icon.ico (exe, Пуск), logo.png (окно), tray.bin (трей)."""
import struct
from pathlib import Path
from PIL import Image

here = Path(__file__).parent
src = Image.open(here / "logo-source.png").convert("RGBA")
src.save(here / "icon.ico", sizes=[(s, s) for s in (16, 20, 24, 32, 40, 48, 64, 128, 256)])
src.resize((256, 256), Image.LANCZOS).save(here / "logo.png")  # 256: чётко и в «О программе», и на HiDPI

# tray.bin: [size u32][size*size пикселей BGRA, альфа умножена] для каждого размера трея (100%…400% DPI)
out = bytearray()
for s in (16, 20, 24, 32, 40, 48, 64):
    out += struct.pack("<I", s)
    px = src.resize((s, s), Image.LANCZOS).tobytes()
    for i in range(0, len(px), 4):
        r, g, b, a = px[i:i + 4]
        out += bytes((b * a // 255, g * a // 255, r * a // 255, a))
(here / "tray.bin").write_bytes(out)
