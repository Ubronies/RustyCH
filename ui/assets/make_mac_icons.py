"""Шрифт значков для macOS: python3 ui/assets/make_mac_icons.py <FluentSystemIcons-Regular.ttf> <.json>
(из корня проекта; нужен fonttools).

На Windows окно рисует значки шрифтом Segoe Fluent Icons, которого на Mac нет. Этот сценарий берёт нужные
значки из открытого набора Microsoft Fluent UI System Icons (MIT, github.com/microsoft/fluentui-system-icons)
и кладёт их НА ТЕ ЖЕ КОДЫ, что у Segoe (U+E70D…), в маленький шрифт «RustyCH Icons» — ui/assets/mac-icons.ttf.
Разметка окна (ui/*.slint) не меняется: на Mac у темы просто другое имя шрифта значков.
"""
import json
import sys
from pathlib import Path

from fontTools import subset
from fontTools.ttLib import TTFont

# код Segoe Fluent Icons → значок Fluent UI System Icons (20 px, regular)
MAP = {
    0xE70D: "chevron_down", 0xE76C: "chevron_right", 0xE713: "settings", 0xE72C: "arrow_clockwise",
    0xE72E: "lock_closed", 0xE738: "subtract", 0xE73E: "checkmark", 0xE74A: "arrow_up", 0xE74D: "delete",
    0xE756: "window_console", 0xE774: "globe", 0xE77B: "person", 0xE793: "dark_theme", 0xE7B8: "archive",
    0xE7BA: "warning", 0xE7E8: "power", 0xE7F4: "desktop", 0xE80F: "home", 0xE81C: "history",
    0xE83D: "shield", 0xE894: "broom", 0xE895: "arrow_sync", 0xE8AB: "arrow_swap", 0xE8BD: "chat",
    0xE8DE: "share", 0xE90F: "wrench", 0xE930: "checkmark_circle", 0xE946: "info", 0xE968: "plug_connected",
    0xE9D9: "search", 0xEA39: "error_circle",
}

here = Path(__file__).parent
src, names = TTFont(sys.argv[1]), json.loads(Path(sys.argv[2]).read_text())
cmap = src.getBestCmap()
glyphs = {}
for code, name in MAP.items():
    for size in (20, 24, 16):
        cp = names.get(f"ic_fluent_{name}_{size}_regular")
        if cp is not None:
            glyphs[code] = cmap[cp]
            break
    else:
        sys.exit(f"нет значка {name}")

# новые коды → те же глифы; остальное выкидываем
for table in src["cmap"].tables:
    if table.isUnicode():
        table.cmap = {code: g for code, g in glyphs.items()}
opts = subset.Options()
opts.name_IDs = ["*"]
opts.notdef_outline = True
sub = subset.Subsetter(opts)
sub.populate(unicodes=list(glyphs))
sub.subset(src)
for rec in src["name"].names:
    if rec.nameID in (1, 4, 16):
        rec.string = "RustyCH Icons"
    elif rec.nameID == 6:
        rec.string = "RustyCHIcons"
# у исходного шрифта отступ слева (lsb) у всех значков 0, а не край рисунка: Slint верит ему и сдвигает значок влево
for g, (adv, _) in src["hmtx"].metrics.items():
    src["hmtx"][g] = (adv, getattr(src["glyf"][g], "xMin", 0))
src.save(here / "mac-icons.ttf")
print(f"mac-icons.ttf: {len(glyphs)} значков")
