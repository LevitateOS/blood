#!/usr/bin/env python3
"""Make the bytes of the BLOODLOSS look from its editable files.

Writes fonts/ (the letters the pages need, as WOFF2, with their licences),
web/assets_bloodloss.h (what the console serves) and mcp/web_bloodloss.blood
(what the MCP server puts into its pages). Run it after a change to
bloodloss.css, drop.webp, the art or fonts in login/assets or
desktop/color-schemes/Blood.colors, and commit what it writes. Needs
fontTools and brotli (pip install fonttools brotli).
"""
import base64
from pathlib import Path

from fontTools import subset
from fontTools.ttLib import TTFont
from fontTools.varLib.instancer import instantiateVariableFont

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
FONTS = ROOT / "login/assets/bloodloss/fonts"

OWN = HERE / "fonts"
ART = ROOT / "login/assets/bloodloss/backgrounds"

# Latin, Latin Extended, punctuation, currency, arrows, a few signs, box and
# block characters. Anything else is drawn with a system font.
LETTERS = [*range(0x20, 0x7F), *range(0xA0, 0x250), *range(0x1E00, 0x1F00), *range(0x2000, 0x2070),
           *range(0x20A0, 0x20C1), 0x2116, 0x2122, *range(0x2190, 0x2200), 0x2212, *range(0x2500, 0x25A0)]
# The one big line of a page is Playfair, as tall as the drawings stretch it.
TALL = 1.8

# source, file made here, weights kept of a variable font, stretch
FONT_FILES = [
    ("JetBrainsMono.ttf", "JetBrainsMono.woff2", (400, 700), None),
    ("Inter-Regular.ttf", "Inter.woff2", None, None),
    ("BloodLossSerif.ttf", "BloodLossTall.woff2", None, TALL),
]
LICENCES = ["OFL-JetBrainsMono.txt", "OFL-Inter.txt", "OFL-Playfair.txt"]

# path, type, file, whether the MCP view (which has no sign-in) needs it too
ASSETS = [
    ("/bloodloss.css", "text/css; charset=utf-8", HERE / "bloodloss.css", False),
    ("/bloodloss-drop.webp", "image/webp", HERE / "drop.webp", True),
    ("/bloodloss-eye.png", "image/png", ART / "eye.png", False),
    *[(f"/fonts/bloodloss/{made}", "font/woff2", OWN / made, True) for _, made, _, _ in FONT_FILES],
    *[(f"/fonts/bloodloss/{name}", "text/plain; charset=utf-8", OWN / name, False) for name in LICENCES],
]


def stretch(font, by):
    glyf = font["glyf"]
    for name in font.getGlyphOrder():
        glyph = glyf[name]
        if glyph.isComposite():
            for part in glyph.components:
                part.y = round(part.y * by)
        elif glyph.numberOfContours > 0:
            glyph.coordinates.scale((1, by))
            glyph.coordinates.toInt()
    for name in font.getGlyphOrder():
        glyf[name].recalcBounds(glyf)
    for table, fields in (("hhea", ("ascent", "descent", "lineGap")),
                          ("OS/2", ("sTypoAscender", "sTypoDescender", "sTypoLineGap", "usWinAscent", "usWinDescent"))):
        for field in fields:
            setattr(font[table], field, round(getattr(font[table], field) * by))
    for record in font["name"].names:
        if record.nameID in (1, 4, 6, 16):
            record.string = str(record.toUnicode()).replace("Serif", "Tall")


def fonts():
    OWN.mkdir(exist_ok=True)
    for name in LICENCES:
        (OWN / name).write_bytes((FONTS / name).read_bytes())
    for source, made, weights, tall in FONT_FILES:
        font = TTFont(FONTS / source, recalcTimestamp=False)
        options = subset.Options()
        options.layout_features = ["ccmp", "locl", "kern", "mark", "mkmk", "tnum", "lnum", "case"]
        options.hinting = False
        options.name_IDs = ["*"]
        options.recalc_timestamp = False
        letters = subset.Subsetter(options)
        letters.populate(unicodes=LETTERS)
        letters.subset(font)
        if weights and "fvar" in font:
            font = instantiateVariableFont(font, {"wght": weights})
        if tall:
            stretch(font, tall)
        font.flavor = "woff2"
        font.save(OWN / made)


def fnv1a(data):
    value = 0xCBF29CE484222325
    for byte in data:
        value = ((value ^ byte) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return value


def header():
    out = ["/* Made by web/bloodloss/make_assets.py. Do not edit. */\n"]
    rows = []
    for number, (path, kind, source, _) in enumerate(ASSETS):
        data = source.read_bytes()
        out.append(f"static const uint8_t rw_bl_bytes_{number}[{len(data)}] = {{\n")
        for start in range(0, len(data), 32):
            out.append(",".join(map(str, data[start:start + 32])) + ",\n")
        out.append("};\n\n")
        rows.append(f'    {{ "{path}", "{kind}", "\\"{fnv1a(data):016x}\\"", rw_bl_bytes_{number}, {len(data)} }},\n')
    out.append(f"static const size_t RW_BL_COUNT = {len(rows)};\n")
    out.append("static const rw_asset_t RW_BL_ASSETS[] = {\n" + "".join(rows) + "};\n")
    (HERE.parent / "assets_bloodloss.h").write_text("".join(out))


def quoted(text):
    return text.replace("\\", "\\\\").replace('"', '\\"').replace("$", "$$").replace("\n", "\\n")


def function(name, text):
    lines = [f"pub fn {name}() -> str {{\n", f"    let b = std.bytes.Bytes.with_capacity({len(text.encode())}u64)\n"]
    for start in range(0, len(text), 4000):
        lines.append(f'    b.push_str("{quoted(text[start:start + 4000])}")\n')
    lines.append('    b.to_str() catch { _ => "" }\n}\n')
    return "".join(lines)


def view():
    # A view may load nothing, so what the sheet names goes into it.
    css = (HERE / "bloodloss.css").read_text()
    for path, kind, source, in_view in ASSETS:
        if f'url("{path}")' in css:
            data = base64.b64encode(source.read_bytes()).decode() if in_view else ""
            css = css.replace(f'url("{path}")', f'url("data:{kind};base64,{data}")' if in_view else "none")
    colors = (ROOT / "desktop/color-schemes/Blood.colors").read_text()
    out = ("/// Made by web/bloodloss/make_assets.py. Do not edit.\nnamespace mcp\n\n"
           + function("asset_bloodloss_css", css) + "\n"
           + function("asset_bloodloss_colors", colors))
    (HERE.parent.parent / "mcp/web_bloodloss.blood").write_text(out)


fonts()
header()
view()
