#!/usr/bin/env python3
"""Make BloodLossTitle.ttf: the letters of the leave screen's one big line.

Playfair drawn 2.3 times as tall, so that Qt can draw the title at its own size
and keep the edges crisp. Needs fontTools. Run it with the login's
BloodLossSerif.ttf when that file changes.
"""
import sys
from pathlib import Path

from fontTools import subset
from fontTools.ttLib import TTFont

FONTS = Path(__file__).resolve().parent / "shell/org.levitateos.blood.shell/contents/fonts"
TALL = 2.3

font = TTFont(sys.argv[1])
options = subset.Options()
options.layout_features = ["kern", "lnum"]
options.hinting = False
options.name_IDs = ["*"]
letters = subset.Subsetter(options)
letters.populate(unicodes=[*range(0x20, 0x530), *range(0x2010, 0x2030)])
letters.subset(font)
glyf = font["glyf"]
for name in font.getGlyphOrder():
    glyph = glyf[name]
    if glyph.isComposite():
        for part in glyph.components:
            part.y = round(part.y * TALL)
    elif glyph.numberOfContours > 0:
        glyph.coordinates.scale((1, TALL))
        glyph.coordinates.toInt()
for name in font.getGlyphOrder():
    glyf[name].recalcBounds(glyf)
for table, fields in (("hhea", ("ascent", "descent", "lineGap")),
                      ("OS/2", ("sTypoAscender", "sTypoDescender", "sTypoLineGap", "usWinAscent", "usWinDescent"))):
    for field in fields:
        setattr(font[table], field, round(getattr(font[table], field) * TALL))
for record in font["name"].names:
    if record.nameID in (1, 3, 4, 6, 16):
        record.string = str(record.toUnicode()).replace("Serif", "Title")
font.save(FONTS / "BloodLossTitle.ttf")
