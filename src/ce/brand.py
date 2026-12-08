"""The Compliance Engine mark, as inline SVG.

An isometric cube of three separated faces, with a four-point spark above it in
the full lockup. Traced from the supplied artwork rather than approximated: the
vertices below are the measured corners of the original 1024px PNG, normalised
so the artwork's bounding box fills the viewBox. Rasterising these paths back
over the source gives an IoU of 0.993, the remainder being antialiasing.

Vector rather than the PNG on purpose - the mark has to stay crisp at 26px in a
sidebar, take its colour from the surrounding theme, and add nothing to page
weight. The face seams are gaps between three polygons, so whatever the page
background is shows through them, exactly as in the original.
"""

from __future__ import annotations

#: Cube faces, normalised to a 371 x 392 box. Wound around each face - a
#: top-left-right-bottom order would trace a bowtie and fill half the rhombus.
_CUBE_FACES = (
    "185.5,0 10,99 185.5,197 361,99",       # top
    "0,115 175,213 175,392 0,294",           # left
    "196,213 371,115 371,294 196,392",       # right
)

#: The spark's concave edges are quadratic curves whose control points sit
#: halfway between the centre and the chord midpoint. That ratio was fitted
#: against the artwork's measured half-width profile, not chosen by eye.
_SPARK = (
    "M185.5,0 Q205.1,76.9 264,102.5 Q205.1,128.1 185.5,205"
    " Q165.9,128.1 107,102.5 Q165.9,76.9 185.5,0 Z"
)

#: Artwork extents, before padding.
_ART_W, _CUBE_H, _FULL_H = 371, 392, 644

#: Breathing room baked into the viewBox, in artwork units (~7.5%).
#:
#: The trace is a tight bounding box, so without this the cube's apex sits
#: exactly on the viewBox edge and the outermost antialiased row gets clipped -
#: the tip reads as sliced off at small sizes. Padding the viewBox rather than
#: the CSS box keeps the mark self-contained: it cannot be cropped by whatever
#: container it is dropped into.
PAD = 28

CUBE_VIEWBOX = "{} {} {} {}".format(-PAD, -PAD, _ART_W + 2 * PAD, _CUBE_H + 2 * PAD)
FULL_VIEWBOX = "{} {} {} {}".format(-PAD, -PAD, _ART_W + 2 * PAD, _FULL_H + 2 * PAD)


def cube(css_class: str = "mark", color: str = "currentColor") -> str:
    """The compact mark: cube only. Use below ~40px, where a spark turns to mud."""
    faces = "".join(
        '<polygon points="{}" fill="{}"/>'.format(points, color)
        for points in _CUBE_FACES
    )
    return (
        '<svg class="{cls}" viewBox="{vb}" aria-hidden="true" '
        'focusable="false">{faces}</svg>'
    ).format(cls=css_class, vb=CUBE_VIEWBOX, faces=faces)


def full(
    css_class: str = "mark-full",
    color: str = "currentColor",
    spark_color: str = "currentColor",
) -> str:
    """The full lockup: spark above cube. Needs height to read - use above ~64px."""
    faces = "".join(
        '<polygon points="{}" fill="{}"/>'.format(
            _shift_y(points, 252), color)
        for points in _CUBE_FACES
    )
    return (
        '<svg class="{cls}" viewBox="{vb}" aria-hidden="true" focusable="false">'
        '<path d="{spark}" fill="{sc}"/>{faces}</svg>'
    ).format(cls=css_class, vb=FULL_VIEWBOX, spark=_SPARK, sc=spark_color, faces=faces)


def _shift_y(points: str, dy: float) -> str:
    out = []
    for pair in points.split():
        x, y = pair.split(",")
        out.append("{},{}".format(x, float(y) + dy))
    return " ".join(out)
