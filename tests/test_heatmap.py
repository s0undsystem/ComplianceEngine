"""The static coverage page."""

from __future__ import annotations

from datetime import datetime, timezone

from conftest import edge, node
from ce import heatmap
from ce.model import ControlGraph

NOW = datetime(2026, 8, 18, tzinfo=timezone.utc)


def sample_graph():
    nodes = [
        node("PCI-1", "PCI", "1", evidence=[
            {"collector": "t", "status": "pass", "collected_at": "2026-01-01T00:00:00Z"}
        ]),
        node("PCI-2", "PCI", "2"),
        node("ISO42001-A.1", "ISO42001", "A.1"),
    ]
    return ControlGraph({n["id"]: n for n in nodes}, [edge("PCI-1", "ISO42001-A.1")])


def test_render_is_a_self_contained_document():
    html = heatmap.render(sample_graph(), NOW)
    assert html.startswith("<!doctype html>")
    assert "</html>" in html
    assert "<style>" in html
    for marker in ("http://", "https://", "<script"):
        assert marker not in html, "coverage page must not pull in external assets"


def test_render_shows_every_node_and_framework():
    html = heatmap.render(sample_graph(), NOW)
    for expected in ("PCI-1", "PCI-2", "ISO42001-A.1", "ISO42001", "pass",
                     "not-collected"):
        assert expected in html


def test_render_shows_crosswalk_targets():
    html = heatmap.render(sample_graph(), NOW)
    assert "contributes to" in html


def test_write_creates_the_file(tmp_path):
    out = tmp_path / "nested" / "coverage.html"
    written = heatmap.write(sample_graph(), out, NOW)
    assert written == out
    assert out.read_text().startswith("<!doctype html>")


def test_titles_are_escaped():
    n = node("PCI-1", "PCI", "1")
    n["title"] = "rules & <b>markup</b>"
    graph = ControlGraph({"PCI-1": n}, [])
    html = heatmap.render(graph, NOW)
    assert "<b>markup</b>" not in html
    assert "&lt;b&gt;markup&lt;/b&gt;" in html


def test_renders_the_committed_tree():
    graph, errors = ControlGraph.load()
    assert errors == []
    html = heatmap.render(graph, NOW)
    assert "PCI-1.2.4.b" in html
    assert "ISO42001-A.6.2.6" in html


def test_every_css_variable_used_is_defined():
    """Guards a silent-failure class: a token named --line_soft but referenced
    as var(--line-soft) resolves to nothing, and the bar backgrounds and table
    borders just vanish with no error anywhere."""
    import re

    css = heatmap._css()
    defined = set(re.findall(r"^\s*(--[A-Za-z0-9_-]+):", css, re.M))
    used = set(re.findall(r"var\((--[A-Za-z0-9_-]+)\)", css))
    assert used - defined == set(), "undefined CSS variables: {}".format(
        sorted(used - defined)
    )


def test_the_page_paints_its_own_background():
    """A transparent body silently borrows whatever ground the host paints."""
    css = heatmap._css()
    body = css[css.index("body {"):css.index("main {")]
    assert "background: var(--deep)" in body


def test_status_and_method_palettes_are_complete():
    from ce.model import STATUS_PRECEDENCE

    assert set(heatmap.STATUS_COLORS) == set(STATUS_PRECEDENCE)
    for method in heatmap.METHOD_ORDER:
        assert method in heatmap.METHOD_COLORS, method


def test_summarise_counts_the_committed_tree():
    graph, errors = ControlGraph.load()
    assert errors == []
    data = heatmap.summarise(graph, NOW)
    assert data["kinds"]["requirement"] == 12
    assert len(data["requirements"]) == 12
    # Every PCI node lands under exactly one requirement group.
    assert sum(r["total"] for r in data["requirements"]) == data["pci"]
    assert data["automatable"] == sum(
        data["methods"].get(m, 0) for m in heatmap.AUTOMATABLE
    )


# -- the brand mark --------------------------------------------------------


def _shoelace(points_attr):
    """Signed area of an SVG polygon's points list."""
    pts = [tuple(float(v) for v in p.split(",")) for p in points_attr.split()]
    return abs(sum(
        pts[i][0] * pts[(i + 1) % len(pts)][1] - pts[(i + 1) % len(pts)][0] * pts[i][1]
        for i in range(len(pts))
    )) / 2


def test_cube_faces_are_wound_around_not_across():
    """A top-left-right-bottom vertex order traces a bowtie and fills half the
    rhombus. The top face is the one that shows it, so assert its real area."""
    import re

    from ce import brand

    faces = re.findall(r'points="([^"]+)"', brand.cube())
    assert len(faces) == 3
    top = _shoelace(faces[0])
    # diagonals of the traced top face are 351 x 197
    assert abs(top - 351 * 197 / 2) < 200, top
    # the two side faces are congruent parallelograms
    assert abs(_shoelace(faces[1]) - _shoelace(faces[2])) < 1


def test_artwork_never_touches_the_viewbox_edge():
    """A tight bounding box puts the cube apex on the boundary, where the
    outermost antialiased row gets clipped and the tip reads as sliced off."""
    import re

    from ce import brand

    for svg, viewbox in ((brand.cube(), brand.CUBE_VIEWBOX),
                         (brand.full(), brand.FULL_VIEWBOX)):
        vx, vy, vw, vh = (float(v) for v in viewbox.split())
        coords = [
            tuple(float(v) for v in pair.split(","))
            for attr in re.findall(r'points="([^"]+)"', svg)
            for pair in attr.split()
        ]
        coords += [
            (float(m[0]), float(m[1]))
            for m in re.findall(r"(-?[\d.]+),(-?[\d.]+)", "".join(
                re.findall(r'\sd="([^"]+)"', svg)))
        ]
        assert coords
        xs = [c[0] for c in coords]
        ys = [c[1] for c in coords]
        margin = min(min(xs) - vx, vx + vw - max(xs),
                     min(ys) - vy, vy + vh - max(ys))
        assert margin >= 20, "only {} units of padding".format(margin)


def test_full_mark_adds_the_spark_and_drops_the_cube():
    from ce import brand

    cube, full = brand.cube(), brand.full()
    assert "<path" not in cube, "compact mark must be cube only"
    assert full.count("<path") == 1
    assert full.count("<polygon") == 3
    assert brand.FULL_VIEWBOX != brand.CUBE_VIEWBOX


def test_mark_takes_its_colour_from_the_page():
    from ce import brand

    assert "currentColor" in brand.cube()
    assert "var(--accent)" in brand.full(spark_color="var(--accent)")


def test_the_page_carries_the_mark_inline():
    """Inline, because coverage.html may not reference an external asset."""
    from ce import brand

    html_out = heatmap.render(sample_graph(), NOW)
    assert "<svg" in html_out
    assert 'viewBox="{}"'.format(brand.FULL_VIEWBOX) in html_out
    assert '<path' in html_out, 'the gem must render, not just the cube'
