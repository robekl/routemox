import json
from pathlib import Path

import pytest

from routemox import release

CASES = json.loads((Path(__file__).parent / "data" / "releases.json").read_text())


def test_releases_are_in_the_order_they_came_out():
    order = CASES["in_order"]
    assert sorted(reversed(order), key=release.parts) == order
    assert len({release.parts(r) for r in order}) == len(order)


@pytest.mark.parametrize("text", CASES["not_releases"])
def test_anything_else_is_not_a_release_number(text):
    with pytest.raises(ValueError):
        release.parts(text)


def test_this_version_has_a_release_number(tmp_path):
    assert release.parts(release.current())
    (tmp_path / "VERSION").write_text("13.01\n")
    with pytest.raises(ValueError):
        release.current(tmp_path / "VERSION")
