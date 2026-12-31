import copy
import tempfile
from pathlib import Path

import pytest
import yaml

from routemox import settings

SITE = yaml.safe_load((Path(__file__).parent / "data" / "site.yaml").read_text())


@pytest.fixture
def raw():
    """The example settings, free to change."""
    return copy.deepcopy(SITE)


@pytest.fixture
def site():
    return load(SITE)


def load(raw):
    return settings.load(yaml.safe_dump(raw, sort_keys=False))


def problems(raw):
    try:
        load(raw)
    except settings.SettingsError as error:
        return {(p.where, p.code) for p in error.problems}
    return set()


@pytest.fixture(autouse=True)
def nothing_stays_in_the_temporary_folder(monkeypatch, tmp_path_factory):
    """The install script keeps the log of a step that failed."""
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path_factory.getbasetemp()))


@pytest.fixture(autouse=True)
def not_this_machines_settings(monkeypatch, tmp_path):
    """The tests may run on a router."""
    from routemox import live

    monkeypatch.setattr(live, "SITE", tmp_path / "no-such-file")
