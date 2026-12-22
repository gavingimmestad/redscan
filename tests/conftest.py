"""No test may touch what redscan remembers about the computer it runs on."""

import pytest

from redscan.opsec import store


@pytest.fixture(autouse=True)
def home(monkeypatch, tmp_path_factory):
    folder = tmp_path_factory.mktemp("home") / ".redscan"
    monkeypatch.setattr(store, "HOME", folder)
    return folder
