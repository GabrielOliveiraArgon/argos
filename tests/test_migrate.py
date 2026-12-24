import copy

import pytest

from argos import migrate as m
from argos.model import Config


def test_every_version_has_its_step():
    assert sorted(m.STEPS) == list(range(1, m.LATEST))


def test_current_document_is_unchanged_and_loads():
    doc = Config().document()
    assert m.migrate(doc) == doc
    assert m.migrate(doc) is not doc
    assert Config.parse_obj(m.migrate(doc)) == Config()


def test_document_without_a_version_is_the_first_one():
    assert Config.parse_obj(m.migrate({"system": {"web_port": 9443}})).system.web_port == 9443


@pytest.fixture
def three(monkeypatch):
    def one(d):
        d["system"]["port"] = d["system"].pop("web_port")

    def two(d):
        d["system"]["port"] += 1
    monkeypatch.setattr(m, "LATEST", 3)
    monkeypatch.setattr(m, "STEPS", {1: one, 2: two})


def test_steps_run_in_order_from_any_version_and_spare_the_argument(three):
    doc = {"schema_version": 1, "system": {"web_port": 1}}
    before = copy.deepcopy(doc)
    assert m.migrate(doc) == {"schema_version": 3, "system": {"port": 2}}
    assert doc == before
    assert m.migrate({"schema_version": 2, "system": {"port": 5}}) == {"schema_version": 3, "system": {"port": 6}}


@pytest.mark.parametrize("bad", [None, [], "x", {"schema_version": 0}, {"schema_version": True},
                                 {"schema_version": "1"}, {"schema_version": None}, {"schema_version": 99}])
def test_refuses_what_it_cannot_read(bad):
    with pytest.raises(ValueError):
        m.migrate(bad)
