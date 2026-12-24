"""VPN is refused in this version (model.NOT_YET). Its code and the rules around it stay tested."""
import pytest

from argos import model


def pytest_configure(config):
    config.addinivalue_line("markers", "no_vpn: run with the packages this version really accepts")


@pytest.fixture(autouse=True)
def vpn_allowed(request, monkeypatch):
    if "no_vpn" not in request.keywords:
        monkeypatch.setattr(model, "NOT_YET", frozenset())
