import pytest
from fastapi.testclient import TestClient

from own_trans.app import create_app
from tests.conftest import TOKEN, FakeProvider


def test_auth_health_and_output(settings):
    app = create_app(settings, FakeProvider(), start_background=False)
    with TestClient(app) as c:
        assert c.get("/healthz").status_code == 200
        assert c.get("/status").status_code == 401
        assert c.get("/subscription.yaml").status_code == 401
        assert c.get("/subscription.yaml", params={"token": TOKEN}).status_code == 503
        app.state.service.refresh()
        query = c.get("/subscription.yaml", params={"token": TOKEN})
        bearer = c.get("/subscription.yaml", headers={"Authorization": f"Bearer {TOKEN}"})
        assert query.status_code == bearer.status_code == 200
        assert query.content == bearer.content
        assert "application/yaml" in query.headers["content-type"]
        assert query.headers["Cache-Control"] == "no-store, private"
        assert query.headers["X-Subscription-Degraded"] == "false"
        assert c.get("/status", params={"token": TOKEN}).json()["ready"]
        assert c.get("/docs").status_code == 404
        assert c.get("/openapi.json").status_code == 404


@pytest.mark.parametrize(
    "url,headers",
    [
        ("/subscription.yaml?token=wrong", {}),
        (f"/subscription.yaml?token={TOKEN}&token={TOKEN}", {}),
        (f"/subscription.yaml?token={TOKEN}", {"Authorization": f"Bearer {TOKEN}"}),
        ("/subscription.yaml", {"Authorization": "Basic secret"}),
        ("/subscription.yaml?token=%E4%B8%AD%E6%96%87", {}),
    ],
)
def test_invalid_auth(settings, url, headers):
    app = create_app(settings, FakeProvider(), start_background=False)
    with TestClient(app) as c:
        assert c.get(url, headers=headers).status_code == 401


def test_entire_pipeline_with_fake_account_and_vless(settings):
    import httpx
    import yaml

    from own_trans.upstream import Provider
    from tests.conftest import LINK, TOKEN
    from tests.test_upstream import provider_handler

    calls = []
    (settings.config_dir / "extra-nodes.yaml").write_text(yaml.safe_dump({"links": [LINK]}))
    (settings.config_dir / "extra-rules.yaml").write_text('rules: ["DOMAIN,example.com,MyVLESS"]')
    provider = Provider(settings, httpx.MockTransport(provider_handler(calls)))
    app = create_app(settings, provider, start_background=False)
    assert app.state.service.refresh()
    with TestClient(app) as client:
        response = client.get("/subscription.yaml", params={"token": TOKEN})
        assert response.status_code == 200
        full = yaml.safe_load(response.content)
        assert [n["name"] for n in full["proxies"]] == ["normal", "extra-客户端", "MyVLESS"]
        assert full["rules"][0] == "DOMAIN,example.com,MyVLESS"
        assert full["proxy-groups"][0]["proxies"] == ["normal", "extra-客户端", "MyVLESS"]
        assert len(calls) == 4
