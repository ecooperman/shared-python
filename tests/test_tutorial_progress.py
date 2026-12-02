"""An app's tutorial progress routes pass each call to the dashboard with the app's key and only the person's sign-in cookie."""
import pytest
import requests
from fastapi import Depends, FastAPI, HTTPException
from fastapi.testclient import TestClient

from shared_python import auth, settings, tutorial_progress


class Reply:
    def __init__(self, status=200, body=None):
        self.status_code, self._body = status, body if body is not None else {"done": {}}

    def json(self):
        if self._body == "not json":
            raise ValueError("no")
        return self._body


class Calls(list):
    state: dict = {}


@pytest.fixture()
def sent(monkeypatch):
    calls = Calls()
    monkeypatch.setattr(settings, "DASHBOARD_API_BASE", "http://127.0.0.1:8090")
    monkeypatch.setattr(auth, "oidc_cookie_name", lambda: "oidc_session")
    state = {"reply": Reply(200, {"done": {"around": "2026-12-01T10:00:00Z"}})}

    def request(method, url, json=None, headers=None, timeout=None, allow_redirects=True):
        calls.append({"method": method, "url": url, "json": json, "headers": headers, "timeout": timeout, "allow_redirects": allow_redirects})
        if isinstance(state["reply"], Exception):
            raise state["reply"]
        return state["reply"]

    monkeypatch.setattr(requests, "request", request)
    calls.state = state
    return calls


def make(dependencies=()):
    app = FastAPI()
    tutorial_progress.install(app, "sales", dependencies=dependencies)
    return TestClient(app)


def test_reading_marking_and_resetting_go_to_the_dashboard_with_the_apps_key_and_only_the_sign_in_cookie(sent):
    client = make()
    client.cookies.set("oidc_session", "TOKEN")
    client.cookies.set("theme", "dark")
    assert client.get("/api/tutorials/progress").json() == {"done": {"around": "2026-12-01T10:00:00Z"}}
    assert client.post("/api/tutorials/progress", json={"done": ["around", "pickups"]}).status_code == 200
    assert client.delete("/api/tutorials/progress").status_code == 200
    assert [c["method"] for c in sent] == ["GET", "POST", "DELETE"]
    for call in sent:
        assert call["url"] == "http://127.0.0.1:8090/internal/tutorials/sales"  # the app's own key, never one from the page
        assert call["headers"] == {"Cookie": "oidc_session=TOKEN"} and call["allow_redirects"] is False and call["timeout"] == 5
    assert sent[1]["json"] == {"done": ["around", "pickups"]}


def test_only_the_done_list_is_passed_on_and_at_most_fifty(sent):
    client = make()
    client.post("/api/tutorials/progress", json={"done": ["around"], "app": "finances", "email": "someone@else.com"})
    assert sent[0]["json"] == {"done": ["around"]} and sent[0]["url"].endswith("/sales")
    assert client.post("/api/tutorials/progress", json={"done": [f"t{n}" for n in range(51)]}).status_code == 422


def test_the_apps_own_gate_comes_first(sent):
    def refuse():
        raise HTTPException(status_code=403, detail="No account")

    client = make([Depends(refuse)])
    assert client.get("/api/tutorials/progress").status_code == 403
    assert client.post("/api/tutorials/progress", json={"done": ["around"]}).status_code == 403
    assert sent == []  # nothing was passed on


def test_the_dashboards_answers_are_passed_on_or_turned_into_a_502(sent):
    client = make()
    sent.state["reply"] = Reply(401, {"detail": "Not signed in"})
    assert client.get("/api/tutorials/progress").status_code == 401
    sent.state["reply"] = Reply(400, {"detail": "That isn't a tutorial."})
    assert client.post("/api/tutorials/progress", json={"done": ["x"]}).status_code == 400
    for odd in (Reply(500, "not json"), Reply(404, {"detail": "Not Found"}), Reply(200, "not json"), Reply(200, {"done": ["a list"]}), Reply(200, {"other": 1})):
        sent.state["reply"] = odd
        assert client.get("/api/tutorials/progress").status_code == 502


def test_a_dashboard_that_does_not_answer_is_a_502(sent):
    sent.state["reply"] = requests.ConnectionError("down")
    assert make().get("/api/tutorials/progress").status_code == 502


def test_without_a_dashboard_set_it_says_so_and_the_page_keeps_them_itself(monkeypatch):
    monkeypatch.setattr(settings, "DASHBOARD_API_BASE", None)
    resp = make().get("/api/tutorials/progress")
    assert resp.status_code == 503 and "isn't set up" in resp.json()["detail"]
