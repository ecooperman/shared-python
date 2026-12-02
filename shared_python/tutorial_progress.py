"""Which tutorials a person has finished: the app's own `/api/tutorials/progress`, passed on to the dashboard, which keeps it once for every app.

The tutorial menu (shared-assets' tutorial.js) reads and writes HERE, on the app's own address, so the app's cross-site guard
(shared_python.csrf) and its sign-in gate apply as for any other action. The app hands the call to the dashboard on this machine
(`/internal/tutorials/<app>`, settings.DASHBOARD_API_BASE) with only the person's session cookie; the dashboard works out who they are from it,
so the checkmarks follow a person to every device and browser, and an app can never read or change anyone else's.

    tutorial_progress.install(app, "lists", dependencies=[Depends(current_user)])   # an app with its own sign-in dependency
    tutorial_progress.install(app, "sales")                                         # behind accounts_gate's middleware already

    GET    /api/tutorials/progress                      -> {"done": {"around": "2026-12-01T10:00:00Z", ...}}
    POST   /api/tutorials/progress  {"done": ["around"]} -> the same, after recording them
    DELETE /api/tutorials/progress                      -> {"done": {}}  (the menu's Reset checkmarks)

Without a dashboard (local development, unless DASHBOARD_API_BASE is set) every call answers 503 and tutorial.js keeps the checkmarks in
the browser instead.
"""
from typing import List, Sequence

import requests
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from . import auth, settings

PATH = "/api/tutorials/progress"
TIMEOUT = 5


class ProgressIn(BaseModel):
    done: List[str] = Field(max_length=50)


def _forward(method: str, app_key: str, request: Request, json=None) -> dict:
    base = settings.DASHBOARD_API_BASE
    if not base:
        raise HTTPException(status_code=503, detail="Remembering tutorials isn't set up on this server.")
    headers = {}
    cookie_name = auth.oidc_cookie_name()
    if cookie_name and request.cookies.get(cookie_name):
        headers["Cookie"] = f"{cookie_name}={request.cookies[cookie_name]}"  # only the sign-in cookie, nothing else of theirs
    url = f"{base.rstrip('/')}/internal/tutorials/{app_key}"
    try:
        resp = requests.request(method, url, json=json, headers=headers, timeout=TIMEOUT, allow_redirects=False)
    except requests.RequestException:
        raise HTTPException(status_code=502, detail="Couldn't reach the dashboard just now.")
    if resp.status_code == 200:
        try:
            body = resp.json()
        except ValueError:
            body = None
        if isinstance(body, dict) and isinstance(body.get("done"), dict):
            return {"done": body["done"]}
    if resp.status_code == 401:
        raise HTTPException(status_code=401, detail="Please sign in again.")
    if resp.status_code == 400:
        raise HTTPException(status_code=400, detail="That isn't a tutorial.")
    raise HTTPException(status_code=502, detail="The dashboard didn't take that just now.")


def install(app, app_key: str, dependencies: Sequence = ()) -> None:
    router = APIRouter(dependencies=list(dependencies))

    @router.get(PATH)
    def tutorials_done(request: Request):
        return _forward("GET", app_key, request)

    @router.post(PATH)
    def tutorials_finished(body: ProgressIn, request: Request):
        return _forward("POST", app_key, request, json={"done": body.done})

    @router.delete(PATH)
    def tutorials_reset(request: Request):
        return _forward("DELETE", app_key, request)

    app.include_router(router)
