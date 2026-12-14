from __future__ import annotations

from urllib.parse import urlparse
from uuid import UUID, uuid4

import openapi_client as sdk
import requests
from tests.test_http_authzen import (
    _do_oidc_login,
    _live_authzen_settings,
    _make_sso_provider_config,
    _oidc_user,
    _stop_disposable_live_openfga,
)

from tests.api_client import admin_client
from tests.util import alloc_port, open_wg_sqlite_db, wait_port


def _create_rbi_target(url: str, name: str) -> str:
    resp = requests.post(
        f"{url}/@warpgate/admin/api/targets",
        headers={"X-Warpgate-Token": "token-value"},
        json={
            "name": name,
            "ticket_requests_disabled": False,
            "ticket_require_approval": False,
            "require_approval": False,
            "options": {
                "kind": "RemoteBrowser",
                "url": "https://example.com",
                "allowed_origins": ["https://example.com"],
                "allow_private_egress": False,
                "tls": {"mode": "Required", "verify": True},
                "transfer_policy": {
                    "clipboard": "disabled",
                    "upload": False,
                    "download": False,
                    "print": False,
                },
                "session_limits": {},
            },
        },
        verify=False,
        timeout=10,
    )
    assert resp.status_code == 201, f"create rbi target failed: {resp.status_code} {resp.text}"
    return resp.json()["id"]


def test_live_openfga_rbi_search_and_evaluation_gate(processes):
    """Verify live OpenFGA Resource Search and Evaluation gate RemoteBrowser targets."""
    live = _live_authzen_settings()
    http_port = alloc_port()
    oidc_port = processes.start_oidc_server(
        http_port,
        extra_scopes=["groups"],
        extra_identity_resources=[{"Name": "groups", "ClaimTypes": ["groups"]}],
        users_override=_oidc_user(["ops"]),
    )
    provider = _make_sso_provider_config(
        oidc_port,
        auto_create_users=True,
        extra_scopes=["groups"],
        roles_claim="groups",
    )
    env = {
        "WARPGATE_HTTP_AUTHZEN_REQUIRED": "true",
        "WARPGATE_HTTP_AUTHZEN_ENDPOINT": live["AUTHZEN_LIVE_EVALUATION_ENDPOINT"],
        "WARPGATE_HTTP_AUTHZEN_RESOURCE_SEARCH_ENDPOINT": live[
            "AUTHZEN_LIVE_RESOURCE_SEARCH_ENDPOINT"
        ],
        "WARPGATE_HTTP_AUTHZEN_BEARER_TOKEN": live["AUTHZEN_LIVE_BEARER_TOKEN"],
    }
    if live["AUTHZEN_LIVE_MODEL_ID_HEADER"]:
        env["WARPGATE_HTTP_AUTHZEN_MODEL_ID_HEADER"] = live[
            "AUTHZEN_LIVE_MODEL_ID_HEADER"
        ]
        env["WARPGATE_HTTP_AUTHZEN_MODEL_ID"] = live["AUTHZEN_LIVE_MODEL_ID"]
    if urlparse(live["AUTHZEN_LIVE_EVALUATION_ENDPOINT"]).scheme == "http":
        env["WARPGATE_HTTP_AUTHZEN_ALLOW_INSECURE_HTTP"] = "true"

    wg = processes.start_wg(
        http_port=http_port,
        config_patch={"sso_providers": [provider], "external_host": "127.0.0.1"},
        env=env,
    )
    wait_port(wg.http_port, for_process=wg.process, recv=False)
    url = f"https://127.0.0.1:{wg.http_port}"
    session, response = _do_oidc_login(url, oidc_port)
    assert response.status_code // 100 == 3

    with admin_client(url) as api:
        users = [user for user in api.get_users() if user.username == "authzen-user"]
        assert len(users) == 1
        role = api.create_role(sdk.RoleDataRequest(name=f"authzen-rbi-{uuid4()}"))
        api.add_user_role(users[0].id, role.id)

        allowed_id = _create_rbi_target(url, f"rbi-allowed-{uuid4()}")
        denied_id = _create_rbi_target(url, f"rbi-denied-{uuid4()}")

        with open_wg_sqlite_db(wg.config_path) as database:
            cursor = database.execute(
                "UPDATE targets SET id = ? WHERE id = ?",
                (live["target_id"].bytes, UUID(allowed_id).bytes),
            )
            assert cursor.rowcount == 1
            assert database.execute("PRAGMA foreign_key_check").fetchall() == []
        api.add_target_role(str(live["target_id"]), role.id)
        api.add_target_role(denied_id, role.id)

    # 1. Resource Search filters RemoteBrowser targets via OpenFGA
    listed = session.get(f"{url}/@warpgate/api/targets")
    assert listed.status_code == 200
    assert [item["id"] for item in listed.json()] == [str(live["target_id"])]

    # 2. Denied RemoteBrowser target -> 403 Forbidden on web-rbi session creation
    denied_rbi = session.post(
        f"{url}/@warpgate/api/web-rbi/sessions",
        json={"target_id": denied_id},
    )
    assert denied_rbi.status_code == 403

    # 3. Allowed RemoteBrowser target -> passes OpenFGA admission (non-403)
    allowed_rbi = session.post(
        f"{url}/@warpgate/api/web-rbi/sessions",
        json={"target_id": str(live["target_id"])},
    )
    assert allowed_rbi.status_code != 403

    # 4. PDP outage -> fail-closed on both targets list and web-rbi session creation
    _stop_disposable_live_openfga(live["AUTHZEN_LIVE_OPENFGA_CONTAINER"])

    outage_list = session.get(f"{url}/@warpgate/api/targets")
    assert outage_list.status_code // 100 != 2

    outage_rbi = session.post(
        f"{url}/@warpgate/api/web-rbi/sessions",
        json={"target_id": str(live["target_id"])},
    )
    assert outage_rbi.status_code == 403
