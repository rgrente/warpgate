"""End-to-end coverage for the experimental HTTP AuthZEN gates.

These tests deliberately use the public HTTPS entrypoints.  The only fake is
the PDP: authentication, the server-side browser session, target lookup, local
RBAC, Resource Search intersection and proxy admission all run in Warpgate.
"""

import json
import os
import re
import ssl
import subprocess
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse
from uuid import UUID, uuid4

import pytest
import requests
from websocket import WebSocketBadStatusException, create_connection

from .api_client import admin_client, sdk
from .conftest import ProcessManager
from .test_http_user_auth_oidc import (
    _complete_oidc_login,
    _do_oidc_login,
    _make_sso_provider_config,
)
from .util import alloc_port, open_wg_sqlite_db, wait_port


_LIVE_OPENFGA_CONTAINER_RE = re.compile(r"warpgate-authzen-http-[0-9a-f]{32}")
_LIVE_OPENFGA_DISPOSABLE_LABEL = "com.warpgate.authzen-http.disposable"


class _Pdp:
    def __init__(self):
        self.search_ids = []
        self.search_pages = None
        self.search_status = 200
        self.evaluation_status = 200
        self.evaluation_decision = True
        self.requests = []
        self.upstream_requests = []
        self.issuer = None
        self.lock = threading.Lock()


@contextmanager
def _mock_pdp():
    state = _Pdp()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802 - BaseHTTPRequestHandler API
            with state.lock:
                state.upstream_requests.append(self.path)
            encoded = json.dumps({"path": self.path}).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def do_POST(self):  # noqa: N802 - BaseHTTPRequestHandler API
            length = int(self.headers.get("content-length", "0"))
            body = json.loads(self.rfile.read(length))
            with state.lock:
                state.requests.append((self.path, body))
                search_page_index = sum(
                    path == "/access/v1/search/resource"
                    for path, _ in state.requests
                ) - 1

            if self.path == "/access/v1/search/resource":
                status = state.search_status
                if state.search_pages is None:
                    response = {
                        "results": [
                            {"id": target_id, "type": "target"}
                            for target_id in state.search_ids
                        ]
                    }
                elif search_page_index < len(state.search_pages):
                    response = state.search_pages[search_page_index]
                else:
                    status = 500
                    response = {"error": "unexpected Resource Search page request"}
            elif self.path == "/access/v1/evaluation":
                status = state.evaluation_status
                response = {"decision": state.evaluation_decision}
            else:
                status = 404
                response = {"error": "not found"}

            encoded = json.dumps(response).encode()
            self.send_response(status)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def log_message(self, _format, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield state, server.server_port
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _target(api, echo_server_port, name, *, url=None):
    return api.create_target(
        sdk.TargetDataRequest(
            name=name,
            require_approval=False,
            ticket_requests_disabled=False,
            ticket_require_approval=False,
            options=sdk.TargetOptions(
                sdk.TargetOptionsTargetHTTPOptions(
                    kind="Http",
                    headers={},
                    url=url or f"http://127.0.0.1:{echo_server_port}",
                    tls=sdk.Tls(mode=sdk.TlsMode.DISABLED, verify=False),
                )
            ),
        )
    )


def _oidc_user(groups=None, *, raw_claims=None):
    claims = [
        {"Type": "email", "Value": "authzen@example.test", "ValueType": "string"},
        {
            "Type": "preferred_username",
            "Value": "authzen-user",
            "ValueType": "string",
        },
    ]
    for group in groups or []:
        claims.append({"Type": "groups", "Value": group, "ValueType": "string"})
    if raw_claims:
        claims.extend(raw_claims)
    return [{"SubjectId": "authzen-sub", "Username": "User1", "Password": "pwd", "Claims": claims}]


def _authzen_yaml_config(
    pdp_port,
    *,
    headers=None,
    native_approval_ttl_seconds=None,
):
    authzen = {
        "evaluation_endpoint": f"http://127.0.0.1:{pdp_port}/access/v1/evaluation",
        "resource_search_endpoint": f"http://127.0.0.1:{pdp_port}/access/v1/search/resource",
        "bearer_token": "test-token",
        "allow_insecure_http": True,
    }
    if headers:
        authzen["headers"] = headers
    if native_approval_ttl_seconds is not None:
        authzen["native_approval_ttl_seconds"] = native_approval_ttl_seconds
    return {
        "mode": "external",
        "authzen": authzen,
    }


def _start_fixture(
    processes,
    echo_server_port,
    *,
    enabled=True,
    groups=("ops",),
    raw_claims=None,
    authorization_config=None,
):
    http_port = alloc_port()
    oidc_port = processes.start_oidc_server(
        http_port,
        extra_scopes=["groups"],
        extra_identity_resources=[{"Name": "groups", "ClaimTypes": ["groups"]}],
        users_override=_oidc_user(groups, raw_claims=raw_claims),
    )
    provider = _make_sso_provider_config(
        oidc_port,
        auto_create_users=True,
        extra_scopes=["groups"],
        roles_claim="groups",
    )

    pdp_context = _mock_pdp()
    pdp, pdp_port = pdp_context.__enter__()
    pdp.issuer = f"http://localhost:{oidc_port}"
    config_patch = {"sso_providers": [provider], "external_host": "127.0.0.1"}
    if authorization_config is not None:
        config_patch["authorization"] = authorization_config
    elif enabled:
        config_patch["authorization"] = _authzen_yaml_config(pdp_port)
    try:
        wg = processes.start_wg(
            http_port=http_port,
            config_patch=config_patch,
        )
        wait_port(wg.http_port, for_process=wg.process, recv=False)
        url = f"https://127.0.0.1:{wg.http_port}"
        session, response = _do_oidc_login(url, oidc_port)
        assert response.status_code // 100 == 3

        with admin_client(url) as api:
            users = [user for user in api.get_users() if user.username == "authzen-user"]
            assert len(users) == 1
            role = api.create_role(sdk.RoleDataRequest(name=f"authzen-role-{uuid4()}"))
            api.add_user_role(users[0].id, role.id)
            allowed = _target(api, echo_server_port, f"allowed-{uuid4()}")
            second = _target(api, echo_server_port, f"second-{uuid4()}")
            local_denied = _target(
                api,
                echo_server_port,
                f"local-denied-{uuid4()}",
                url=f"http://127.0.0.1:{pdp_port}/upstream",
            )
            api.add_target_role(allowed.id, role.id)
            api.add_target_role(second.id, role.id)
        return pdp_context, pdp, url, session, allowed, second, local_denied
    except BaseException:
        pdp_context.__exit__(None, None, None)
        raise


def _stop_fixture(fixture):
    fixture[0].__exit__(None, None, None)


def _subject(pdp):
    return {
        "type": "user",
        "id": "authzen-sub",
        "properties": {"issuer": pdp.issuer, "groups": ["ops"]},
    }


def _recorded_requests(pdp):
    with pdp.lock:
        return list(pdp.requests)


@contextmanager
def _recording_backend():
    requests = []
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802 - BaseHTTPRequestHandler API
            with lock:
                requests.append(self.path)
            encoded = json.dumps({"path": self.path}).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def log_message(self, _format, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield requests, lock, server.server_port
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _stop_disposable_live_openfga(container_name):
    """Stop only the runner's exact, inspected disposable OpenFGA container."""
    if _LIVE_OPENFGA_CONTAINER_RE.fullmatch(container_name) is None:
        pytest.fail(f"refusing to stop unexpected OpenFGA container name: {container_name!r}")

    inspected = subprocess.run(
        ["docker", "inspect", "--format", "{{json .}}", container_name],
        check=True,
        capture_output=True,
        text=True,
    )
    try:
        details = json.loads(inspected.stdout)
    except json.JSONDecodeError as error:
        pytest.fail(f"Docker returned invalid inspection data: {error}")
    if details.get("Name") != f"/{container_name}":
        pytest.fail("refusing to stop container whose inspected name does not match")
    labels = details.get("Config", {}).get("Labels") or {}
    if labels.get(_LIVE_OPENFGA_DISPOSABLE_LABEL) != "true":
        pytest.fail("refusing to stop OpenFGA container without disposable test label")

    subprocess.run(["docker", "stop", container_name], check=True)


def test_search_then_evaluation_allow_reaches_backend_with_exact_contract(
    processes: ProcessManager, echo_server_port
):
    fixture = _start_fixture(processes, echo_server_port)
    try:
        _, pdp, url, session, allowed, *_ = fixture
        pdp.search_ids = [str(allowed.id)]

        listed = session.get(f"{url}/@warpgate/api/targets")
        assert listed.status_code == 200
        assert [item["id"] for item in listed.json()] == [str(allowed.id)]

        proxied = session.get(
            f"{url}/probe", params={"warpgate-target": allowed.name}
        )
        assert proxied.status_code == 200
        assert proxied.json()["path"] == "/probe"

        assert _recorded_requests(pdp) == [
            (
                "/access/v1/search/resource",
                {
                    "subject": _subject(pdp),
                    "action": {"name": "connect"},
                    "resource": {"type": "target"},
                    "page": {"limit": 100},
                },
            ),
            (
                "/access/v1/evaluation",
                {
                    "subject": _subject(pdp),
                    "action": {"name": "connect"},
                    "resource": {
                        "type": "target",
                        "id": str(allowed.id),
                        "properties": {"protocol": "http"},
                    },
                },
            ),
        ]
    finally:
        _stop_fixture(fixture)


def test_password_login_replaces_oidc_identity_and_drops_authzen_claims(
    processes: ProcessManager, echo_server_port
):
    fixture = _start_fixture(processes, echo_server_port)
    try:
        _, pdp, url, session, allowed, *_, local_target = fixture
        pdp.search_ids = [str(allowed.id)]

        oidc_targets = session.get(f"{url}/@warpgate/api/targets")
        assert oidc_targets.status_code == 200
        assert [item["id"] for item in oidc_targets.json()] == [str(allowed.id)]
        assert _recorded_requests(pdp) == [
            (
                "/access/v1/search/resource",
                {
                    "subject": _subject(pdp),
                    "action": {"name": "connect"},
                    "resource": {"type": "target"},
                    "page": {"limit": 100},
                },
            )
        ]

        oidc_cookie = session.cookies.get("warpgate-http-session")
        assert oidc_cookie is not None
        local_username = f"local-authzen-{uuid4()}"
        with admin_client(url) as api:
            local_user = api.create_user(
                sdk.CreateUserRequest(username=local_username)
            )
            api.create_password_credential(
                local_user.id, sdk.NewPasswordCredential(password="local-password")
            )
            local_role = api.create_role(
                sdk.RoleDataRequest(name=f"local-authzen-role-{uuid4()}")
            )
            api.add_user_role(local_user.id, local_role.id)
            api.add_target_role(local_target.id, local_role.id)

        # A successful login as another user replaces the attributed HTTP
        # session; this is the supported same-browser identity transition.
        password_login = session.post(
            f"{url}/@warpgate/api/auth/login",
            json={"username": local_username, "password": "local-password"},
        )
        assert password_login.status_code == 201
        local_cookie = session.cookies.get("warpgate-http-session")
        assert local_cookie not in (None, oidc_cookie)

        requests_before_local_access = _recorded_requests(pdp)

        refused_targets = session.get(f"{url}/@warpgate/api/targets")
        assert refused_targets.status_code // 100 != 2

        refused_proxy = session.get(
            f"{url}/probe",
            params={"warpgate-target": local_target.name},
            allow_redirects=False,
        )
        assert refused_proxy.status_code == 403
        assert _recorded_requests(pdp) == requests_before_local_access, (
            "the local password identity has no verified OIDC claims, so neither "
            "Resource Search nor Evaluation may contact the PDP"
        )
        with pdp.lock:
            assert pdp.upstream_requests == [], (
                "the local target must not be reached when OIDC claims are absent"
            )
    finally:
        _stop_fixture(fixture)


def test_same_browser_oidc_user_switch_rebinds_authzen_subject_and_groups(
    processes: ProcessManager, echo_server_port
):
    http_port = alloc_port()
    oidc_users = [
        {
            "SubjectId": "authzen-sub-a",
            "Username": "UserA",
            "Password": "pwd-a",
            "Claims": [
                {
                    "Type": "email",
                    "Value": "authzen-a@example.test",
                    "ValueType": "string",
                },
                {
                    "Type": "preferred_username",
                    "Value": "authzen-user-a",
                    "ValueType": "string",
                },
                {"Type": "groups", "Value": "ops", "ValueType": "string"},
            ],
        },
        {
            "SubjectId": "authzen-sub-b",
            "Username": "UserB",
            "Password": "pwd-b",
            "Claims": [
                {
                    "Type": "email",
                    "Value": "authzen-b@example.test",
                    "ValueType": "string",
                },
                {
                    "Type": "preferred_username",
                    "Value": "authzen-user-b",
                    "ValueType": "string",
                },
                {
                    "Type": "groups",
                    "Value": "lecture",
                    "ValueType": "string",
                },
            ],
        },
    ]
    oidc_port = processes.start_oidc_server(
        http_port,
        extra_scopes=["groups"],
        extra_identity_resources=[{"Name": "groups", "ClaimTypes": ["groups"]}],
        users_override=oidc_users,
    )
    provider = _make_sso_provider_config(
        oidc_port,
        auto_create_users=True,
        extra_scopes=["groups"],
        roles_claim="groups",
    )

    with _mock_pdp() as (pdp, pdp_port):
        pdp.issuer = f"http://localhost:{oidc_port}"
        wg = processes.start_wg(
            http_port=http_port,
            config_patch={
                "sso_providers": [provider],
                "external_host": "127.0.0.1",
                "authorization": _authzen_yaml_config(pdp_port),
            },
        )
        wait_port(wg.http_port, for_process=wg.process, recv=False)
        url = f"https://127.0.0.1:{wg.http_port}"

        session, login_a = _do_oidc_login(
            url, oidc_port, username="UserA", password="pwd-a"
        )
        assert login_a.status_code // 100 == 3
        cookie_a = session.cookies.get("warpgate-http-session")
        assert cookie_a is not None

        with admin_client(url) as api:
            [user_a] = [
                user for user in api.get_users() if user.username == "authzen-user-a"
            ]
            role = api.create_role(sdk.RoleDataRequest(name=f"authzen-role-{uuid4()}"))
            api.add_user_role(user_a.id, role.id)
            allowed = _target(api, echo_server_port, f"allowed-{uuid4()}")
            api.add_target_role(allowed.id, role.id)

        pdp.search_ids = [str(allowed.id)]
        listed_a = session.get(f"{url}/@warpgate/api/targets")
        assert listed_a.status_code == 200
        assert [item["id"] for item in listed_a.json()] == [str(allowed.id)]

        subject_a = {
            "type": "user",
            "id": "authzen-sub-a",
            "properties": {"issuer": pdp.issuer, "groups": ["ops"]},
        }
        expected_search = {
            "action": {"name": "connect"},
            "resource": {"type": "target"},
            "page": {"limit": 100},
        }
        assert _recorded_requests(pdp) == [
            (
                "/access/v1/search/resource",
                {"subject": subject_a, **expected_search},
            )
        ]

        start_b = session.get(
            f"{url}/@warpgate/api/sso/providers/test-oidc/start"
        )
        assert start_b.status_code == 200
        _, return_b_url = _complete_oidc_login(
            session,
            oidc_port,
            start_b.json()["url"],
            username="UserB",
            password="pwd-b",
        )
        login_b = session.get(return_b_url, allow_redirects=False)
        assert login_b.status_code // 100 == 3
        cookie_b = session.cookies.get("warpgate-http-session")
        assert cookie_b not in (None, cookie_a)

        info_b = session.get(f"{url}/@warpgate/api/info")
        assert info_b.status_code == 200
        assert info_b.json()["username"] == "authzen-user-b"

        with admin_client(url) as api:
            [user_b] = [
                user for user in api.get_users() if user.username == "authzen-user-b"
            ]
            assert user_b.id != user_a.id
            api.add_user_role(user_b.id, role.id)

        listed_b = session.get(f"{url}/@warpgate/api/targets")
        assert listed_b.status_code == 200
        assert [item["id"] for item in listed_b.json()] == [str(allowed.id)]

        subject_b = {
            "type": "user",
            "id": "authzen-sub-b",
            "properties": {"issuer": pdp.issuer, "groups": ["lecture"]},
        }
        requests = _recorded_requests(pdp)
        assert requests == [
            (
                "/access/v1/search/resource",
                {"subject": subject_a, **expected_search},
            ),
            (
                "/access/v1/search/resource",
                {"subject": subject_b, **expected_search},
            ),
        ]
        assert "authzen-sub-a" not in json.dumps(requests[-1][1])
        assert "ops" not in json.dumps(requests[-1][1])


def test_external_mode_ignores_local_roles_and_enforces_pdp(
    processes: ProcessManager, echo_server_port
):
    """In binary `mode: external`, PDP is the sole authority for targets (local roles ignored)."""
    fixture = _start_fixture(processes, echo_server_port)
    try:
        _, pdp, url, session, *_, local_denied = fixture
        pdp.evaluation_decision = True

        # Target has zero local roles for the user, yet PDP allows -> reaches upstream.
        allowed_resp = session.get(
            f"{url}/probe",
            params={"warpgate-target": local_denied.name},
            allow_redirects=False,
        )
        assert allowed_resp.status_code == 200
        assert [path for path, _ in _recorded_requests(pdp)] == [
            "/access/v1/evaluation"
        ]
        with pdp.lock:
            assert pdp.upstream_requests == ["/probe"]

        # Flip PDP to deny -> 403 even for a target without local roles.
        pdp.evaluation_decision = False
        denied_resp = session.get(
            f"{url}/probe-denied",
            params={"warpgate-target": local_denied.name},
            allow_redirects=False,
        )
        assert denied_resp.status_code == 403
        with pdp.lock:
            assert pdp.upstream_requests == ["/probe"]
    finally:
        _stop_fixture(fixture)

    # Contrast: in `mode: local`, local RBAC denies targets without a local role (307) with 0 PDP calls.
    local_fixture = _start_fixture(processes, echo_server_port, enabled=False)
    try:
        _, pdp, url, session, *_, local_denied = local_fixture
        denied = session.get(
            f"{url}/probe",
            params={"warpgate-target": local_denied.name},
            allow_redirects=False,
        )
        assert denied.status_code == 307
        assert denied.headers["Location"] == "/@warpgate"
        assert _recorded_requests(pdp) == []
        with pdp.lock:
            assert pdp.upstream_requests == []
    finally:
        _stop_fixture(local_fixture)


def test_evaluation_error_fails_closed(
    processes: ProcessManager, echo_server_port
):
    fixture = _start_fixture(processes, echo_server_port)
    try:
        _, pdp, url, session, allowed, *_ = fixture
        pdp.evaluation_status = 503
        pdp.evaluation_decision = True

        denied = session.get(
            f"{url}/probe",
            params={"warpgate-target": allowed.name},
            allow_redirects=False,
        )
        assert denied.status_code == 403
        assert [path for path, _ in _recorded_requests(pdp)] == [
            "/access/v1/evaluation"
        ]
    finally:
        _stop_fixture(fixture)


def test_evaluation_policy_change_takes_effect_without_restart(
    processes: ProcessManager, echo_server_port
):
    fixture = _start_fixture(processes, echo_server_port)
    try:
        _, pdp, url, session, allowed, *_ = fixture

        pdp.evaluation_decision = True
        allowed_response = session.get(
            f"{url}/first", params={"warpgate-target": allowed.name}
        )
        assert allowed_response.status_code == 200
        assert allowed_response.json()["path"] == "/first"

        pdp.evaluation_decision = False
        denied_response = session.get(
            f"{url}/second",
            params={"warpgate-target": allowed.name},
            allow_redirects=False,
        )
        assert denied_response.status_code == 403
        evaluations = [
            body
            for path, body in _recorded_requests(pdp)
            if path == "/access/v1/evaluation"
        ]
        assert len(evaluations) == 2
        assert evaluations[0] == evaluations[1]
    finally:
        _stop_fixture(fixture)


def test_target_list_in_external_mode_follows_resource_search_ignoring_local_roles(
    processes: ProcessManager, echo_server_port
):
    fixture = _start_fixture(processes, echo_server_port)
    _, pdp, url, session, allowed, second, local_denied = fixture
    try:
        # In `mode: external`, PDP Resource Search governs visibility across the
        # full target inventory (ignoring local roles): `local_denied` (no local
        # role) is visible when PDP returns it, while `second` (has local role)
        # is hidden because PDP omits it.
        pdp.search_ids = [str(allowed.id), str(local_denied.id)]
        response = session.get(f"{url}/@warpgate/api/targets")
        assert response.status_code == 200
        assert {item["id"] for item in response.json()} == {
            str(allowed.id),
            str(local_denied.id),
        }
        [search_request] = [
            body
            for path, body in pdp.requests
            if path == "/access/v1/search/resource"
        ]
        assert search_request["subject"]["id"] == "authzen-sub"
        assert search_request["subject"]["properties"]["groups"] == ["ops"]
        assert search_request["action"] == {"name": "connect"}
        assert search_request["resource"] == {"type": "target"}

        # Local fuzzy search filters only within the PDP-authorized set.
        response = session.get(f"{url}/@warpgate/api/targets", params={"search": second.name})
        assert response.status_code == 200
        assert response.json() == []
    finally:
        _stop_fixture(fixture)


def test_target_list_follows_resource_search_pagination(
    processes: ProcessManager, echo_server_port
):
    fixture = _start_fixture(processes, echo_server_port)
    try:
        _, pdp, url, session, allowed, second, *_ = fixture
        pdp.search_pages = [
            {
                "results": [{"id": str(allowed.id), "type": "target"}],
                "page": {"next_token": "page-2"},
            },
            {
                "results": [{"id": str(second.id), "type": "target"}],
                "page": {"next_token": ""},
            },
        ]

        response = session.get(f"{url}/@warpgate/api/targets")

        assert response.status_code == 200
        assert {item["id"] for item in response.json()} == {
            str(allowed.id),
            str(second.id),
        }
        common_request = {
            "subject": _subject(pdp),
            "action": {"name": "connect"},
            "resource": {"type": "target"},
        }
        assert _recorded_requests(pdp) == [
            (
                "/access/v1/search/resource",
                {**common_request, "page": {"limit": 100}},
            ),
            (
                "/access/v1/search/resource",
                {**common_request, "page": {"limit": 100, "token": "page-2"}},
            ),
        ]
    finally:
        _stop_fixture(fixture)


@pytest.mark.parametrize(
    "later_page",
    [
        {
            "results": [],
            "page": {"next_token": "page-2"},
        },
        {"results": {}},
    ],
    ids=["repeated-token", "malformed-page"],
)
def test_target_list_discards_earlier_pages_when_later_page_fails(
    processes: ProcessManager, echo_server_port, later_page
):
    fixture = _start_fixture(processes, echo_server_port)
    try:
        _, pdp, url, session, allowed, *_ = fixture
        pdp.search_pages = [
            {
                "results": [{"id": str(allowed.id), "type": "target"}],
                "page": {"next_token": "page-2"},
            },
            later_page,
        ]

        response = session.get(f"{url}/@warpgate/api/targets")

        assert response.status_code // 100 != 2
        assert str(allowed.id) not in response.text
        search_requests = [
            body
            for path, body in _recorded_requests(pdp)
            if path == "/access/v1/search/resource"
        ]
        assert [request["page"] for request in search_requests] == [
            {"limit": 100},
            {"limit": 100, "token": "page-2"},
        ]
        assert not any(
            path == "/access/v1/evaluation"
            for path, _ in _recorded_requests(pdp)
        )
    finally:
        _stop_fixture(fixture)


def test_target_list_pdp_error_and_missing_oidc_groups_fail_closed(
    processes: ProcessManager, echo_server_port
):
    # 1. PDP 503 fails closed on `/targets` with 503 and does not fall back to evaluation.
    error_fixture = _start_fixture(processes, echo_server_port)
    try:
        _, pdp, url, session, *_ = error_fixture
        pdp.search_status = 503
        response = session.get(f"{url}/@warpgate/api/targets")
        assert response.status_code == 503
        assert not any(path == "/access/v1/evaluation" for path, _ in pdp.requests)
    finally:
        _stop_fixture(error_fixture)

    # 2. Absent `groups` claim normalizes to `groups: []` (direct per-user PDP grant path).
    absent_groups_fixture = _start_fixture(processes, echo_server_port, groups=())
    try:
        _, pdp, url, session, allowed, *_ = absent_groups_fixture
        pdp.search_ids = [str(allowed.id)]
        listed = session.get(f"{url}/@warpgate/api/targets")
        assert listed.status_code == 200
        assert [item["id"] for item in listed.json()] == [str(allowed.id)]
        proxied = session.get(
            f"{url}/probe", params={"warpgate-target": allowed.name}, allow_redirects=False
        )
        assert proxied.status_code == 200
        requests_seen = _recorded_requests(pdp)
        assert len(requests_seen) == 2
        assert requests_seen[0][1]["subject"]["properties"]["groups"] == []
        assert requests_seen[1][1]["subject"]["properties"]["groups"] == []
    finally:
        _stop_fixture(absent_groups_fixture)

    # 3. Malformed `groups` claim (array containing integer) fails closed (403) before PDP.
    malformed_groups_fixture = _start_fixture(
        processes,
        echo_server_port,
        groups=(),
        raw_claims=[
            {"Type": "groups", "Value": json.dumps([42]), "ValueType": "json"}
        ],
    )
    try:
        _, pdp, url, session, allowed, *_ = malformed_groups_fixture
        response = session.get(f"{url}/@warpgate/api/targets")
        assert response.status_code == 403
        denied = session.get(
            f"{url}/probe", params={"warpgate-target": allowed.name}, allow_redirects=False
        )
        assert denied.status_code == 403
        assert pdp.requests == [], "malformed groups claim must fail closed before contacting PDP"
    finally:
        _stop_fixture(malformed_groups_fixture)


def test_fuzzy_search_cannot_hide_authzen_list_failure(
    processes: ProcessManager, echo_server_port
):
    fixture = _start_fixture(processes, echo_server_port)
    try:
        _, pdp, url, session, *_ = fixture
        pdp.search_status = 503
        response = session.get(
            f"{url}/@warpgate/api/targets",
            params={"search": f"attacker-miss-{uuid4()}"},
        )
        assert response.status_code == 503
        assert [path for path, _ in _recorded_requests(pdp)] == [
            "/access/v1/search/resource"
        ]
    finally:
        _stop_fixture(fixture)


@pytest.mark.parametrize(
    "bad_authz",
    [
        {"mode": "hybrid"},
        {
            "mode": "external",
            "authzen": {
                "evaluation_endpoint": "http://127.0.0.1:8080/access/v1/evaluation",
                "resource_search_endpoint": "http://127.0.0.1:8080/access/v1/search/resource",
                "bearer_token": "secret",
                "allow_insecure_http": True,
                "model_id": "01HV123",
            },
        },
        {
            "mode": "external",
            "authzen": {
                "evaluation_endpoint": "http://127.0.0.1:8080/access/v1/evaluation",
                "bearer_token": "secret",
                "allow_insecure_http": True,
            },
        },
        {
            "mode": "external",
            "authzen": {
                "evaluation_endpoint": "http://127.0.0.1:8080/access/v1/evaluation",
                "resource_search_endpoint": "http://different-origin.invalid/access/v1/search/resource",
                "bearer_token": "secret",
                "allow_insecure_http": True,
            },
        },
        {
            "mode": "external",
            "authzen": {
                "evaluation_endpoint": "http://127.0.0.1:8080/access/v1/evaluation",
                "resource_search_endpoint": "http://127.0.0.1:8080/access/v1/search/resource",
                "bearer_token": "secret",
                "allow_insecure_http": True,
                "headers": {"Authorization": "Bearer override"},
            },
        },
        {
            "mode": "external",
            "authzen": {
                "evaluation_endpoint": "http://127.0.0.1:8080/access/v1/evaluation",
                "resource_search_endpoint": "http://127.0.0.1:8080/access/v1/search/resource",
                "allow_insecure_http": True,
            },
        },
    ],
    ids=[
        "removed-hybrid-mode",
        "legacy-model-id",
        "missing-listing-endpoint",
        "mismatched-search-origin",
        "reserved-header",
        "missing-bearer-token",
    ],
)
def test_invalid_authorization_yaml_fails_closed_at_startup(
    processes: ProcessManager, bad_authz
):
    wg = processes.start_wg(
        args=["check"],
        config_patch={"authorization": bad_authz},
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    _, stderr = wg.process.communicate(timeout=30)
    assert wg.process.returncode != 0, (
        f"warpgate check must fail closed for invalid authorization YAML: {bad_authz!r}"
    )
    assert stderr


def test_external_mode_disables_ticket_self_service_and_gates_info_authorization_mode(
    processes: ProcessManager, echo_server_port
):
    fixture = _start_fixture(processes, echo_server_port)
    try:
        _, _pdp, url, session, allowed, *_ = fixture
        with admin_client(url) as api:
            api.update_parameters(
                sdk.ParameterUpdate(ticket_self_service_enabled=True)
            )

        # Non-admin user: `authorization_mode` is omitted (`None`, m2) and
        # `ticket_self_service_enabled` is forced `False` (M1.3).
        info = session.get(f"{url}/@warpgate/api/info")
        assert info.status_code == 200
        info_json = info.json()
        assert info_json.get("authorization_mode") is None
        assert info_json["ticket_self_service_enabled"] is False

        # Admin token (without non-admin session cookie): `authorization_mode` is `"external"` (snake_case, m2).
        admin_info = requests.get(
            f"{url}/@warpgate/api/info",
            headers={"X-Warpgate-Token": "token-value"},
            verify=False,
        )
        assert admin_info.status_code == 200
        assert admin_info.json()["authorization_mode"] == "external"

        # Self-service ticket endpoints return 403 in external mode (M1.3).
        assert (
            session.get(f"{url}/@warpgate/api/ticket-request-targets").status_code
            == 403
        )
        assert (
            session.post(
                f"{url}/@warpgate/api/ticket-requests",
                json={"target_name": allowed.name},
            ).status_code
            == 403
        )
        assert (
            session.get(f"{url}/@warpgate/api/ticket-requests").status_code == 403
        )
        assert session.get(f"{url}/@warpgate/api/my-tickets").status_code == 403
    finally:
        _stop_fixture(fixture)


def test_proxy_evaluation_remains_authoritative_after_search_allow(
    processes: ProcessManager, echo_server_port
):
    fixture = _start_fixture(processes, echo_server_port)
    try:
        _, pdp, url, session, allowed, *_ = fixture
        pdp.search_ids = [str(allowed.id)]
        listed = session.get(f"{url}/@warpgate/api/targets")
        assert listed.status_code == 200
        assert [item["id"] for item in listed.json()] == [str(allowed.id)]

        pdp.evaluation_decision = False
        denied = session.get(
            f"{url}/probe", params={"warpgate-target": allowed.name}, allow_redirects=False
        )
        assert denied.status_code == 403
        [evaluation] = [
            body for path, body in pdp.requests if path == "/access/v1/evaluation"
        ]
        assert evaluation["resource"] == {
            "id": str(allowed.id),
            "type": "target",
            "properties": {"protocol": "http"},
        }
        assert evaluation["subject"]["id"] == "authzen-sub"
    finally:
        _stop_fixture(fixture)


def test_websocket_upgrade_is_denied_by_evaluation(
    processes: ProcessManager, echo_server_port
):
    fixture = _start_fixture(processes, echo_server_port)
    try:
        _, pdp, url, session, allowed, *_ = fixture
        pdp.evaluation_decision = False
        cookie = "; ".join(f"{key}={value}" for key, value in session.cookies.get_dict().items())
        try:
            create_connection(
                f"wss://127.0.0.1:{url.rsplit(':', 1)[1]}/socket?warpgate-target={allowed.name}",
                cookie=cookie,
                sslopt={"cert_reqs": ssl.CERT_NONE},
            )
            raise AssertionError("websocket reached the upstream despite PDP denial")
        except WebSocketBadStatusException as error:
            assert error.status_code == 403
        assert any(path == "/access/v1/evaluation" for path, _ in pdp.requests)
    finally:
        _stop_fixture(fixture)


def test_websocket_evaluation_allow_reaches_real_echo_backend(
    processes: ProcessManager, echo_server_port
):
    fixture = _start_fixture(processes, echo_server_port)
    ws = None
    try:
        _, pdp, url, session, allowed, *_ = fixture
        pdp.evaluation_decision = True
        cookie = "; ".join(
            f"{key}={value}" for key, value in session.cookies.get_dict().items()
        )

        ws = create_connection(
            f"wss://127.0.0.1:{url.rsplit(':', 1)[1]}/socket"
            f"?warpgate-target={allowed.name}",
            cookie=cookie,
            sslopt={"cert_reqs": ssl.CERT_NONE},
        )
        ws.send("authzen websocket echo")
        assert ws.recv() == "authzen websocket echo"
        assert _recorded_requests(pdp) == [
            (
                "/access/v1/evaluation",
                {
                    "subject": _subject(pdp),
                    "action": {"name": "connect"},
                    "resource": {
                        "type": "target",
                        "id": str(allowed.id),
                        "properties": {"protocol": "http"},
                    },
                },
            )
        ]
    finally:
        if ws is not None:
            ws.close()
        _stop_fixture(fixture)


def test_disabled_mode_preserves_list_and_proxy_without_oidc_groups(
    processes: ProcessManager, echo_server_port
):
    fixture = _start_fixture(processes, echo_server_port, enabled=False, groups=())
    try:
        _, pdp, url, session, allowed, second, local_denied = fixture
        response = session.get(f"{url}/@warpgate/api/targets")
        assert response.status_code == 200
        assert {item["id"] for item in response.json()} == {str(allowed.id), str(second.id)}
        assert str(local_denied.id) not in {item["id"] for item in response.json()}

        proxied = session.get(f"{url}/probe", params={"warpgate-target": allowed.name})
        assert proxied.status_code == 200
        assert proxied.json()["path"] == "/probe"
        assert pdp.requests == []
    finally:
        _stop_fixture(fixture)


def _live_authzen_settings():
    """Return the explicitly configured, read-only live PDP fixture."""
    names = (
        "AUTHZEN_LIVE_EVALUATION_ENDPOINT",
        "AUTHZEN_LIVE_RESOURCE_SEARCH_ENDPOINT",
        "AUTHZEN_LIVE_BEARER_TOKEN",
        "AUTHZEN_LIVE_TARGET_ID",
        "AUTHZEN_LIVE_OPENFGA_CONTAINER",
    )
    missing = [name for name in names if not os.environ.get(name)]
    if missing:
        pytest.skip(
            "live OpenFGA AuthZEN fixture is not configured; missing "
            + ", ".join(missing)
        )

    settings = {name: os.environ[name] for name in names}
    model_header = os.environ.get("AUTHZEN_LIVE_MODEL_ID_HEADER")
    model_id = os.environ.get("AUTHZEN_LIVE_MODEL_ID")
    if bool(model_header) != bool(model_id):
        pytest.fail(
            "AUTHZEN_LIVE_MODEL_ID_HEADER and AUTHZEN_LIVE_MODEL_ID must be set together"
        )
    settings["AUTHZEN_LIVE_MODEL_ID_HEADER"] = model_header
    settings["AUTHZEN_LIVE_MODEL_ID"] = model_id
    try:
        settings["target_id"] = UUID(settings["AUTHZEN_LIVE_TARGET_ID"])
    except ValueError as error:
        pytest.fail(f"AUTHZEN_LIVE_TARGET_ID must be a UUID: {error}")

    evaluation = urlparse(settings["AUTHZEN_LIVE_EVALUATION_ENDPOINT"])
    search = urlparse(settings["AUTHZEN_LIVE_RESOURCE_SEARCH_ENDPOINT"])
    if evaluation.scheme not in ("http", "https") or not evaluation.netloc:
        pytest.fail("AUTHZEN_LIVE_EVALUATION_ENDPOINT must be an HTTP(S) URL")
    if search.scheme not in ("http", "https") or not search.netloc:
        pytest.fail("AUTHZEN_LIVE_RESOURCE_SEARCH_ENDPOINT must be an HTTP(S) URL")
    if (evaluation.scheme, evaluation.netloc) != (search.scheme, search.netloc):
        pytest.fail("live Evaluation and Resource Search endpoints must have the same origin")
    return settings


def test_live_openfga_search_and_evaluation_gate_actual_http_route(
    processes: ProcessManager,
):
    """Exercise the runner's isolated OpenFGA fixture through health and outage.

    The fixture must allow ``authzen-sub`` in group ``ops`` to connect to the
    ``http_target`` named by AUTHZEN_LIVE_TARGET_ID, return that resource from
    Resource Search, and deny an unknown target UUID.  The bearer credential
    needs read/evaluate access only.  The runner supplies the exact randomized,
    disposable container name so this test can safely stop that fixture for the
    final outage phase.  All Warpgate, OIDC, RBAC and target state created here
    is private to the test process and is discarded by pytest.
    """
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
    authzen_cfg = {
        "evaluation_endpoint": live["AUTHZEN_LIVE_EVALUATION_ENDPOINT"],
        "resource_search_endpoint": live["AUTHZEN_LIVE_RESOURCE_SEARCH_ENDPOINT"],
        "bearer_token": live["AUTHZEN_LIVE_BEARER_TOKEN"],
        "allow_insecure_http": urlparse(live["AUTHZEN_LIVE_EVALUATION_ENDPOINT"]).scheme == "http",
    }
    if live["AUTHZEN_LIVE_MODEL_ID_HEADER"]:
        authzen_cfg["headers"] = {
            live["AUTHZEN_LIVE_MODEL_ID_HEADER"]: live["AUTHZEN_LIVE_MODEL_ID"]
        }

    wg = processes.start_wg(
        http_port=http_port,
        config_patch={
            "sso_providers": [provider],
            "external_host": "127.0.0.1",
            "authorization": {
                "mode": "external",
                "authzen": authzen_cfg,
            },
        },
    )
    wait_port(wg.http_port, for_process=wg.process, recv=False)
    url = f"https://127.0.0.1:{wg.http_port}"
    session, response = _do_oidc_login(url, oidc_port)
    assert response.status_code // 100 == 3

    with _recording_backend() as (backend_requests, backend_lock, backend_port):
        with admin_client(url) as api:
            users = [user for user in api.get_users() if user.username == "authzen-user"]
            assert len(users) == 1

            allowed = _target(api, backend_port, f"live-allowed-{uuid4()}")
            denied = _target(api, backend_port, f"live-denied-{uuid4()}")

            # Target creation intentionally has no caller-supplied ID.  Re-key only
            # this test's brand-new row, before it has dependent rows, so the local
            # target can match the immutable UUID in the read-only PDP fixture.
            with open_wg_sqlite_db(wg.config_path) as database:
                cursor = database.execute(
                    "UPDATE targets SET id = ? WHERE id = ?",
                    (live["target_id"].bytes, UUID(str(allowed.id)).bytes),
                )
                assert cursor.rowcount == 1
                assert database.execute("PRAGMA foreign_key_check").fetchall() == []

        listed = session.get(f"{url}/@warpgate/api/targets")
        assert listed.status_code == 200
        assert [item["id"] for item in listed.json()] == [str(live["target_id"])]

        allowed_response = session.get(
            f"{url}/live-positive", params={"warpgate-target": allowed.name}
        )
        assert allowed_response.status_code == 200
        assert allowed_response.json()["path"] == "/live-positive"

        denied_response = session.get(
            f"{url}/live-negative",
            params={"warpgate-target": denied.name},
            allow_redirects=False,
        )
        assert denied_response.status_code == 403
        with backend_lock:
            assert backend_requests == ["/live-positive"]

        _stop_disposable_live_openfga(live["AUTHZEN_LIVE_OPENFGA_CONTAINER"])

        outage_list = session.get(f"{url}/@warpgate/api/targets")
        assert outage_list.status_code // 100 != 2

        outage_direct = session.get(
            f"{url}/live-outage",
            params={"warpgate-target": allowed.name},
            allow_redirects=False,
        )
        assert outage_direct.status_code == 403
        with backend_lock:
            assert backend_requests == ["/live-positive"], (
                "PDP outage denial must not reach the target backend"
            )

        control_plane = session.get(f"{url}/@warpgate/api/info")
        assert control_plane.status_code == 200


def _create_web_ssh_and_rdp_targets(url):
    with admin_client(url) as api:
        users = [user for user in api.get_users() if user.username == "authzen-user"]
        assert len(users) == 1
        roles = api.get_user_roles(users[0].id)
        assert roles
        role_id = roles[0].id

        ssh_target = api.create_target(
            sdk.TargetDataRequest(
                name=f"web-ssh-{uuid4()}",
                require_approval=False,
                ticket_requests_disabled=False,
                ticket_require_approval=False,
                options=sdk.TargetOptions(
                    sdk.TargetOptionsTargetSSHOptions(
                        kind="Ssh",
                        allow_insecure_algos=False,
                        host="127.0.0.1",
                        port=2222,
                        username="root",
                        auth=sdk.SSHTargetAuth(
                            sdk.SSHTargetAuthSshTargetPublicKeyAuth(kind="PublicKey")
                        ),
                    )
                ),
            )
        )
        rdp_target = api.create_target(
            sdk.TargetDataRequest(
                name=f"web-rdp-{uuid4()}",
                require_approval=False,
                ticket_requests_disabled=False,
                ticket_require_approval=False,
                options=sdk.TargetOptions(
                    sdk.TargetOptionsTargetRdpOptions(
                        kind="Rdp",
                        compression=sdk.RdpTargetCompression.REMOTEFX,
                        tls_security=sdk.RdpTlsSecurity.TLS12,
                        host="127.0.0.1",
                        port=3389,
                        username="user",
                        auth=sdk.RdpTargetAuth(
                            sdk.RdpTargetAuthRdpTargetPasswordAuth(
                                kind="Password", password="123"
                            )
                        ),
                        verify_tls=False,
                        interactive_logon=False,
                    )
                ),
            )
        )
        api.add_target_role(ssh_target.id, role_id)
        api.add_target_role(rdp_target.id, role_id)
    return ssh_target, rdp_target


def test_web_ssh_and_desktop_authzen_allow_deny_and_fail_closed(
    processes: ProcessManager, echo_server_port
):
    fixture = _start_fixture(
        processes,
        echo_server_port,
    )
    try:
        _ctx, pdp, url, session, _allowed, _second, _local_denied = fixture
        ssh_target, rdp_target = _create_web_ssh_and_rdp_targets(url)

        # Allow via AuthZEN PDP in `mode: external`
        pdp.evaluation_decision = True
        pdp.evaluation_status = 200
        ssh_ok = session.post(
            f"{url}/@warpgate/api/web-ssh/sessions",
            json={"target_id": str(ssh_target.id)},
        )
        assert ssh_ok.status_code == 201, ssh_ok.text
        rdp_ok = session.post(
            f"{url}/@warpgate/api/web-desktop/sessions",
            json={"target_id": str(rdp_target.id)},
        )
        assert rdp_ok.status_code == 201, rdp_ok.text

        # Deny via PDP
        pdp.evaluation_decision = False
        assert (
            session.post(
                f"{url}/@warpgate/api/web-ssh/sessions",
                json={"target_id": str(ssh_target.id)},
            ).status_code
            == 403
        )
        assert (
            session.post(
                f"{url}/@warpgate/api/web-desktop/sessions",
                json={"target_id": str(rdp_target.id)},
            ).status_code
            == 403
        )

        # PDP error -> fail closed (403)
        pdp.evaluation_status = 500
        assert (
            session.post(
                f"{url}/@warpgate/api/web-ssh/sessions",
                json={"target_id": str(ssh_target.id)},
            ).status_code
            == 403
        )
        assert (
            session.post(
                f"{url}/@warpgate/api/web-desktop/sessions",
                json={"target_id": str(rdp_target.id)},
            ).status_code
            == 403
        )

        eval_reqs = [
            body for path, body in _recorded_requests(pdp) if path == "/access/v1/evaluation"
        ]
        assert len(eval_reqs) == 6
    finally:
        _stop_fixture(fixture)
