"""Management API: method, path, encoding, body and parsing of every call,
for both the sync and the async client."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
import pytest

from conftest import Client, collect, resolve
from mock_api import M2M_ID, M2M_SECRET, MockApi, bearer
from ssojet import (
    AsyncManagementClient,
    ConfigError,
    ConflictError,
    ManagementApiError,
    ManagementClient,
    NotFoundError,
    Person,
    SSOJetManagement,
)

ORG = "6720c0ffee0123456789abcd"
USER = "6720c0ffee0123456789beef"


def user_json(uid: str = USER, **extra: Any) -> dict[str, Any]:
    return {"id": uid, "email": f"{uid}@acme.test", "first_name": "Jane", "is_active": True, **extra}


# --------------------------------------------------------------------- the token


def test_token_request_and_caching(mgmt: Client, api: MockApi) -> None:
    api.json("GET", f"/users/{USER}", user_json())
    for _ in range(3):
        resolve(mgmt.users.get(USER))
    assert api.token_requests == [
        {
            "grant_type": "client_credentials",
            "client_id": M2M_ID,
            "client_secret": M2M_SECRET,
            "scope": "sys_owner",
        }
    ]
    assert all(bearer(c) == "mgmt_token_1" for c in api.calls)
    assert all(c.params["client_id"] == M2M_ID for c in api.calls)
    assert api.calls[0].headers["accept"] == "application/json"
    assert api.calls[0].headers["user-agent"].startswith("ssojet-python/")


def test_token_is_renewed_before_expiry(mgmt: Client, api: MockApi) -> None:
    api.expires_in = 30  # inside the 60 s renewal margin: every call needs a new token
    api.json("GET", f"/users/{USER}", user_json())
    resolve(mgmt.users.get(USER))
    resolve(mgmt.users.get(USER))
    assert [bearer(c) for c in api.calls] == ["mgmt_token_1", "mgmt_token_2"]


def test_rejected_token_is_renewed_once(mgmt: Client, api: MockApi) -> None:
    api.on(
        "GET",
        f"/users/{USER}",
        httpx.Response(401, json={"error": "invalid_token", "error_code": 1003}),
        httpx.Response(200, json=user_json()),
    )
    user = resolve(mgmt.users.get(USER))
    assert user.id == USER
    assert [bearer(c) for c in api.calls] == ["mgmt_token_1", "mgmt_token_2"]


def test_rejected_token_twice_raises(mgmt: Client, api: MockApi) -> None:
    api.json("GET", f"/users/{USER}", {"error": "invalid_token", "error_code": 1028}, status=401)
    with pytest.raises(ManagementApiError) as info:
        resolve(mgmt.users.get(USER))
    assert info.value.status == 401
    assert len(api.calls) == 2


def test_token_endpoint_failure_hides_secret(mgmt: Client, api: MockApi) -> None:
    api.token_replies.append(
        httpx.Response(
            401, json={"error": "invalid_client", "error_description": "Client authentication failed"}
        )
    )
    with pytest.raises(ManagementApiError) as info:
        resolve(mgmt.users.get(USER))
    err = info.value
    assert err.status == 401
    assert err.code == "invalid_client"
    assert M2M_SECRET not in str(err)
    assert M2M_SECRET not in repr(err)
    assert M2M_SECRET not in repr(mgmt)


def test_token_response_without_access_token(mgmt: Client, api: MockApi) -> None:
    api.token_replies.append(httpx.Response(200, json={"token_type": "Bearer"}))
    with pytest.raises(ManagementApiError) as info:
        resolve(mgmt.users.get(USER))
    assert info.value.code == "invalid_token_response"


# ------------------------------------------------------------------------ users


def test_users_list_and_parse(mgmt: Client, api: MockApi) -> None:
    api.json(
        "GET",
        "/users",
        {
            "users": [
                user_json(
                    tenants=[
                        {
                            "tenant_id": ORG,
                            "tenant_name": "Acme",
                            "status": "active",
                            "roles": [{"role_id": "r1", "role_name": "Owner", "permissions": ["read"]}],
                        }
                    ],
                    user_metadata={"plan": "pro"},
                )
            ],
            "next_cursor": "c2",
            "limit": 10,
        },
    )
    page = resolve(mgmt.users.list(limit=10, email="jane@acme.test", search="jan", search_field="email"))
    assert api.last.method == "GET"
    assert api.last.raw_path == "/users"
    assert api.last.params == {
        "client_id": M2M_ID,
        "limit": "10",
        "email": "jane@acme.test",
        "search": "jan",
        "search_field": "email",
    }
    assert page.next_cursor == "c2"
    assert page.has_more
    assert len(page) == 1
    user = next(iter(page))
    assert user.organizations[0].organization_id == ORG
    assert user.organizations[0].roles[0].name == "Owner"
    assert user.organizations[0].roles[0].permissions == ["read"]
    assert user.user_metadata == {"plan": "pro"}
    assert user.raw["id"] == USER
    assert "raw" not in repr(user)


def test_users_iter_across_pages_with_empty_last_page(mgmt: Client, api: MockApi) -> None:
    api.on(
        "GET",
        "/users",
        httpx.Response(200, json={"users": [user_json("u1"), user_json("u2")], "next_cursor": "c2"}),
        httpx.Response(200, json={"users": [user_json("u3")], "next_cursor": "c3"}),
        httpx.Response(200, json={"users": [], "next_cursor": "c4"}),
    )
    users = collect(mgmt.users.iter(limit=2))
    assert [u.id for u in users] == ["u1", "u2", "u3"]
    assert [c.params.get("cursor") for c in api.calls] == [None, "c2", "c3"]
    assert all(c.params["limit"] == "2" for c in api.calls)


def test_iter_stops_without_cursor(mgmt: Client, api: MockApi) -> None:
    api.json("GET", "/users", {"users": [user_json("u1")], "next_cursor": ""})
    assert [u.id for u in collect(mgmt.users.iter())] == ["u1"]
    assert len(api.calls) == 1


def test_iter_detects_cursor_loop(mgmt: Client, api: MockApi) -> None:
    api.on(
        "GET",
        "/users",
        httpx.Response(200, json={"users": [user_json("u1")], "next_cursor": "same"}),
        httpx.Response(200, json={"users": [user_json("u2")], "next_cursor": "same"}),
        httpx.Response(200, json={"users": [user_json("u3")], "next_cursor": "same"}),
    )
    with pytest.raises(ManagementApiError) as info:
        collect(mgmt.users.iter())
    assert info.value.code == "pagination_loop"


def test_path_parameters_are_encoded(mgmt: Client, api: MockApi) -> None:
    api.json("GET", "/users/a%2Fb%20c%3Fd%23e", user_json("x"))
    resolve(mgmt.users.get("a/b c?d#e"))
    assert api.last.raw_path == "/users/a%2Fb%20c%3Fd%23e"


@pytest.mark.parametrize("bad", ["", " ", ".", ".."])
def test_invalid_path_parameters_are_refused(mgmt: Client, api: MockApi, bad: str) -> None:
    with pytest.raises(ConfigError):
        resolve(mgmt.users.get(bad))
    assert api.calls == []


def test_query_values_are_encoded(mgmt: Client, api: MockApi) -> None:
    api.json("GET", "/users", {"users": []})
    resolve(mgmt.users.list(search="a&b=c d"))
    assert ("search", "a&b=c d") in api.last.query


def test_users_create_update_delete(mgmt: Client, api: MockApi) -> None:
    api.json("POST", "/users", user_json(), status=201)
    user = resolve(mgmt.users.create(email=" jane@acme.test ", first_name="Jane", user_metadata={"a": 1}))
    assert user.id == USER
    assert api.last.body == {"email": "jane@acme.test", "first_name": "Jane", "user_metadata": {"a": 1}}
    assert api.last.headers["content-type"] == "application/json"

    api.json("PUT", f"/users/{USER}", user_json(last_name="Doe"))
    resolve(mgmt.users.update(USER, last_name="Doe", is_active=False))
    assert api.last.body == {"last_name": "Doe", "is_active": False}

    api.json("DELETE", f"/users/{USER}", {"is_deleted": True})
    assert resolve(mgmt.users.delete(USER)) is None
    assert api.last.method == "DELETE"


def test_users_argument_validation(mgmt: Client) -> None:
    with pytest.raises(ConfigError):
        resolve(mgmt.users.create(email=""))
    with pytest.raises(ConfigError):
        resolve(mgmt.users.update(USER))
    with pytest.raises(ConfigError, match="limit"):
        resolve(mgmt.users.list(limit=0))
    with pytest.raises(ConfigError, match="limit"):
        resolve(mgmt.users.list(limit=501))


def test_delete_reporting_failure_raises(mgmt: Client, api: MockApi) -> None:
    api.json("DELETE", f"/users/{USER}", {"is_deleted": False})
    with pytest.raises(ManagementApiError) as info:
        resolve(mgmt.users.delete(USER))
    assert info.value.code == "not_applied"


def test_user_memberships(mgmt: Client, api: MockApi) -> None:
    membership = {
        "id": ORG,
        "name": "acme",
        "domains": ["acme.test"],
        "is_active": True,
        "roles": [{"role_id": "r1", "role_name": "Admin", "permissions": ["users:write"]}],
    }
    for suffix in ("tenants", "roles", "permissions"):
        api.json("GET", f"/users/{USER}/{suffix}", {"tenants": [membership], "next_cursor": ""})
    orgs = resolve(mgmt.users.list_organizations(USER))
    roles = resolve(mgmt.users.list_roles(USER))
    perms = resolve(mgmt.users.list_permissions(USER))
    assert orgs[0].id == ORG
    assert roles[0].roles[0].name == "Admin"
    assert perms[0].roles[0].permissions == ["users:write"]
    assert [c.raw_path for c in api.calls] == [
        f"/users/{USER}/tenants",
        f"/users/{USER}/roles",
        f"/users/{USER}/permissions",
    ]


def test_user_assign_roles_uses_the_tenant_route(mgmt: Client, api: MockApi) -> None:
    api.json("POST", f"/tenants/{ORG}/users/{USER}/roles", {"is_updated": True})
    resolve(mgmt.users.assign_roles(USER, organization_id=ORG, role_ids=["r1", "r2"]))
    assert api.last.body == {"role_ids": ["r1", "r2"], "tenant_id": ORG}


# --------------------------------------------------------------- organizations


def org_json(oid: str = ORG) -> dict[str, Any]:
    return {
        "id": oid,
        "name": "acme",
        "display_name": "Acme Inc",
        "domains": ["acme.test"],
        "external_id": "ext-1",
        "metadata": {"tier": "gold"},
        "directories_ids": ["d1"],
        "rules": {"allow_profiles_outside_tenant": False},
    }


def test_organizations_crud(mgmt: Client, api: MockApi) -> None:
    api.json("GET", "/tenants", {"tenants": [org_json()], "next_cursor": "n"})
    page = resolve(mgmt.organizations.list(limit=5, search="ac"))
    assert page.data[0].display_name == "Acme Inc"
    assert page.data[0].directory_ids == ["d1"]
    assert api.last.params == {"client_id": M2M_ID, "limit": "5", "search": "ac"}

    api.json("GET", f"/tenants/{ORG}", org_json())
    assert resolve(mgmt.organizations.get(ORG)).metadata == {"tier": "gold"}

    api.json("POST", "/tenants", org_json(), status=201)
    resolve(
        mgmt.organizations.create(
            name=" Acme ",
            domains=["acme.test"],
            display_name="Acme Inc",
            owner_user_ids=[USER],
            allow_profiles_outside_organization=False,
        )
    )
    assert api.last.body == {
        "name": "Acme",
        "domains": ["acme.test"],
        "display_name": "Acme Inc",
        "user_ids": [USER],
        "rules": {"allow_profiles_outside_tenant": False},
    }

    api.json("PUT", f"/tenants/{ORG}", org_json())
    resolve(mgmt.organizations.update(ORG, display_name="New", domains=["a.test", "b.test"]))
    assert api.last.body == {"display_name": "New", "domains": ["a.test", "b.test"]}

    api.json("DELETE", f"/tenants/{ORG}", {"is_deleted": True})
    resolve(mgmt.organizations.delete(ORG))
    assert api.last.method == "DELETE"


def test_organizations_validation(mgmt: Client) -> None:
    with pytest.raises(ConfigError):
        resolve(mgmt.organizations.create(name="x", domains=[]))
    with pytest.raises(ConfigError):
        resolve(mgmt.organizations.create(name="x", domains="acme.test"))  # type: ignore[arg-type]
    with pytest.raises(ConfigError):
        resolve(mgmt.organizations.create(name=" ", domains=["a.test"]))
    with pytest.raises(ConfigError):
        resolve(mgmt.organizations.update(ORG))


def test_organizations_iter(mgmt: Client, api: MockApi) -> None:
    api.on(
        "GET",
        "/tenants",
        httpx.Response(200, json={"tenants": [org_json("o1")], "next_cursor": "c"}),
        httpx.Response(200, json={"tenants": [org_json("o2")]}),
    )
    assert [o.id for o in collect(mgmt.organizations.iter())] == ["o1", "o2"]


def member_json(uid: str, status: str, *roles: str) -> dict[str, Any]:
    return {
        "id": uid,
        "email": f"{uid}@acme.test",
        "tenants": [
            {"tenant_id": "other", "status": "active", "roles": [{"role_id": "x", "role_name": "Owner"}]},
            {
                "tenant_id": ORG,
                "status": status,
                "roles": [{"role_id": f"r-{r}", "role_name": r} for r in roles],
            },
        ],
    }


def test_members(mgmt: Client, api: MockApi) -> None:
    api.json(
        "GET",
        f"/tenants/{ORG}/users/list",
        {
            "users": [
                member_json("u1", "active", "Owner"),
                member_json("u1", "active", "Owner"),
                member_json("u2", "pending"),
            ]
        },
    )
    page = resolve(mgmt.organizations.list_members(ORG, limit=50))
    assert [m.id for m in page] == ["u1", "u2"]  # de-duplicated
    assert page.data[0].roles[0].name == "Owner"
    assert page.data[1].status == "pending"
    assert api.last.params["limit"] == "50"
    assert [m.id for m in collect(mgmt.organizations.iter_members(ORG))] == ["u1", "u2"]

    api.json("POST", f"/tenants/{ORG}/users", {"is_added": True})
    resolve(mgmt.organizations.add_members(ORG, [USER]))
    assert api.last.body == {"user_ids": [USER]}

    api.json("DELETE", f"/tenants/{ORG}/users", {"is_deleted": True})
    resolve(mgmt.organizations.remove_members(ORG, [USER]))
    assert (api.last.method, api.last.body) == ("DELETE", {"user_ids": [USER]})

    with pytest.raises(ConfigError):
        resolve(mgmt.organizations.add_members(ORG, []))


def test_member_roles(mgmt: Client, api: MockApi) -> None:
    api.json(
        "GET",
        f"/tenants/{ORG}/users/{USER}/roles",
        {"roles": [{"id": "r1", "name": "Admin", "is_active": True, "permission_ids": ["p1"]}]},
    )
    roles = resolve(mgmt.organizations.get_member_roles(ORG, USER))
    assert roles[0].permission_ids == ["p1"]
    api.json("POST", f"/tenants/{ORG}/users/{USER}/roles", {"is_updated": True})
    resolve(mgmt.organizations.assign_member_roles(ORG, USER, ["r1"]))
    assert api.last.body == {"role_ids": ["r1"], "tenant_id": ORG}


@pytest.mark.parametrize(
    ("member", "expected"),
    [
        (member_json(USER, "active", "Owner"), True),
        (member_json(USER, "active", " ADMIN "), True),
        (member_json(USER, "verified", "sys_admin"), True),
        (member_json(USER, "pending", "Owner"), False),
        (member_json(USER, "active", "Member"), False),
        (member_json("someone-else", "active", "Owner"), False),
    ],
)
def test_is_admin(mgmt: Client, api: MockApi, member: dict[str, Any], expected: bool) -> None:
    api.json("GET", f"/tenants/{ORG}/users/list", {"users": [member]})
    assert resolve(mgmt.organizations.is_admin(ORG, USER)) is expected


def test_last_owner_conflict(mgmt: Client, api: MockApi) -> None:
    api.on(
        "DELETE",
        f"/tenants/{ORG}/users",
        httpx.Response(409, text="cannot remove the last owner of the tenant"),
    )
    with pytest.raises(ConflictError) as info:
        resolve(mgmt.organizations.remove_members(ORG, [USER]))
    assert info.value.code == "last_owner"


# ------------------------------------------------------------------ invitations


def test_invitations(mgmt: Client, api: MockApi) -> None:
    created = {
        "invitation_id": "inv1",
        "tenant_id": ORG,
        "invitee": {"email": "new@acme.test"},
        "role_ids": ["r1"],
        "expires_at": "2026-12-31T00:00:00Z",
        "send_invitation_email": True,
        "invitation_url": "https://acme.test/accept?token=SECRET_LINK",
    }
    api.json("POST", f"/tenants/{ORG}/invitations", created, status=201)
    inv = resolve(
        mgmt.invitations.create(
            ORG,
            invitee=Person(email="new@acme.test", first_name="New"),
            inviter="boss@acme.test",
            role_ids=["r1"],
            expires_in_minutes=60,
        )
    )
    assert api.last.body == {
        "invitee": {"email": "new@acme.test", "first_name": "New"},
        "inviter": {"email": "boss@acme.test"},
        "role_ids": ["r1"],
        "expire_in_minutes": 60,
        "send_invitation_email": True,
    }
    assert inv.email_sent is True
    assert inv.organization_id == ORG
    assert "SECRET_LINK" not in repr(inv)

    api.json(
        "GET",
        f"/tenants/{ORG}/invitations",
        {
            "invitation": [
                {
                    "id": "inv1",
                    "email": "new@acme.test",
                    "status": "pending",
                    "roles": [{"role_id": "r1", "role_name": "Member"}],
                }
            ],
            "next_cursor": "",
        },
    )
    page = resolve(mgmt.invitations.list(ORG, limit=20))
    assert page.data[0].roles[0].name == "Member"
    assert api.last.params == {"client_id": M2M_ID, "status": "pending", "limit": "20"}
    assert [i.id for i in collect(mgmt.invitations.iter(ORG, status=None))] == ["inv1"]
    assert "status" not in api.last.params

    api.json("POST", f"/tenants/{ORG}/invitations/resend", created)
    resolve(mgmt.invitations.resend(ORG, "inv1"))
    assert api.last.body == {"invitation_id": "inv1"}

    api.json("DELETE", f"/tenants/{ORG}/invitations", {"is_deleted": True})
    resolve(mgmt.invitations.revoke(ORG, "inv 1"))
    assert api.last.params["invitation_id"] == "inv 1"

    api.json(
        "POST",
        f"/tenants/{ORG}/invitations/accept",
        {
            "accepted": True,
            "invitation_id": "inv1",
            "tenant_id": ORG,
            "tenant_name": "Acme",
            "status": "active",
        },
    )
    accepted = resolve(mgmt.invitations.accept(ORG, invitation_id="inv1", invitation_token="tok"))
    assert accepted.accepted is True
    assert accepted.organization_name == "Acme"
    assert api.last.body == {"invitation_id": "inv1", "invitation_token": "tok"}
    assert "client_id" not in api.last.params
    assert api.last.headers["content-type"] == "application/x-www-form-urlencoded"


def test_invitation_validation(mgmt: Client) -> None:
    with pytest.raises(ConfigError, match="invitee"):
        resolve(mgmt.invitations.create(ORG, invitee="", inviter="a@b.test", role_ids=["r"]))
    with pytest.raises(ConfigError, match="expires"):
        resolve(
            mgmt.invitations.create(
                ORG, invitee="a@b.test", inviter="a@b.test", role_ids=["r"], expires_in_minutes=0
            )
        )
    with pytest.raises(ConfigError, match="role_ids"):
        resolve(mgmt.invitations.create(ORG, invitee="a@b.test", inviter="a@b.test", role_ids=[]))


# ------------------------------------------------------- roles and permissions


def test_roles(mgmt: Client, api: MockApi) -> None:
    role = {"id": "r1", "name": "Admin", "description": "d", "is_active": True, "permission_ids": ["p1"]}
    api.json("GET", "/roles", {"roles": [role], "next_cursor": ""})
    assert resolve(mgmt.roles.list(limit=50)).data[0].name == "Admin"
    assert [r.id for r in collect(mgmt.roles.iter())] == ["r1"]
    api.json("GET", "/roles/r1", role)
    assert resolve(mgmt.roles.get("r1")).permission_ids == ["p1"]
    api.json("POST", "/roles", role, status=201)
    resolve(mgmt.roles.create(name="Admin", permission_ids=["p1"]))
    assert api.last.body == {"name": "Admin", "is_active": True, "permission_ids": ["p1"]}
    api.json("PUT", "/roles/r1", role)
    resolve(mgmt.roles.update("r1", description="new"))
    assert api.last.body == {"description": "new", "id": "r1"}
    api.json("DELETE", "/roles/r1", {"is_deleted": True})
    resolve(mgmt.roles.delete("r1"))
    api.json("PUT", "/roles/assignpermission", role)
    resolve(mgmt.roles.set_permissions("r1", ["p1", "p2"]))
    assert api.last.body == {"id": "r1", "permission_ids": ["p1", "p2"]}
    with pytest.raises(ConfigError):
        resolve(mgmt.roles.list(limit=51))
    with pytest.raises(ConfigError):
        resolve(mgmt.roles.create(name=""))
    with pytest.raises(ConfigError):
        resolve(mgmt.roles.update("r1"))


def test_permissions(mgmt: Client, api: MockApi) -> None:
    perm = {"id": "p1", "name": "users:read", "is_active": True}
    api.json("GET", "/permissions", {"permissions": [perm]})
    assert resolve(mgmt.permissions.list()).data[0].name == "users:read"
    assert [p.id for p in collect(mgmt.permissions.iter())] == ["p1"]
    api.json("GET", "/permissions/p1", perm)
    assert resolve(mgmt.permissions.get("p1")).id == "p1"
    api.json("POST", "/permissions", perm, status=201)
    resolve(mgmt.permissions.create(name="users:read", is_default=True))
    assert api.last.body == {"name": "users:read", "is_active": True, "is_default": True}
    api.json("PUT", "/permissions/p1", perm)
    resolve(mgmt.permissions.update("p1", is_active=False))
    assert api.last.body == {"is_active": False}
    api.json("DELETE", "/permissions/p1", {"is_deleted": True})
    resolve(mgmt.permissions.delete("p1"))
    with pytest.raises(ConfigError):
        resolve(mgmt.permissions.create(name=""))
    with pytest.raises(ConfigError):
        resolve(mgmt.permissions.update("p1"))


# ------------------------------------------------------------------ directories


def test_directories(mgmt: Client, api: MockApi) -> None:
    d = {
        "id": "d1",
        "tenant_id": ORG,
        "name": "Okta",
        "provider": "okta",
        "status": "active",
        "scim_tokens": [{"token": "SCIM_SECRET"}],
    }
    api.json("GET", f"/tenants/{ORG}/directories", {"directories": [d]})
    directory = resolve(mgmt.directories.list(ORG)).data[0]
    assert directory.provider == "okta"
    assert "SCIM_SECRET" not in repr(directory)
    assert [x.id for x in collect(mgmt.directories.iter(ORG))] == ["d1"]
    api.json("GET", f"/tenants/{ORG}/directories/d1", d)
    assert resolve(mgmt.directories.get(ORG, "d1")).name == "Okta"

    du = {
        "id": "du1",
        "directory_id": "d1",
        "userName": "jane",
        "active": True,
        "emails": [{"value": "j2@acme.test"}, {"value": "jane@acme.test", "primary": True}],
        "name": {"givenName": "Jane", "familyName": "Doe"},
    }
    api.json("GET", f"/tenants/{ORG}/directories/d1/users", {"users": [du], "next_cursor": ""})
    user = resolve(mgmt.directories.list_users(ORG, "d1", limit=10)).data[0]
    assert user.primary_email == "jane@acme.test"
    assert user.emails == ["j2@acme.test", "jane@acme.test"]
    assert user.family_name == "Doe"
    assert [u.id for u in collect(mgmt.directories.iter_users(ORG, "d1"))] == ["du1"]
    api.json("GET", f"/tenants/{ORG}/directories/d1/users/du1", du)
    assert resolve(mgmt.directories.get_user(ORG, "d1", "du1")).user_name == "jane"

    g = {"id": "g1", "directory_id": "d1", "displayName": "Eng", "members": [{"value": "du1"}]}
    api.json("GET", f"/tenants/{ORG}/directories/d1/groups", {"groups": [g]})
    assert resolve(mgmt.directories.list_groups(ORG, "d1")).data[0].member_ids == ["du1"]
    assert [x.id for x in collect(mgmt.directories.iter_groups(ORG, "d1"))] == ["g1"]
    api.json("GET", f"/tenants/{ORG}/directories/d1/groups/g1", g)
    assert resolve(mgmt.directories.get_group(ORG, "d1", "g1")).display_name == "Eng"


# ------------------------------------------------------------------ admin portal


def test_admin_portal(mgmt: Client, api: MockApi) -> None:
    session = {
        "admin_session_token": "PORTAL_TOKEN",
        "admin_sso_portal_url": "https://portal.test/?t=PORTAL_TOKEN",
        "expiry_time": "2026-12-31T00:00:00Z",
    }
    api.json("POST", f"/tenants/{ORG}/admin-session", session)
    created = resolve(mgmt.admin_portal.create_session(ORG, duration="24h"))
    assert api.last.body == {"duration": "24h"}
    assert created.url.startswith("https://portal.test/")
    assert "PORTAL_TOKEN" not in repr(created)
    api.json("GET", f"/tenants/{ORG}/admin-session", session)
    assert resolve(mgmt.admin_portal.get_session(ORG)).token == "PORTAL_TOKEN"
    api.json("DELETE", f"/tenants/{ORG}/admin-session", {"success": True})
    resolve(mgmt.admin_portal.revoke_session(ORG))
    api.json("GET", f"/tenants/{ORG}/portal/generate_link", session)
    assert resolve(mgmt.admin_portal.generate_link(ORG)).expires_at == "2026-12-31T00:00:00Z"
    for bad in ("", "1", "h", "0h", "1 h"):
        with pytest.raises(ConfigError, match="duration"):
            resolve(mgmt.admin_portal.create_session(ORG, duration=bad))


# ---------------------------------------------------------------------- webhooks


def test_webhooks(mgmt: Client, api: MockApi) -> None:
    hook = {
        "id": "w1",
        "url": "https://hooks.acme.test/ssojet",
        "events": ["user.created"],
        "status": "enabled",
        "is_active": True,
        "secret": "WHSECRET",
    }
    api.json("GET", "/project/webhooks", {"webhooks": [hook], "limit": 1, "next_cursor": ""})
    hooks = resolve(mgmt.webhooks.list())
    assert hooks[0].secret == "WHSECRET"
    assert "WHSECRET" not in repr(hooks[0])
    api.json("POST", "/project/webhooks", hook)
    resolve(mgmt.webhooks.create(url="https://hooks.acme.test/ssojet", events=["user.created"]))
    assert api.last.body == {"url": "https://hooks.acme.test/ssojet", "events": ["user.created"]}
    api.json("PUT", "/project/webhooks/w1", hook)
    resolve(
        mgmt.webhooks.update(
            "w1", url="https://hooks.acme.test/v2", events=["user.updated"], status="disabled"
        )
    )
    assert api.last.body == {
        "url": "https://hooks.acme.test/v2",
        "events": ["user.updated"],
        "status": "disabled",
    }
    api.json("DELETE", "/project/webhooks/w1", {"is_deleted": True})
    resolve(mgmt.webhooks.delete("w1"))
    api.json(
        "POST",
        "/project/webhooks/w1/test",
        {
            "success": True,
            "event": "user.created",
            "event_id": "evt_1",
            "status_code": 200,
            "duration_ms": 42,
        },
    )
    result = resolve(mgmt.webhooks.test("w1", event="user.created"))
    assert (result.success, result.status_code, result.duration_ms) == (True, 200, 42)
    assert api.last.body == {"event": "user.created"}
    with pytest.raises(ConfigError, match="https"):
        resolve(mgmt.webhooks.create(url="http://insecure.test", events=["user.created"]))
    with pytest.raises(ConfigError, match="https"):
        resolve(mgmt.webhooks.update("w1", url="ftp://x", events=["user.created"]))


# ------------------------------------------------------------------------ events


def test_events(mgmt: Client, api: MockApi) -> None:
    ev = {
        "id": "event_1",
        "name": "authentication.sso_succeeded",
        "summary": "ok",
        "data": {"user_id": "u"},
        "context": {"ip_address": "1.2.3.4"},
        "created_at": "2026-07-24T09:54:03Z",
    }
    api.json("GET", "/events", {"events": [ev], "next_cursor": ""})
    since = datetime(2026, 7, 1, 12, 0, tzinfo=timezone(timedelta(hours=2)))
    page = resolve(
        mgmt.events.list(
            events=["authentication.sso_succeeded", "authentication.sso_failed"],
            organization_id=ORG,
            since=since,
            until="2026-07-31T00:00:00Z",
            limit=100,
        )
    )
    assert page.data[0].context == {"ip_address": "1.2.3.4"}
    assert api.last.query == [
        ("client_id", M2M_ID),
        ("event", "authentication.sso_succeeded"),
        ("event", "authentication.sso_failed"),
        ("tenant_id", ORG),
        ("from", "2026-07-01T10:00:00Z"),
        ("to", "2026-07-31T00:00:00Z"),
        ("limit", "100"),
    ]
    assert [e.id for e in collect(mgmt.events.iter(events="user.created"))] == ["event_1"]
    assert api.last.params["event"] == "user.created"
    api.json("GET", "/events/event_1", ev)
    assert resolve(mgmt.events.get("event_1")).name == "authentication.sso_succeeded"
    with pytest.raises(ConfigError, match="timezone"):
        resolve(mgmt.events.list(since=datetime(2026, 1, 1)))
    with pytest.raises(ConfigError, match="limit"):
        resolve(mgmt.events.list(limit=101))


# ---------------------------------------------------------- client & plumbing


def test_request_escape_hatch(mgmt: Client, api: MockApi) -> None:
    api.json("GET", "/version", {"version": "1"})
    assert resolve(mgmt.request("get", "/version", query={"flag": True})) == {"version": "1"}
    assert api.last.params["flag"] == "true"
    with pytest.raises(ConfigError):
        resolve(mgmt.request("GET", "version"))


def test_unexpected_body_shape(mgmt: Client, api: MockApi) -> None:
    api.json("GET", f"/users/{USER}", ["not", "an", "object"])
    with pytest.raises(ManagementApiError) as info:
        resolve(mgmt.users.get(USER))
    assert info.value.code == "unexpected_response"


def test_not_found(mgmt: Client, api: MockApi) -> None:
    api.json(
        "GET",
        f"/users/{USER}",
        {"error": "user_not_found", "error_description": "User not found"},
        status=404,
    )
    with pytest.raises(NotFoundError) as info:
        resolve(mgmt.users.get(USER))
    assert (info.value.status, info.value.code, info.value.message) == (
        404,
        "user_not_found",
        "User not found",
    )


def test_constructor_validation() -> None:
    with pytest.raises(ConfigError):
        ManagementClient("", "secret")
    with pytest.raises(ConfigError):
        ManagementClient("id", " ")
    with pytest.raises(ConfigError, match="https"):
        ManagementClient("id", "secret", api_url="http://api.example.test")
    with pytest.raises(ConfigError):
        ManagementClient("id", "secret", api_url="not a url")
    with pytest.raises(ConfigError):
        ManagementClient("id", "secret", api_url="https://api.test/?x=1")
    with pytest.raises(ConfigError):
        ManagementClient("id", "secret", max_retries=-1)
    local = ManagementClient("id", "secret", api_url="http://localhost:8080/api/v1/")
    assert local.api_url == "http://localhost:8080/api/v1"
    assert SSOJetManagement is ManagementClient
    with ManagementClient("id", "secret") as owned:
        assert owned.api_url == "https://api.ssojet.com/api/v1"

    async def run() -> None:
        async with AsyncManagementClient("id", "secret") as client:
            assert "id" in repr(client)

    resolve(run())
