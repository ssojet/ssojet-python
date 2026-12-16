"""The SSOJet Management API client."""

from __future__ import annotations

import builtins
import time
from collections.abc import AsyncIterator, Mapping, Sequence
from datetime import datetime
from typing import Any, Optional, TypeVar, Union

import httpx

from .. import _mgmt as m
from .._concurrency import AsyncLock, asleep
from .._oidc import USER_AGENT
from ..errors import AuthenticationError, ConfigError, ManagementApiError, NetworkError
from ..models import (
    AdminPortalSession,
    AsyncPageFetcher,
    CreatedInvitation,
    Directory,
    DirectoryGroup,
    DirectoryUser,
    Event,
    Invitation,
    InvitationAcceptance,
    Member,
    Organization,
    OrganizationMembership,
    Page,
    Permission,
    Person,
    Role,
    User,
    Webhook,
    WebhookTestResult,
)

__all__ = ["AsyncManagementClient"]

T = TypeVar("T")
PersonLike = Union[str, Person]


async def _paginate(fetch: AsyncPageFetcher[T]) -> AsyncIterator[T]:
    """Yields every item across pages; stops on an empty page or no cursor."""
    cursor: Optional[str] = None
    seen: set[str] = set()
    while True:
        page = await fetch(cursor)
        for item in page.data:
            yield item
        if not page.next_cursor or not page.data:
            return
        if page.next_cursor in seen:
            raise ManagementApiError(
                "SSOJet returned a pagination cursor twice", status=200, code="pagination_loop"
            )
        seen.add(page.next_cursor)
        cursor = page.next_cursor


def _person(value: PersonLike, name: str) -> dict[str, Any]:
    person = Person(email=value) if isinstance(value, str) else value
    if not isinstance(person, Person) or not person.email or not person.email.strip():
        raise ConfigError(f"{name} email is required")
    return person.to_api()


class AsyncManagementClient:
    """Calls the SSOJet Management API with a machine-to-machine application.

    **Server-side only.** It holds a client secret and a management token that
    can act on every organization in the environment: never send either, or
    an invitation or admin-portal link, to a browser other than its intended
    recipient. Before acting for a signed-in user, check that the user may
    manage the organization (see ``organizations.is_admin``).

    The management token (client credentials) is fetched once, cached until a
    minute before it expires, shared by concurrent calls, and renewed once if
    SSOJet rejects it. Rate-limited requests (429, or SSOJet's 401 with error
    code 1030) and, for idempotent methods, 5xx responses and dropped
    connections are retried with exponential backoff and jitter, honouring
    ``Retry-After``.
    """

    def __init__(
        self,
        client_id: str,
        client_secret: str,
        *,
        api_url: str = m.DEFAULT_API_URL,
        scope: str = "sys_owner",
        timeout: float = m.DEFAULT_TIMEOUT,
        max_retries: int = m.DEFAULT_MAX_RETRIES,
        http_client: Optional[httpx.AsyncClient] = None,
    ) -> None:
        if not isinstance(client_id, str) or not client_id.strip():
            raise ConfigError("client_id is required")
        if not isinstance(client_secret, str) or not client_secret.strip():
            raise ConfigError("client_secret is required")
        if isinstance(max_retries, bool) or not isinstance(max_retries, int) or max_retries < 0:
            raise ConfigError("max_retries must be a non-negative integer")
        self._client_id = client_id.strip()
        self._client_secret = client_secret
        self._api_url = m.normalize_api_url(api_url)
        self._scope = scope
        self._max_retries = max_retries
        self._owns_http = http_client is None
        self._http = http_client or httpx.AsyncClient(timeout=timeout, follow_redirects=False)
        self._token: Optional[str] = None
        self._token_expires_at = 0.0
        self._token_lock = AsyncLock()

        self.users = AsyncUsers(self)
        self.organizations = AsyncOrganizations(self)
        self.invitations = AsyncInvitations(self)
        self.roles = AsyncRoles(self)
        self.permissions = AsyncPermissions(self)
        self.directories = AsyncDirectories(self)
        self.admin_portal = AsyncAdminPortal(self)
        self.webhooks = AsyncWebhooks(self)
        self.events = AsyncEvents(self)

    def __repr__(self) -> str:
        return f"{type(self).__name__}(client_id={self._client_id!r}, api_url={self._api_url!r})"

    @property
    def api_url(self) -> str:
        return self._api_url

    async def aclose(self) -> None:
        if self._owns_http:
            await self._http.aclose()

    async def __aenter__(self) -> AsyncManagementClient:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.aclose()

    # --------------------------------------------------------------- the token

    async def _access_token(self) -> str:
        if self._token is not None and self._token_expires_at - m.TOKEN_REFRESH_MARGIN > time.time():
            return self._token
        async with self._token_lock:
            # Re-checked under the lock: concurrent callers share one token request.
            if self._token is not None and self._token_expires_at - m.TOKEN_REFRESH_MARGIN > time.time():
                return self._token
            body = {
                "grant_type": "client_credentials",
                "client_id": self._client_id,
                "client_secret": self._client_secret,
                "scope": self._scope,
            }
            # SSOJet matches the content type exactly: JSON, no charset parameter.
            response, data = await self._send("POST", f"{self._api_url}/oauth2/token", json=body)
            token = data.get("access_token") if isinstance(data, Mapping) else None
            if response.status_code != 200 or not isinstance(token, str) or not token:
                error = m.to_error(
                    response.status_code,
                    data,
                    "Could not get a management token",
                    m.request_id_of(response),
                )
                if response.status_code == 200:
                    error = AuthenticationError(
                        "The token response did not include an access_token",
                        status=200,
                        code="invalid_token_response",
                    )
                raise error
            expires_in = data.get("expires_in") if isinstance(data, Mapping) else None
            if not isinstance(expires_in, (int, float)) or isinstance(expires_in, bool) or expires_in <= 0:
                expires_in = 3600
            self._token = token
            self._token_expires_at = time.time() + float(expires_in)
            return token

    def _invalidate_token(self) -> None:
        self._token = None
        self._token_expires_at = 0.0

    # ---------------------------------------------------------------- sending

    async def _send(
        self,
        method: str,
        url: str,
        *,
        params: Optional[httpx.QueryParams] = None,
        json: Any = None,
        data: Optional[Mapping[str, str]] = None,
        token: Optional[str] = None,
    ) -> tuple[httpx.Response, Any]:
        """One logical request with retries for transport failures and
        retryable statuses. Returns the final response, successful or not."""
        headers = {"accept": "application/json", "user-agent": USER_AGENT}
        if token is not None:
            headers["authorization"] = f"Bearer {token}"
        attempt = 0
        while True:
            try:
                response = await self._http.request(
                    method, url, params=params, json=json, data=data, headers=headers
                )
            except httpx.TransportError as exc:
                if attempt < self._max_retries and m.should_retry_transport(method, exc):
                    await asleep(m.backoff_delay(attempt))
                    attempt += 1
                    continue
                host = httpx.URL(url).host
                raise NetworkError(
                    f"Could not reach the SSOJet Management API ({host}): {type(exc).__name__}",
                    status=0,
                    code="network_error",
                ) from exc
            body = m.read_body(response)
            if attempt < self._max_retries and m.should_retry_status(method, response.status_code, body):
                retry_after = m.parse_retry_after(response.headers.get("retry-after"))
                if retry_after is None or retry_after <= m.MAX_RETRY_AFTER:
                    delay = retry_after if retry_after is not None else m.backoff_delay(attempt)
                    await asleep(delay)
                    attempt += 1
                    continue
            return response, body

    async def request(
        self,
        method: str,
        path: str,
        *,
        query: Optional[Mapping[str, m.QueryValue]] = None,
        json: Any = None,
        form: Optional[Mapping[str, str]] = None,
        include_client_id: bool = True,
    ) -> Any:
        """Calls any Management API path (relative to ``api_url``) and returns
        the decoded JSON body. Encode path segments yourself, or use the
        resource methods, which do. Raises :class:`ManagementApiError`."""
        method = method.upper()
        if not path.startswith("/"):
            raise ConfigError("path must start with /")
        url = self._api_url + path
        params = httpx.QueryParams(m.build_query(self._client_id if include_client_id else None, query or {}))
        token_renewed = False
        while True:
            token = await self._access_token()
            response, body = await self._send(method, url, params=params, json=json, data=form, token=token)
            if 200 <= response.status_code < 300:
                return body
            # A token revoked or expired early: get a new one and try once more.
            if not token_renewed and m.is_token_rejected(response.status_code, body):
                self._invalidate_token()
                token_renewed = True
                continue
            raise m.to_error(
                response.status_code,
                body,
                f"{method} {path.split('?', maxsplit=1)[0]} failed with HTTP {response.status_code}",
                m.request_id_of(response),
                m.parse_retry_after(response.headers.get("retry-after")),
            )


class _Resource:
    def __init__(self, client: AsyncManagementClient) -> None:
        self._client = client


# ------------------------------------------------------------------------ users


class AsyncUsers(_Resource):
    async def list(
        self,
        *,
        limit: Optional[int] = None,
        cursor: Optional[str] = None,
        email: Optional[str] = None,
        search: Optional[str] = None,
        search_field: Optional[str] = None,
    ) -> Page[User]:
        """One page of users. ``limit`` 1-500 (SSOJet's default is 10)."""
        data = await self._client.request(
            "GET",
            "/users",
            query={
                "limit": m.check_limit(limit, 500),
                "cursor": cursor,
                "email": email,
                "search": search,
                "search_field": search_field,
            },
        )
        return Page([User.from_api(u) for u in m.list_of(data, "users")], m.next_cursor(data))

    def iter(
        self,
        *,
        limit: Optional[int] = None,
        email: Optional[str] = None,
        search: Optional[str] = None,
        search_field: Optional[str] = None,
    ) -> AsyncIterator[User]:
        """Every user, fetching pages as needed."""

        async def fetch(cursor: Optional[str]) -> Page[User]:
            return await self.list(
                limit=limit, cursor=cursor, email=email, search=search, search_field=search_field
            )

        return _paginate(fetch)

    async def get(self, user_id: str) -> User:
        data = await self._client.request("GET", m.path("/users/{user_id}", user_id=user_id))
        return User.from_api(m.expect_object(data, "get user"))

    async def create(
        self,
        *,
        email: str,
        first_name: Optional[str] = None,
        last_name: Optional[str] = None,
        phone: Optional[str] = None,
        avatar_url: Optional[str] = None,
        is_active: Optional[bool] = None,
        user_metadata: Optional[Mapping[str, Any]] = None,
    ) -> User:
        if not isinstance(email, str) or not email.strip():
            raise ConfigError("email is required")
        body = m.compact(
            {
                "email": email.strip(),
                "first_name": first_name,
                "last_name": last_name,
                "phone": phone,
                "avatar_url": avatar_url,
                "is_active": is_active,
                "user_metadata": dict(user_metadata) if user_metadata is not None else None,
            }
        )
        data = await self._client.request("POST", "/users", json=body)
        return User.from_api(m.expect_object(data, "create user"))

    async def update(
        self,
        user_id: str,
        *,
        email: Optional[str] = None,
        first_name: Optional[str] = None,
        last_name: Optional[str] = None,
        phone: Optional[str] = None,
        avatar_url: Optional[str] = None,
        is_active: Optional[bool] = None,
        user_metadata: Optional[Mapping[str, Any]] = None,
    ) -> User:
        """Updates the given fields; arguments left as ``None`` are not sent."""
        body = m.compact(
            {
                "email": email,
                "first_name": first_name,
                "last_name": last_name,
                "phone": phone,
                "avatar_url": avatar_url,
                "is_active": is_active,
                "user_metadata": dict(user_metadata) if user_metadata is not None else None,
            }
        )
        if not body:
            raise ConfigError("update needs at least one field")
        data = await self._client.request("PUT", m.path("/users/{user_id}", user_id=user_id), json=body)
        return User.from_api(m.expect_object(data, "update user"))

    async def delete(self, user_id: str) -> None:
        data = await self._client.request("DELETE", m.path("/users/{user_id}", user_id=user_id))
        m.check_deleted(data, "deleting the user")

    async def list_organizations(self, user_id: str) -> builtins.list[OrganizationMembership]:
        """The organizations the user belongs to, with the user's roles in each."""
        data = await self._client.request("GET", m.path("/users/{user_id}/tenants", user_id=user_id))
        return [OrganizationMembership.from_api(t) for t in m.list_of(data, "tenants")]

    async def list_roles(self, user_id: str) -> builtins.list[OrganizationMembership]:
        """The user's roles, grouped by organization (SSOJet returns memberships)."""
        data = await self._client.request("GET", m.path("/users/{user_id}/roles", user_id=user_id))
        return [OrganizationMembership.from_api(t) for t in m.list_of(data, "tenants")]

    async def list_permissions(self, user_id: str) -> builtins.list[OrganizationMembership]:
        """The user's permissions, as the roles (with their permission names)
        the user holds in each organization."""
        data = await self._client.request("GET", m.path("/users/{user_id}/permissions", user_id=user_id))
        return [OrganizationMembership.from_api(t) for t in m.list_of(data, "tenants")]

    async def assign_roles(self, user_id: str, *, organization_id: str, role_ids: Sequence[str]) -> None:
        """Sets the user's roles in one organization.

        Sent to ``POST /tenants/{id}/users/{id}/roles``; ``PUT /users/{id}/roles``
        is not used because it expects an internal membership ID.
        """
        await self._client.organizations.assign_member_roles(organization_id, user_id, role_ids)


# ---------------------------------------------------------------- organizations


class AsyncOrganizations(_Resource):
    """Organizations (SSOJet's API and dashboard call them *tenants*)."""

    async def list(
        self,
        *,
        limit: Optional[int] = None,
        cursor: Optional[str] = None,
        search: Optional[str] = None,
        search_field: Optional[str] = None,
    ) -> Page[Organization]:
        """One page of organizations, newest first. ``limit`` 1-500."""
        data = await self._client.request(
            "GET",
            "/tenants",
            query={
                "limit": m.check_limit(limit, 500),
                "cursor": cursor,
                "search": search,
                "search_field": search_field,
            },
        )
        return Page([Organization.from_api(t) for t in m.list_of(data, "tenants")], m.next_cursor(data))

    def iter(
        self,
        *,
        limit: Optional[int] = None,
        search: Optional[str] = None,
        search_field: Optional[str] = None,
    ) -> AsyncIterator[Organization]:
        async def fetch(cursor: Optional[str]) -> Page[Organization]:
            return await self.list(limit=limit, cursor=cursor, search=search, search_field=search_field)

        return _paginate(fetch)

    async def get(self, organization_id: str) -> Organization:
        data = await self._client.request(
            "GET", m.path("/tenants/{organization_id}", organization_id=organization_id)
        )
        return Organization.from_api(m.expect_object(data, "get organization"))

    async def create(
        self,
        *,
        name: str,
        domains: Sequence[str],
        display_name: Optional[str] = None,
        external_id: Optional[str] = None,
        metadata: Optional[Mapping[str, Any]] = None,
        owner_user_ids: Optional[Sequence[str]] = None,
        allow_profiles_outside_organization: Optional[bool] = None,
    ) -> Organization:
        """Creates an organization. ``name`` is unique (stored lower-cased);
        at least one email domain is required."""
        if not isinstance(name, str) or not name.strip():
            raise ConfigError("name is required")
        domain_list = m.ids(domains, "domains")
        rules = (
            {"allow_profiles_outside_tenant": allow_profiles_outside_organization}
            if allow_profiles_outside_organization is not None
            else None
        )
        body = m.compact(
            {
                "name": name.strip(),
                "domains": domain_list,
                "display_name": display_name,
                "external_id": external_id,
                "metadata": dict(metadata) if metadata is not None else None,
                "user_ids": m.ids(owner_user_ids, "owner_user_ids") if owner_user_ids else None,
                "rules": rules,
            }
        )
        data = await self._client.request("POST", "/tenants", json=body)
        return Organization.from_api(m.expect_object(data, "create organization"))

    async def update(
        self,
        organization_id: str,
        *,
        name: Optional[str] = None,
        domains: Optional[Sequence[str]] = None,
        display_name: Optional[str] = None,
        external_id: Optional[str] = None,
        metadata: Optional[Mapping[str, Any]] = None,
        allow_profiles_outside_organization: Optional[bool] = None,
    ) -> Organization:
        """Updates the given fields; arguments left as ``None`` are not sent."""
        rules = (
            {"allow_profiles_outside_tenant": allow_profiles_outside_organization}
            if allow_profiles_outside_organization is not None
            else None
        )
        body = m.compact(
            {
                "name": name,
                "domains": m.ids(domains, "domains") if domains is not None else None,
                "display_name": display_name,
                "external_id": external_id,
                "metadata": dict(metadata) if metadata is not None else None,
                "rules": rules,
            }
        )
        if not body:
            raise ConfigError("update needs at least one field")
        data = await self._client.request(
            "PUT", m.path("/tenants/{organization_id}", organization_id=organization_id), json=body
        )
        return Organization.from_api(m.expect_object(data, "update organization"))

    async def delete(self, organization_id: str) -> None:
        data = await self._client.request(
            "DELETE", m.path("/tenants/{organization_id}", organization_id=organization_id)
        )
        m.check_deleted(data, "deleting the organization")

    # -------------------------------------------------------------- members

    async def list_members(
        self, organization_id: str, *, limit: Optional[int] = None, cursor: Optional[str] = None
    ) -> Page[Member]:
        """One page of members with their roles. ``limit`` 1-50."""
        data = await self._client.request(
            "GET",
            m.path("/tenants/{organization_id}/users/list", organization_id=organization_id),
            query={"limit": m.check_limit(limit, 50), "cursor": cursor},
        )
        seen: set[str] = set()
        members: list[Member] = []
        for raw in m.list_of(data, "users"):
            member = Member.from_api(raw, organization_id)
            if member.id not in seen:
                seen.add(member.id)
                members.append(member)
        return Page(members, m.next_cursor(data))

    def iter_members(self, organization_id: str, *, limit: Optional[int] = None) -> AsyncIterator[Member]:
        async def fetch(cursor: Optional[str]) -> Page[Member]:
            return await self.list_members(organization_id, limit=limit, cursor=cursor)

        return _paginate(fetch)

    async def add_members(self, organization_id: str, user_ids: Sequence[str]) -> None:
        """Adds existing users as active members, with no roles."""
        data = await self._client.request(
            "POST",
            m.path("/tenants/{organization_id}/users", organization_id=organization_id),
            json={"user_ids": m.ids(user_ids, "user_ids")},
        )
        m.check_deleted(data, "adding the members")

    async def remove_members(self, organization_id: str, user_ids: Sequence[str]) -> None:
        """Removes members (and any pending invitation of theirs). SSOJet refuses
        to remove an organization's last owner: that raises
        :class:`~ssojet.errors.ConflictError` with code ``last_owner``."""
        data = await self._client.request(
            "DELETE",
            m.path("/tenants/{organization_id}/users", organization_id=organization_id),
            json={"user_ids": m.ids(user_ids, "user_ids")},
        )
        m.check_deleted(data, "removing the members")

    async def get_member_roles(self, organization_id: str, user_id: str) -> builtins.list[Role]:
        """The roles a user holds in an organization."""
        data = await self._client.request(
            "GET",
            m.path(
                "/tenants/{organization_id}/users/{user_id}/roles",
                organization_id=organization_id,
                user_id=user_id,
            ),
        )
        return [Role.from_api(r) for r in m.list_of(data, "roles")]

    async def assign_member_roles(self, organization_id: str, user_id: str, role_ids: Sequence[str]) -> None:
        """Sets a member's roles in an organization."""
        data = await self._client.request(
            "POST",
            m.path(
                "/tenants/{organization_id}/users/{user_id}/roles",
                organization_id=organization_id,
                user_id=user_id,
            ),
            json={"role_ids": m.ids(role_ids, "role_ids"), "tenant_id": organization_id},
        )
        m.check_deleted(data, "assigning the roles")

    async def is_admin(self, organization_id: str, user_id: str) -> bool:
        """True when the user is an *active* member with an owner or admin role,
        the rule SSOJet itself applies. Invited (pending) users are not admins.
        Do not use a token's ``tenants`` claim for this: it is a snapshot from
        sign-in and includes pending invitations."""
        m.segment(user_id, "user_id")
        async for member in self.iter_members(organization_id):
            if member.id == user_id:
                if member.status not in m.ACTIVE_MEMBER_STATUSES:
                    return False
                return any(r.name.strip().lower() in m.TENANT_ADMIN_ROLES for r in member.roles)
        return False


# -------------------------------------------------------------------- invitations


class AsyncInvitations(_Resource):
    async def create(
        self,
        organization_id: str,
        *,
        invitee: PersonLike,
        inviter: PersonLike,
        role_ids: Sequence[str],
        expires_in_minutes: Optional[int] = None,
        send_email: bool = True,
    ) -> CreatedInvitation:
        """Invites someone to an organization. SSOJet's invitation email is sent
        by default (the API's own default is not to send it)."""
        if expires_in_minutes is not None and (
            isinstance(expires_in_minutes, bool)
            or not isinstance(expires_in_minutes, int)
            or expires_in_minutes <= 0
        ):
            raise ConfigError("expires_in_minutes must be a positive integer")
        body = m.compact(
            {
                "invitee": _person(invitee, "invitee"),
                "inviter": _person(inviter, "inviter"),
                "role_ids": m.ids(role_ids, "role_ids"),
                "expire_in_minutes": expires_in_minutes,
                "send_invitation_email": send_email,
            }
        )
        data = await self._client.request(
            "POST",
            m.path("/tenants/{organization_id}/invitations", organization_id=organization_id),
            json=body,
        )
        return CreatedInvitation.from_api(m.expect_object(data, "create invitation"))

    async def list(
        self,
        organization_id: str,
        *,
        status: Optional[str] = "pending",
        limit: Optional[int] = None,
        cursor: Optional[str] = None,
    ) -> Page[Invitation]:
        """One page of invitations, newest first. ``limit`` 1-50."""
        data = await self._client.request(
            "GET",
            m.path("/tenants/{organization_id}/invitations", organization_id=organization_id),
            query={"status": status, "limit": m.check_limit(limit, 50), "cursor": cursor},
        )
        items = m.list_of(data, "invitation", "invitations")
        return Page([Invitation.from_api(i) for i in items], m.next_cursor(data))

    def iter(
        self, organization_id: str, *, status: Optional[str] = "pending", limit: Optional[int] = None
    ) -> AsyncIterator[Invitation]:
        async def fetch(cursor: Optional[str]) -> Page[Invitation]:
            return await self.list(organization_id, status=status, limit=limit, cursor=cursor)

        return _paginate(fetch)

    async def resend(self, organization_id: str, invitation_id: str) -> CreatedInvitation:
        """Sends the invitation again with a new link; the old link stops
        working. The expiry is not extended: to renew an expired invitation,
        revoke it and invite again."""
        m.segment(invitation_id, "invitation_id")
        data = await self._client.request(
            "POST",
            m.path("/tenants/{organization_id}/invitations/resend", organization_id=organization_id),
            json={"invitation_id": invitation_id},
        )
        return CreatedInvitation.from_api(m.expect_object(data, "resend invitation"))

    async def revoke(self, organization_id: str, invitation_id: str) -> None:
        m.segment(invitation_id, "invitation_id")
        data = await self._client.request(
            "DELETE",
            m.path("/tenants/{organization_id}/invitations", organization_id=organization_id),
            query={"invitation_id": invitation_id},
        )
        m.check_deleted(data, "revoking the invitation")

    async def accept(
        self, organization_id: str, *, invitation_id: str, invitation_token: str
    ) -> InvitationAcceptance:
        """Accepts an invitation on the invitee's behalf, using the token from
        the invitation link."""
        m.segment(invitation_id, "invitation_id")
        m.segment(invitation_token, "invitation_token")
        data = await self._client.request(
            "POST",
            m.path("/tenants/{organization_id}/invitations/accept", organization_id=organization_id),
            form={"invitation_id": invitation_id, "invitation_token": invitation_token},
            include_client_id=False,
        )
        return InvitationAcceptance.from_api(m.expect_object(data, "accept invitation"))


# -------------------------------------------------------------------------- roles


class AsyncRoles(_Resource):
    async def list(self, *, limit: Optional[int] = None, cursor: Optional[str] = None) -> Page[Role]:
        """One page of roles. ``limit`` 1-50."""
        data = await self._client.request(
            "GET", "/roles", query={"limit": m.check_limit(limit, 50), "cursor": cursor}
        )
        return Page([Role.from_api(r) for r in m.list_of(data, "roles")], m.next_cursor(data))

    def iter(self, *, limit: Optional[int] = None) -> AsyncIterator[Role]:
        async def fetch(cursor: Optional[str]) -> Page[Role]:
            return await self.list(limit=limit, cursor=cursor)

        return _paginate(fetch)

    async def get(self, role_id: str) -> Role:
        data = await self._client.request("GET", m.path("/roles/{role_id}", role_id=role_id))
        return Role.from_api(m.expect_object(data, "get role"))

    async def create(
        self,
        *,
        name: str,
        description: Optional[str] = None,
        is_active: bool = True,
        permission_ids: Optional[Sequence[str]] = None,
    ) -> Role:
        if not isinstance(name, str) or not name.strip():
            raise ConfigError("name is required")
        body = m.compact(
            {
                "name": name.strip(),
                "description": description,
                "is_active": is_active,
                "permission_ids": list(permission_ids) if permission_ids is not None else None,
            }
        )
        data = await self._client.request("POST", "/roles", json=body)
        return Role.from_api(m.expect_object(data, "create role"))

    async def update(
        self,
        role_id: str,
        *,
        name: Optional[str] = None,
        description: Optional[str] = None,
        is_active: Optional[bool] = None,
        permission_ids: Optional[Sequence[str]] = None,
    ) -> Role:
        """Updates the given fields; arguments left as ``None`` are not sent."""
        body = m.compact(
            {
                "name": name,
                "description": description,
                "is_active": is_active,
                "permission_ids": list(permission_ids) if permission_ids is not None else None,
            }
        )
        if not body:
            raise ConfigError("update needs at least one field")
        body["id"] = role_id
        data = await self._client.request("PUT", m.path("/roles/{role_id}", role_id=role_id), json=body)
        return Role.from_api(m.expect_object(data, "update role"))

    async def delete(self, role_id: str) -> None:
        data = await self._client.request("DELETE", m.path("/roles/{role_id}", role_id=role_id))
        m.check_deleted(data, "deleting the role")

    async def set_permissions(self, role_id: str, permission_ids: Sequence[str]) -> Role:
        """Replaces the role's permissions."""
        m.segment(role_id, "role_id")
        data = await self._client.request(
            "PUT",
            "/roles/assignpermission",
            json={"id": role_id, "permission_ids": list(permission_ids)},
        )
        return Role.from_api(m.expect_object(data, "assign role permissions"))


# -------------------------------------------------------------------- permissions


class AsyncPermissions(_Resource):
    async def list(self, *, limit: Optional[int] = None, cursor: Optional[str] = None) -> Page[Permission]:
        """One page of permissions. ``limit`` 1-50."""
        data = await self._client.request(
            "GET", "/permissions", query={"limit": m.check_limit(limit, 50), "cursor": cursor}
        )
        return Page([Permission.from_api(p) for p in m.list_of(data, "permissions")], m.next_cursor(data))

    def iter(self, *, limit: Optional[int] = None) -> AsyncIterator[Permission]:
        async def fetch(cursor: Optional[str]) -> Page[Permission]:
            return await self.list(limit=limit, cursor=cursor)

        return _paginate(fetch)

    async def get(self, permission_id: str) -> Permission:
        data = await self._client.request(
            "GET", m.path("/permissions/{permission_id}", permission_id=permission_id)
        )
        return Permission.from_api(m.expect_object(data, "get permission"))

    async def create(
        self,
        *,
        name: str,
        description: Optional[str] = None,
        is_active: bool = True,
        is_default: Optional[bool] = None,
    ) -> Permission:
        if not isinstance(name, str) or not name.strip():
            raise ConfigError("name is required")
        body = m.compact(
            {
                "name": name.strip(),
                "description": description,
                "is_active": is_active,
                "is_default": is_default,
            }
        )
        data = await self._client.request("POST", "/permissions", json=body)
        return Permission.from_api(m.expect_object(data, "create permission"))

    async def update(
        self,
        permission_id: str,
        *,
        name: Optional[str] = None,
        description: Optional[str] = None,
        is_active: Optional[bool] = None,
    ) -> Permission:
        body = m.compact({"name": name, "description": description, "is_active": is_active})
        if not body:
            raise ConfigError("update needs at least one field")
        data = await self._client.request(
            "PUT", m.path("/permissions/{permission_id}", permission_id=permission_id), json=body
        )
        return Permission.from_api(m.expect_object(data, "update permission"))

    async def delete(self, permission_id: str) -> None:
        data = await self._client.request(
            "DELETE", m.path("/permissions/{permission_id}", permission_id=permission_id)
        )
        m.check_deleted(data, "deleting the permission")


# -------------------------------------------------------------------- directories


class AsyncDirectories(_Resource):
    """SCIM directories of an organization, and what they have provisioned (read-only)."""

    async def list(
        self, organization_id: str, *, limit: Optional[int] = None, cursor: Optional[str] = None
    ) -> Page[Directory]:
        data = await self._client.request(
            "GET",
            m.path("/tenants/{organization_id}/directories", organization_id=organization_id),
            query={"limit": m.check_limit(limit, 100), "cursor": cursor},
        )
        return Page([Directory.from_api(d) for d in m.list_of(data, "directories")], m.next_cursor(data))

    def iter(self, organization_id: str, *, limit: Optional[int] = None) -> AsyncIterator[Directory]:
        async def fetch(cursor: Optional[str]) -> Page[Directory]:
            return await self.list(organization_id, limit=limit, cursor=cursor)

        return _paginate(fetch)

    async def get(self, organization_id: str, directory_id: str) -> Directory:
        data = await self._client.request(
            "GET",
            m.path(
                "/tenants/{organization_id}/directories/{directory_id}",
                organization_id=organization_id,
                directory_id=directory_id,
            ),
        )
        return Directory.from_api(m.expect_object(data, "get directory"))

    async def list_users(
        self,
        organization_id: str,
        directory_id: str,
        *,
        limit: Optional[int] = None,
        cursor: Optional[str] = None,
    ) -> Page[DirectoryUser]:
        data = await self._client.request(
            "GET",
            m.path(
                "/tenants/{organization_id}/directories/{directory_id}/users",
                organization_id=organization_id,
                directory_id=directory_id,
            ),
            query={"limit": m.check_limit(limit, 100), "cursor": cursor},
        )
        return Page([DirectoryUser.from_api(u) for u in m.list_of(data, "users")], m.next_cursor(data))

    def iter_users(
        self, organization_id: str, directory_id: str, *, limit: Optional[int] = None
    ) -> AsyncIterator[DirectoryUser]:
        async def fetch(cursor: Optional[str]) -> Page[DirectoryUser]:
            return await self.list_users(organization_id, directory_id, limit=limit, cursor=cursor)

        return _paginate(fetch)

    async def get_user(self, organization_id: str, directory_id: str, user_id: str) -> DirectoryUser:
        data = await self._client.request(
            "GET",
            m.path(
                "/tenants/{organization_id}/directories/{directory_id}/users/{user_id}",
                organization_id=organization_id,
                directory_id=directory_id,
                user_id=user_id,
            ),
        )
        return DirectoryUser.from_api(m.expect_object(data, "get directory user"))

    async def list_groups(
        self,
        organization_id: str,
        directory_id: str,
        *,
        limit: Optional[int] = None,
        cursor: Optional[str] = None,
    ) -> Page[DirectoryGroup]:
        data = await self._client.request(
            "GET",
            m.path(
                "/tenants/{organization_id}/directories/{directory_id}/groups",
                organization_id=organization_id,
                directory_id=directory_id,
            ),
            query={"limit": m.check_limit(limit, 100), "cursor": cursor},
        )
        return Page([DirectoryGroup.from_api(g) for g in m.list_of(data, "groups")], m.next_cursor(data))

    def iter_groups(
        self, organization_id: str, directory_id: str, *, limit: Optional[int] = None
    ) -> AsyncIterator[DirectoryGroup]:
        async def fetch(cursor: Optional[str]) -> Page[DirectoryGroup]:
            return await self.list_groups(organization_id, directory_id, limit=limit, cursor=cursor)

        return _paginate(fetch)

    async def get_group(self, organization_id: str, directory_id: str, group_id: str) -> DirectoryGroup:
        data = await self._client.request(
            "GET",
            m.path(
                "/tenants/{organization_id}/directories/{directory_id}/groups/{group_id}",
                organization_id=organization_id,
                directory_id=directory_id,
                group_id=group_id,
            ),
        )
        return DirectoryGroup.from_api(m.expect_object(data, "get directory group"))


# ------------------------------------------------------------------- admin portal


class AsyncAdminPortal(_Resource):
    """Sessions for the IT-admin portal, where an organization's administrator
    sets up SSO and SCIM themselves."""

    async def create_session(self, organization_id: str, *, duration: str = "1h") -> AdminPortalSession:
        """A new portal session. ``duration`` such as ``"30m"``, ``"1h"``, ``"7d"``."""
        data = await self._client.request(
            "POST",
            m.path("/tenants/{organization_id}/admin-session", organization_id=organization_id),
            json={"duration": m.check_duration(duration)},
        )
        return AdminPortalSession.from_api(m.expect_object(data, "create admin-portal session"))

    async def get_session(self, organization_id: str) -> AdminPortalSession:
        data = await self._client.request(
            "GET",
            m.path("/tenants/{organization_id}/admin-session", organization_id=organization_id),
        )
        return AdminPortalSession.from_api(m.expect_object(data, "get admin-portal session"))

    async def revoke_session(self, organization_id: str) -> None:
        data = await self._client.request(
            "DELETE",
            m.path("/tenants/{organization_id}/admin-session", organization_id=organization_id),
        )
        m.check_deleted(data, "revoking the admin-portal session")

    async def generate_link(self, organization_id: str) -> AdminPortalSession:
        """A one-hour portal link for the organization's administrator."""
        data = await self._client.request(
            "GET",
            m.path("/tenants/{organization_id}/portal/generate_link", organization_id=organization_id),
        )
        return AdminPortalSession.from_api(m.expect_object(data, "generate admin-portal link"))


# ----------------------------------------------------------------------- webhooks


class AsyncWebhooks(_Resource):
    """Webhook endpoints of the environment. Verify deliveries with
    :func:`ssojet.verify_webhook` and the endpoint's ``secret``."""

    async def list(self) -> builtins.list[Webhook]:
        data = await self._client.request("GET", "/project/webhooks")
        return [Webhook.from_api(w) for w in m.list_of(data, "webhooks")]

    async def create(self, *, url: str, events: Sequence[str]) -> Webhook:
        """Creates an endpoint. SSOJet generates its signing secret, returned in
        ``secret``: store it as you would any other credential."""
        if not isinstance(url, str) or not url.startswith("https://"):
            raise ConfigError("url must be an https URL")
        data = await self._client.request(
            "POST", "/project/webhooks", json={"url": url, "events": m.ids(events, "events")}
        )
        return Webhook.from_api(m.expect_object(data, "create webhook"))

    async def update(
        self, webhook_id: str, *, url: str, events: Sequence[str], status: Optional[str] = None
    ) -> Webhook:
        """Replaces the endpoint's URL and events. ``status`` is ``"enabled"`` or ``"disabled"``."""
        if not isinstance(url, str) or not url.startswith("https://"):
            raise ConfigError("url must be an https URL")
        body = m.compact({"url": url, "events": m.ids(events, "events"), "status": status})
        data = await self._client.request(
            "PUT", m.path("/project/webhooks/{webhook_id}", webhook_id=webhook_id), json=body
        )
        return Webhook.from_api(m.expect_object(data, "update webhook"))

    async def delete(self, webhook_id: str) -> None:
        data = await self._client.request(
            "DELETE", m.path("/project/webhooks/{webhook_id}", webhook_id=webhook_id)
        )
        m.check_deleted(data, "deleting the webhook")

    async def test(self, webhook_id: str, *, event: Optional[str] = None) -> WebhookTestResult:
        """Sends one signed sample event (default: the endpoint's first event)."""
        data = await self._client.request(
            "POST",
            m.path("/project/webhooks/{webhook_id}/test", webhook_id=webhook_id),
            json=m.compact({"event": event}),
        )
        return WebhookTestResult.from_api(m.expect_object(data, "test webhook"))


# ------------------------------------------------------------------------- events


class AsyncEvents(_Resource):
    """Customer-facing events (the audit log). Event logging must be enabled
    for the environment, or SSOJet answers 404."""

    async def list(
        self,
        *,
        events: Optional[Union[str, Sequence[str]]] = None,
        organization_id: Optional[str] = None,
        user_id: Optional[str] = None,
        status: Optional[str] = None,
        email: Optional[str] = None,
        search: Optional[str] = None,
        session_id: Optional[str] = None,
        since: Optional[Union[datetime, str]] = None,
        until: Optional[Union[datetime, str]] = None,
        limit: Optional[int] = None,
        cursor: Optional[str] = None,
    ) -> Page[Event]:
        """One page of events, newest first. ``limit`` 1-100 (default 25).
        ``events`` filters by name, e.g. ``["authentication.sso_succeeded"]``;
        ``since``/``until`` are timezone-aware datetimes or RFC 3339 strings."""
        names = [events] if isinstance(events, str) else (list(events) if events else None)
        data = await self._client.request(
            "GET",
            "/events",
            query={
                "event": names,
                "tenant_id": organization_id,
                "user_id": user_id,
                "status": status,
                "email": email,
                "search": search,
                "session_id": session_id,
                "from": since,
                "to": until,
                "limit": m.check_limit(limit, 100),
                "cursor": cursor,
            },
        )
        return Page([Event.from_api(e) for e in m.list_of(data, "events")], m.next_cursor(data))

    def iter(
        self,
        *,
        events: Optional[Union[str, Sequence[str]]] = None,
        organization_id: Optional[str] = None,
        user_id: Optional[str] = None,
        status: Optional[str] = None,
        since: Optional[Union[datetime, str]] = None,
        until: Optional[Union[datetime, str]] = None,
        limit: Optional[int] = None,
    ) -> AsyncIterator[Event]:
        async def fetch(cursor: Optional[str]) -> Page[Event]:
            return await self.list(
                events=events,
                organization_id=organization_id,
                user_id=user_id,
                status=status,
                since=since,
                until=until,
                limit=limit,
                cursor=cursor,
            )

        return _paginate(fetch)

    async def get(self, event_id: str) -> Event:
        data = await self._client.request("GET", m.path("/events/{event_id}", event_id=event_id))
        return Event.from_api(m.expect_object(data, "get event"))
