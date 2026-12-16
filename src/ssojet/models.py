"""Typed results returned by the Management API client.

Every model keeps the full response object in ``raw`` (excluded from
``repr``) so fields this SDK does not model yet remain reachable. Fields that
hold secrets (webhook signing secrets, invitation links, admin-portal tokens)
are excluded from ``repr`` too, so they do not end up in logs by accident.
"""

from __future__ import annotations

from collections.abc import Awaitable, Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any, Callable, Generic, Optional, TypeVar

__all__ = [
    "AdminPortalSession",
    "CreatedInvitation",
    "Directory",
    "DirectoryGroup",
    "DirectoryUser",
    "Event",
    "Invitation",
    "InvitationAcceptance",
    "Member",
    "Organization",
    "OrganizationMembership",
    "Page",
    "Permission",
    "Person",
    "Role",
    "RoleRef",
    "User",
    "UserOrganization",
    "Webhook",
    "WebhookTestResult",
]

T = TypeVar("T")
Json = Mapping[str, Any]


# --------------------------------------------------------------------- helpers


def _str(data: Json, *keys: str) -> str:
    for key in keys:
        value = data.get(key)
        if isinstance(value, str) and value:
            return value
    return ""


def _opt(data: Json, *keys: str) -> Optional[str]:
    return _str(data, *keys) or None


def _bool(data: Json, key: str, default: bool = False) -> bool:
    value = data.get(key)
    return value if isinstance(value, bool) else default


def _int(data: Json, key: str) -> Optional[int]:
    value = data.get(key)
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _strs(value: Any) -> list[str]:
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def _objs(value: Any) -> list[Json]:
    return [v for v in value if isinstance(v, Mapping)] if isinstance(value, list) else []


def _obj(value: Any) -> dict[str, Any]:
    return dict(value) if isinstance(value, Mapping) else {}


# ------------------------------------------------------------------ pagination


@dataclass(frozen=True)
class Page(Generic[T]):
    """One page of a cursor-paginated list."""

    data: list[T]
    next_cursor: Optional[str] = None
    """Pass as ``cursor`` to fetch the next page; ``None`` on the last page."""

    def __iter__(self) -> Iterator[T]:
        return iter(self.data)

    def __len__(self) -> int:
        return len(self.data)

    @property
    def has_more(self) -> bool:
        return bool(self.next_cursor)


PageFetcher = Callable[[Optional[str]], "Page[T]"]
AsyncPageFetcher = Callable[[Optional[str]], Awaitable["Page[T]"]]


# ------------------------------------------------------------------- the models


@dataclass(frozen=True)
class RoleRef:
    """A role as it appears inside a membership or invitation."""

    id: str
    name: str
    permissions: list[str] = field(default_factory=list)

    @classmethod
    def from_api(cls, data: Json) -> RoleRef:
        perms = data.get("permissions")
        return cls(
            id=_str(data, "role_id", "id"),
            name=_str(data, "role_name", "name"),
            permissions=_strs(perms) if isinstance(perms, list) else [],
        )


@dataclass(frozen=True)
class Person:
    """An invitee or inviter."""

    email: str
    first_name: Optional[str] = None
    last_name: Optional[str] = None

    def to_api(self) -> dict[str, Any]:
        out: dict[str, Any] = {"email": self.email.strip()}
        if self.first_name is not None:
            out["first_name"] = self.first_name
        if self.last_name is not None:
            out["last_name"] = self.last_name
        return out


@dataclass(frozen=True)
class UserOrganization:
    """A user's membership as embedded in a user profile."""

    organization_id: str
    name: Optional[str]
    status: Optional[str]
    roles: list[RoleRef]

    @classmethod
    def from_api(cls, data: Json) -> UserOrganization:
        return cls(
            organization_id=_str(data, "tenant_id", "id"),
            name=_opt(data, "tenant_name", "name"),
            status=_opt(data, "status"),
            roles=[RoleRef.from_api(r) for r in _objs(data.get("roles"))],
        )


@dataclass(frozen=True)
class User:
    id: str
    email: Optional[str]
    first_name: Optional[str]
    last_name: Optional[str]
    phone: Optional[str]
    avatar_url: Optional[str]
    is_active: bool
    source: Optional[str]
    user_metadata: dict[str, Any]
    organizations: list[UserOrganization]
    created_at: Optional[str]
    modified_at: Optional[str]
    last_login_at: Optional[str]
    raw: Json = field(repr=False, compare=False)

    @classmethod
    def from_api(cls, data: Json) -> User:
        return cls(
            id=_str(data, "id", "user_id"),
            email=_opt(data, "email"),
            first_name=_opt(data, "first_name"),
            last_name=_opt(data, "last_name"),
            phone=_opt(data, "phone"),
            avatar_url=_opt(data, "avatar_url"),
            is_active=_bool(data, "is_active", True),
            source=_opt(data, "source"),
            user_metadata=_obj(data.get("user_metadata")),
            organizations=[UserOrganization.from_api(t) for t in _objs(data.get("tenants"))],
            created_at=_opt(data, "created_at"),
            modified_at=_opt(data, "modified_at"),
            last_login_at=_opt(data, "last_login_at"),
            raw=data,
        )


@dataclass(frozen=True)
class Organization:
    """An organization. SSOJet's API and dashboard call these *tenants*."""

    id: str
    name: str
    display_name: Optional[str]
    domains: list[str]
    external_id: Optional[str]
    metadata: dict[str, Any]
    directory_ids: list[str]
    rules: dict[str, Any]
    raw: Json = field(repr=False, compare=False)

    @classmethod
    def from_api(cls, data: Json) -> Organization:
        return cls(
            id=_str(data, "id"),
            name=_str(data, "name"),
            display_name=_opt(data, "display_name"),
            domains=_strs(data.get("domains")),
            external_id=_opt(data, "external_id"),
            metadata=_obj(data.get("metadata")),
            directory_ids=_strs(data.get("directories_ids")),
            rules=_obj(data.get("rules")),
            raw=data,
        )


@dataclass(frozen=True)
class OrganizationMembership:
    """An organization a user belongs to, with the user's roles in it."""

    id: str
    name: str
    domains: list[str]
    external_id: Optional[str]
    is_active: bool
    roles: list[RoleRef]
    raw: Json = field(repr=False, compare=False)

    @classmethod
    def from_api(cls, data: Json) -> OrganizationMembership:
        return cls(
            id=_str(data, "id", "tenant_id"),
            name=_str(data, "name", "tenant_name"),
            domains=_strs(data.get("domains")),
            external_id=_opt(data, "external_id"),
            is_active=_bool(data, "is_active", True),
            roles=[RoleRef.from_api(r) for r in _objs(data.get("roles"))],
            raw=data,
        )


@dataclass(frozen=True)
class Member:
    """A member of an organization, with the member's roles in it."""

    id: str
    """The user ID (the ``sub`` of the user's tokens)."""
    email: Optional[str]
    first_name: Optional[str]
    last_name: Optional[str]
    status: str
    """``active``, or ``pending`` for an invited user."""
    roles: list[RoleRef]
    last_login_at: Optional[str]
    created_at: Optional[str]
    raw: Json = field(repr=False, compare=False)

    @classmethod
    def from_api(cls, data: Json, organization_id: str) -> Member:
        membership: Json = next(
            (t for t in _objs(data.get("tenants")) if _str(t, "tenant_id") == organization_id), {}
        )
        return cls(
            id=_str(data, "id", "user_id"),
            email=_opt(data, "email"),
            first_name=_opt(data, "first_name"),
            last_name=_opt(data, "last_name"),
            status=_str(membership, "status") or _str(data, "status") or "active",
            roles=[RoleRef.from_api(r) for r in _objs(membership.get("roles"))],
            last_login_at=_opt(data, "last_login_at"),
            created_at=_opt(data, "created_at"),
            raw=data,
        )


@dataclass(frozen=True)
class Role:
    id: str
    name: str
    description: Optional[str]
    is_active: bool
    permission_ids: list[str]
    created_at: Optional[str]
    modified_at: Optional[str]
    raw: Json = field(repr=False, compare=False)

    @classmethod
    def from_api(cls, data: Json) -> Role:
        return cls(
            id=_str(data, "id", "role_id"),
            name=_str(data, "name", "role_name"),
            description=_opt(data, "description"),
            is_active=_bool(data, "is_active", True),
            permission_ids=_strs(data.get("permission_ids")),
            created_at=_opt(data, "created_at"),
            modified_at=_opt(data, "modified_at"),
            raw=data,
        )


@dataclass(frozen=True)
class Permission:
    id: str
    name: str
    description: Optional[str]
    is_active: bool
    created_at: Optional[str]
    modified_at: Optional[str]
    raw: Json = field(repr=False, compare=False)

    @classmethod
    def from_api(cls, data: Json) -> Permission:
        return cls(
            id=_str(data, "id"),
            name=_str(data, "name"),
            description=_opt(data, "description"),
            is_active=_bool(data, "is_active", True),
            created_at=_opt(data, "created_at"),
            modified_at=_opt(data, "modified_at"),
            raw=data,
        )


@dataclass(frozen=True)
class Invitation:
    """A pending invitation, as listed."""

    id: str
    email: str
    status: str
    roles: list[RoleRef]
    created_at: Optional[str]
    modified_at: Optional[str]
    raw: Json = field(repr=False, compare=False)

    @classmethod
    def from_api(cls, data: Json) -> Invitation:
        return cls(
            id=_str(data, "id"),
            email=_str(data, "email"),
            status=_str(data, "status"),
            roles=[RoleRef.from_api(r) for r in _objs(data.get("roles"))],
            created_at=_opt(data, "created_at"),
            modified_at=_opt(data, "modified_at"),
            raw=data,
        )


@dataclass(frozen=True)
class CreatedInvitation:
    """An invitation just created or re-sent."""

    id: str
    organization_id: str
    email: str
    role_ids: list[str]
    expires_at: Optional[str]
    email_sent: bool
    invitation_url: str = field(repr=False)
    """The accept link, including its secret. Anyone holding it can join the
    organization: do not log it or send it to anyone but the invitee."""
    raw: Json = field(repr=False, compare=False)

    @classmethod
    def from_api(cls, data: Json) -> CreatedInvitation:
        invitee = _obj(data.get("invitee"))
        return cls(
            id=_str(data, "invitation_id", "id"),
            organization_id=_str(data, "tenant_id"),
            email=_str(invitee, "email"),
            role_ids=_strs(data.get("role_ids")),
            expires_at=_opt(data, "expires_at"),
            email_sent=data.get("send_invitation_email") is True,
            invitation_url=_str(data, "invitation_url"),
            raw=data,
        )


@dataclass(frozen=True)
class InvitationAcceptance:
    accepted: bool
    invitation_id: str
    organization_id: str
    organization_name: Optional[str]
    email: Optional[str]
    member_name: Optional[str]
    status: Optional[str]
    login_url: Optional[str]
    raw: Json = field(repr=False, compare=False)

    @classmethod
    def from_api(cls, data: Json) -> InvitationAcceptance:
        return cls(
            accepted=data.get("accepted") is True,
            invitation_id=_str(data, "invitation_id"),
            organization_id=_str(data, "tenant_id"),
            organization_name=_opt(data, "tenant_name"),
            email=_opt(data, "email"),
            member_name=_opt(data, "member_name"),
            status=_opt(data, "status"),
            login_url=_opt(data, "login_url"),
            raw=data,
        )


@dataclass(frozen=True)
class Directory:
    """A SCIM directory. ``raw`` also holds its SCIM bearer tokens, so it is
    never shown in ``repr``."""

    id: str
    organization_id: str
    name: Optional[str]
    description: Optional[str]
    provider: Optional[str]
    status: Optional[str]
    scim_base_url: Optional[str]
    last_sync_time: Optional[str]
    created_at: Optional[str]
    updated_at: Optional[str]
    raw: Json = field(repr=False, compare=False)

    @classmethod
    def from_api(cls, data: Json) -> Directory:
        return cls(
            id=_str(data, "id"),
            organization_id=_str(data, "tenant_id"),
            name=_opt(data, "name"),
            description=_opt(data, "description"),
            provider=_opt(data, "provider"),
            status=_opt(data, "status"),
            scim_base_url=_opt(data, "scim_base_url"),
            last_sync_time=_opt(data, "last_sync_time"),
            created_at=_opt(data, "created_at"),
            updated_at=_opt(data, "updated_at"),
            raw=data,
        )


@dataclass(frozen=True)
class DirectoryUser:
    """A user provisioned through SCIM (SCIM 2.0 core attribute names in ``raw``)."""

    id: str
    directory_id: str
    user_name: Optional[str]
    display_name: Optional[str]
    external_id: Optional[str]
    active: bool
    emails: list[str]
    primary_email: Optional[str]
    given_name: Optional[str]
    family_name: Optional[str]
    raw: Json = field(repr=False, compare=False)

    @classmethod
    def from_api(cls, data: Json) -> DirectoryUser:
        emails = _objs(data.get("emails"))
        primary = next((e for e in emails if e.get("primary") is True), emails[0] if emails else {})
        name = _obj(data.get("name"))
        return cls(
            id=_str(data, "id"),
            directory_id=_str(data, "directory_id"),
            user_name=_opt(data, "userName"),
            display_name=_opt(data, "displayName"),
            external_id=_opt(data, "externalId"),
            active=_bool(data, "active", True),
            emails=[_str(e, "value") for e in emails if _str(e, "value")],
            primary_email=_opt(primary, "value"),
            given_name=_opt(name, "givenName"),
            family_name=_opt(name, "familyName"),
            raw=data,
        )


@dataclass(frozen=True)
class DirectoryGroup:
    id: str
    directory_id: str
    display_name: Optional[str]
    external_id: Optional[str]
    member_ids: list[str]
    raw: Json = field(repr=False, compare=False)

    @classmethod
    def from_api(cls, data: Json) -> DirectoryGroup:
        return cls(
            id=_str(data, "id"),
            directory_id=_str(data, "directory_id"),
            display_name=_opt(data, "displayName"),
            external_id=_opt(data, "externalId"),
            member_ids=[_str(m, "value") for m in _objs(data.get("members")) if _str(m, "value")],
            raw=data,
        )


@dataclass(frozen=True)
class AdminPortalSession:
    """An IT-admin portal session for one organization. Send ``url`` only to
    that organization's administrator."""

    token: str = field(repr=False)
    url: str = field(repr=False)
    expires_at: Optional[str] = None
    raw: Json = field(default_factory=dict, repr=False, compare=False)

    @classmethod
    def from_api(cls, data: Json) -> AdminPortalSession:
        return cls(
            token=_str(data, "admin_session_token"),
            url=_str(data, "admin_sso_portal_url"),
            expires_at=_opt(data, "expiry_time"),
            raw=data,
        )


@dataclass(frozen=True)
class Webhook:
    id: str
    url: str
    events: list[str]
    status: Optional[str]
    is_active: bool
    secret: str = field(repr=False)
    """The signing secret for :func:`ssojet.verify_webhook`. Store it as a secret."""
    created_at: Optional[str] = None
    updated_at: Optional[str] = None
    raw: Json = field(default_factory=dict, repr=False, compare=False)

    @classmethod
    def from_api(cls, data: Json) -> Webhook:
        return cls(
            id=_str(data, "id"),
            url=_str(data, "url"),
            events=_strs(data.get("events")),
            status=_opt(data, "status"),
            is_active=_bool(data, "is_active", True),
            secret=_str(data, "secret"),
            created_at=_opt(data, "created_at"),
            updated_at=_opt(data, "updated_at"),
            raw=data,
        )


@dataclass(frozen=True)
class WebhookTestResult:
    """The outcome of one test delivery. ``success`` means the endpoint answered 2xx."""

    success: bool
    event: str
    event_id: str
    status_code: Optional[int]
    status: Optional[str]
    response_body: Optional[str]
    duration_ms: Optional[int]
    error: Optional[str]
    raw: Json = field(repr=False, compare=False)

    @classmethod
    def from_api(cls, data: Json) -> WebhookTestResult:
        return cls(
            success=data.get("success") is True,
            event=_str(data, "event"),
            event_id=_str(data, "event_id"),
            status_code=_int(data, "status_code"),
            status=_opt(data, "status"),
            response_body=_opt(data, "response_body"),
            duration_ms=_int(data, "duration_ms"),
            error=_opt(data, "error"),
            raw=data,
        )


@dataclass(frozen=True)
class Event:
    """A customer-facing event (audit log entry)."""

    id: str
    name: str
    summary: Optional[str]
    session_id: Optional[str]
    data: dict[str, Any]
    context: dict[str, Any]
    created_at: Optional[str]
    raw: Json = field(repr=False, compare=False)

    @classmethod
    def from_api(cls, data: Json) -> Event:
        return cls(
            id=_str(data, "id"),
            name=_str(data, "name"),
            summary=_opt(data, "summary"),
            session_id=_opt(data, "session_id"),
            data=_obj(data.get("data")),
            context=_obj(data.get("context")),
            created_at=_opt(data, "created_at"),
            raw=data,
        )
