from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Protocol

import jwt

PROVIDER = "microsoft"
AUTHORITY = "https://login.microsoftonline.com"
SIGNING_ALGORITHMS = ["RS256"]
CLOCK_LEEWAY_SECONDS = 60
REQUIRED_CLAIMS = ["exp", "iat", "iss", "aud", "tid", "oid"]
RESERVED_USERS = frozenset({"administrator", "guest"})

EXPIRED = "expired"
CANCELLED = "cancelled"
FAILED = "failed"
NOT_ALLOWED = "not_allowed"


@dataclass(frozen=True)
class Settings:
	tenant_id: str
	client_id: str
	allowed_domains: frozenset[str]
	require_mfa: bool

	@property
	def issuer(self) -> str:
		return f"{AUTHORITY}/{self.tenant_id}/v2.0"

	@property
	def token_url(self) -> str:
		return f"{AUTHORITY}/{self.tenant_id}/oauth2/v2.0/token"

	@property
	def keys_url(self) -> str:
		return f"{AUTHORITY}/{self.tenant_id}/discovery/v2.0/keys"


@dataclass(frozen=True)
class UserRecord:
	name: str
	enabled: bool
	microsoft_userid: str | None


@dataclass(frozen=True)
class Outcome:
	user: str | None = None
	redirect_to: str | None = None
	failure: str | None = None
	reason: str = ""


class TokenExchangeError(Exception):
	pass


class Refused(Exception):
	pass


class Directory(Protocol):
	def users_linked_to(self, userid: str) -> list[str]: ...

	def get_user(self, name: str) -> UserRecord | None: ...

	def link(self, user: str, userid: str) -> bool: ...


@dataclass(frozen=True)
class Ports:
	consume_state: Callable[[str], str | None]
	exchange_code: Callable[[str], str]
	signing_key: Callable[[str], Any]
	directory: Directory


def settings_from_config(config: Mapping[str, Any] | None) -> Settings | None:
	if not isinstance(config, Mapping):
		return None
	tenant_id = str(config.get("tenant_id") or "").strip().lower()
	client_id = str(config.get("client_id") or "").strip().lower()
	domains = config.get("allowed_domains") or []
	if isinstance(domains, str):
		domains = domains.split(",")
	allowed = frozenset(str(d).strip().lower() for d in domains if str(d).strip())
	if not tenant_id or not client_id or not allowed:
		return None
	return Settings(
		tenant_id=tenant_id,
		client_id=client_id,
		allowed_domains=allowed,
		require_mfa=bool(config.get("require_mfa", True)),
	)


def sign_in(params: Mapping[str, Any], settings: Settings | None, ports: Ports) -> Outcome:
	redirect_to = ports.consume_state(str(params.get("state") or ""))
	if redirect_to is None:
		return Outcome(failure=EXPIRED, reason="unknown_state")
	if settings is None:
		return Outcome(failure=FAILED, reason="not_configured")

	error = params.get("error")
	if error:
		if error == "access_denied":
			return Outcome(failure=CANCELLED, reason="access_denied")
		return Outcome(failure=FAILED, reason="provider_error")

	code = params.get("code")
	if not code:
		return Outcome(failure=FAILED, reason="missing_code")

	try:
		id_token = ports.exchange_code(str(code))
	except TokenExchangeError:
		return Outcome(failure=FAILED, reason="token_exchange")

	try:
		claims = verify_id_token(id_token, settings, ports.signing_key)
		user = resolve_user(claims, settings, ports.directory)
	except Refused as refused:
		return Outcome(failure=NOT_ALLOWED, reason=str(refused))

	return Outcome(user=user, redirect_to=redirect_to or None)


def verify_id_token(id_token: str, settings: Settings, signing_key: Callable[[str], Any]) -> dict:
	try:
		key = signing_key(id_token)
		claims = jwt.decode(
			id_token,
			key,
			algorithms=SIGNING_ALGORITHMS,
			audience=settings.client_id,
			issuer=settings.issuer,
			leeway=CLOCK_LEEWAY_SECONDS,
			options={"require": REQUIRED_CLAIMS},
		)
	except jwt.PyJWTError:
		raise Refused("invalid_token")

	if str(claims.get("tid", "")).lower() != settings.tenant_id:
		raise Refused("wrong_tenant")
	if "acct" in claims and str(claims["acct"]) != "0":
		raise Refused("guest_account")
	amr = claims.get("amr")
	if settings.require_mfa and not (isinstance(amr, list) and "mfa" in amr):
		raise Refused("no_mfa")
	return claims


def resolve_user(claims: Mapping[str, Any], settings: Settings, directory: Directory) -> str:
	userid = f"{str(claims['tid']).lower()}:{str(claims['oid']).lower()}"

	linked = sorted(set(directory.users_linked_to(userid)))
	if len(linked) > 1:
		raise Refused("linked_to_several_users")
	if linked:
		return _usable(directory.get_user(linked[0])).name

	email = claims.get("email")
	if not isinstance(email, str):
		raise Refused("no_email")
	email = email.strip().lower()
	local, _, domain = email.rpartition("@")
	if not local or domain not in settings.allowed_domains:
		raise Refused("domain_not_allowed")
	if not _is_true(claims.get("xms_edov")):
		raise Refused("email_domain_unverified")

	record = _usable(directory.get_user(email))
	if record.microsoft_userid and record.microsoft_userid != userid:
		raise Refused("linked_to_other_identity")
	if not directory.link(record.name, userid):
		raise Refused("linked_to_other_identity")
	return record.name


def _usable(record: UserRecord | None) -> UserRecord:
	if record is None:
		raise Refused("no_user")
	if record.name.lower() in RESERVED_USERS:
		raise Refused("reserved_user")
	if not record.enabled:
		raise Refused("user_disabled")
	return record


def _is_true(value: Any) -> bool:
	return value is True or str(value).strip().lower() in ("true", "1")
