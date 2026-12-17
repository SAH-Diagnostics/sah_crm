import frappe
import jwt
import requests
from frappe import _
from frappe.rate_limiter import rate_limit
from frappe.utils.oauth import consume_oauth_state, get_oauth_keys, get_redirect_uri, redirect_post_login

from sah_crm.auth import microsoft_flow as flow

SITE_CONFIG_KEY = "sah_microsoft_login"
SOCIAL_LOGIN_KEY = "Social Login Key"
HTTP_TIMEOUT_SECONDS = 10

PAGES = {
	flow.EXPIRED: ("Sign-in expired", "Your sign-in link has expired. Please try again.", 401),
	flow.CANCELLED: ("Sign-in cancelled", "Microsoft sign-in was cancelled.", 401),
	flow.FAILED: ("Sign-in failed", "Microsoft sign-in failed. Please try again.", 401),
	flow.NOT_ALLOWED: (
		"Sign-in not allowed",
		"This Microsoft account can't sign in to the ERP. Contact your administrator.",
		403,
	),
}

_key_clients: dict[str, jwt.PyJWKClient] = {}


@frappe.whitelist(allow_guest=True, methods=["GET"])
@rate_limit(limit=20, seconds=60)
def callback(code: str | None = None, state: str | None = None, error: str | None = None) -> None:
	settings = load_settings()
	outcome = flow.sign_in({"code": code, "state": state, "error": error}, settings, build_ports(settings))

	if outcome.failure:
		_logger().warning({"event": "microsoft_sign_in_refused", "reason": outcome.reason})
		respond_with_failure(outcome.failure)
		return

	try:
		frappe.local.login_manager.login_as(outcome.user)
	except frappe.AuthenticationError:
		frappe.db.rollback()
		frappe.clear_messages()
		_logger().warning({"event": "microsoft_sign_in_refused", "reason": "login_rejected"})
		respond_with_failure(flow.NOT_ALLOWED)
		return

	# A GET request is not committed by Frappe, so the link and the new session would be lost.
	frappe.db.commit()  # nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit
	redirect_post_login(
		desk_user=frappe.local.response.get("message") == "Logged In",
		redirect_to=outcome.redirect_to,
		provider=flow.PROVIDER,
	)


def load_settings() -> flow.Settings | None:
	if not frappe.db.get_value(SOCIAL_LOGIN_KEY, flow.PROVIDER, "enable_social_login"):
		return None
	return flow.settings_from_config(frappe.conf.get(SITE_CONFIG_KEY))


def build_ports(settings: flow.Settings | None) -> flow.Ports:
	return flow.Ports(
		consume_state=consume_oauth_state,
		exchange_code=lambda code: exchange_code(settings, code),
		signing_key=lambda id_token: signing_key(settings, id_token),
		directory=FrappeDirectory(),
	)


def exchange_code(settings: flow.Settings, code: str) -> str:
	client_secret = get_oauth_keys(flow.PROVIDER).get("client_secret")
	if not client_secret:
		raise _exchange_failed("no_client_secret")
	try:
		response = requests.post(
			settings.token_url,
			data={
				"client_id": settings.client_id,
				"client_secret": client_secret,
				"code": code,
				"redirect_uri": get_redirect_uri(flow.PROVIDER),
				"grant_type": "authorization_code",
			},
			timeout=HTTP_TIMEOUT_SECONDS,
		)
	except requests.RequestException as e:
		raise _exchange_failed(type(e).__name__)
	if response.status_code != 200:
		raise _exchange_failed(f"http_{response.status_code}")
	try:
		payload = response.json()
	except ValueError:
		raise _exchange_failed("not_json")
	id_token = payload.get("id_token") if isinstance(payload, dict) else None
	if not isinstance(id_token, str) or not id_token:
		raise _exchange_failed("no_id_token")
	return id_token


def signing_key(settings: flow.Settings, id_token: str):
	client = _key_clients.get(settings.keys_url)
	if client is None:
		client = jwt.PyJWKClient(settings.keys_url, cache_keys=True, timeout=HTTP_TIMEOUT_SECONDS)
		_key_clients[settings.keys_url] = client
	return client.get_signing_key_from_jwt(id_token).key


class FrappeDirectory:
	def users_linked_to(self, userid: str) -> list[str]:
		return frappe.get_all(
			"User Social Login",
			filters={"parenttype": "User", "provider": flow.PROVIDER, "userid": userid},
			pluck="parent",
		)

	def get_user(self, name: str) -> flow.UserRecord | None:
		row = frappe.db.get_value("User", name, ["name", "enabled"], as_dict=True)
		if not row:
			return None
		return flow.UserRecord(
			name=row.name,
			enabled=bool(row.enabled),
			microsoft_userid=self._linked_userid(row.name),
		)

	def link(self, user: str, userid: str) -> bool:
		frappe.db.sql("select name from `tabUser` where name = %s for update", (user,))
		current = self._linked_userid(user, for_update=True)
		if current:
			return current == userid
		row = frappe.get_doc("User", user).append(
			"social_logins", {"provider": flow.PROVIDER, "userid": userid}
		)
		row.db_insert()
		frappe.clear_document_cache("User", user)
		_logger().info({"event": "microsoft_sign_in_linked", "user": user})
		return True

	def _linked_userid(self, user: str, for_update: bool = False) -> str | None:
		return frappe.db.get_value(
			"User Social Login",
			{"parenttype": "User", "parent": user, "provider": flow.PROVIDER},
			"userid",
			for_update=for_update,
		)


def respond_with_failure(failure: str) -> None:
	title, message, status = PAGES[failure]
	frappe.respond_as_web_page(
		_(title),
		_(message),
		http_status_code=status,
		indicator_color="red",
		primary_action="/login",
		primary_label=_("Back to login"),
	)


def _exchange_failed(detail: str) -> flow.TokenExchangeError:
	_logger().warning({"event": "microsoft_token_exchange_failed", "detail": detail})
	return flow.TokenExchangeError(detail)


def _logger():
	return frappe.logger("sah_crm.microsoft_login")
