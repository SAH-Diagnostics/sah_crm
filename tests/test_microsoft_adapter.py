import importlib
import os
import sys
import time
import types
import unittest
from unittest import mock

import jwt
import requests
from cryptography.hazmat.primitives.asymmetric import rsa

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

TENANT = "11111111-2222-3333-4444-555555555555"
CLIENT = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
OID = "0f0f0f0f-0000-0000-0000-000000000001"
USER = "jane.doe@sahdiagnostics.com"
SECRET = "client-secret-value"
REDIRECT_URI = "https://erp.example.test/api/method/sah_crm.auth.microsoft.callback"
SIGNING_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


class Row(dict):
	__getattr__ = dict.get


class FakeChild:
	def __init__(self, store, parent, values):
		self.store = store
		self.parent = parent
		self.values = values

	def db_insert(self):
		self.store.social_logins.append(dict(self.values, parent=self.parent, parenttype="User"))


class FakeUserDoc:
	def __init__(self, store, name):
		self.store = store
		self.name = name

	def append(self, table, values):
		assert table == "social_logins"
		return FakeChild(self.store, self.name, values)

	def save(self, *args, **kwargs):
		raise AssertionError("User.save must never run during Microsoft sign-in")


class FakeDB:
	def __init__(self, store):
		self.store = store

	def get_value(self, doctype, name, fields, as_dict=False, for_update=False):
		if doctype == "Social Login Key":
			assert name == "microsoft" and fields == "enable_social_login"
			return self.store.key_enabled
		if doctype == "User":
			user = self.store.users.get(name.lower())
			return Row(name=user["name"], enabled=user["enabled"]) if user else None
		assert doctype == "User Social Login" and fields == "userid"
		self.store.link_reads.append(for_update)
		for row in self.store.social_logins:
			if all(row.get(k) == v for k, v in name.items()):
				return row["userid"]
		return None

	def sql(self, query, values):
		self.store.calls.append(("sql", query, values))

	def commit(self):
		self.store.calls.append(("commit",))

	def rollback(self):
		self.store.calls.append(("rollback",))


class AuthenticationError(Exception):
	pass


class FakeLoginManager:
	def __init__(self, store):
		self.store = store

	def login_as(self, user):
		if self.store.login_error:
			raise self.store.login_error
		self.store.calls.append(("login_as", user))
		self.store.response["message"] = "Logged In" if self.store.desk_user else "No App"

	def login(self):
		raise AssertionError("password login path must not run")

	def authenticate(self, *args, **kwargs):
		raise AssertionError("password authentication must not run")


class Store:
	def __init__(self):
		self.key_enabled = 1
		self.conf = {
			"sah_microsoft_login": {
				"tenant_id": TENANT,
				"client_id": CLIENT,
				"allowed_domains": ["sahdiagnostics.com"],
				"require_mfa": True,
			}
		}
		self.users = {USER: {"name": USER, "enabled": 1}}
		self.social_logins = [{"parent": USER, "parenttype": "User", "provider": "frappe", "userid": "x"}]
		self.states = {"good-state": "/app/leave-application"}
		self.secret = SECRET
		self.desk_user = True
		self.login_error = None
		self.link_reads = []
		self.calls = []
		self.pages = []
		self.logs = []
		self.response = {}


STORE = Store()


def _whitelist(allow_guest=False, xss_safe=False, methods=None):
	def decorate(fn):
		fn.whitelisted = {"allow_guest": allow_guest, "methods": methods}
		return fn

	return decorate


def _rate_limit(key=None, limit=5, seconds=86400, methods="ALL", ip_based=True):
	def decorate(fn):
		fn.rate_limited = {"limit": limit, "seconds": seconds, "ip_based": ip_based}
		return fn

	return decorate


class _Logger:
	def warning(self, payload):
		STORE.logs.append(("warning", payload))

	def info(self, payload):
		STORE.logs.append(("info", payload))


def _consume_state(state):
	STORE.calls.append(("consume_state", state))
	return STORE.states.pop(state, None)


def _forbidden(name):
	def call(*args, **kwargs):
		raise AssertionError(f"{name} must not be used")

	return call


def _install_fake_frappe():
	frappe = types.ModuleType("frappe")
	frappe._ = lambda text: text
	frappe.whitelist = _whitelist
	frappe.db = types.SimpleNamespace(
		get_value=lambda *a, **k: FakeDB(STORE).get_value(*a, **k),
		sql=lambda *a, **k: FakeDB(STORE).sql(*a, **k),
		commit=lambda: FakeDB(STORE).commit(),
		rollback=lambda: FakeDB(STORE).rollback(),
	)
	frappe.AuthenticationError = AuthenticationError
	frappe.clear_messages = lambda: STORE.calls.append(("clear_messages",))
	frappe.get_all = lambda doctype, filters, pluck: [
		row[pluck]
		for row in STORE.social_logins
		if doctype == "User Social Login" and all(row.get(k) == v for k, v in filters.items())
	]
	frappe.get_doc = lambda doctype, name: FakeUserDoc(STORE, name)
	frappe.clear_document_cache = lambda doctype, name: STORE.calls.append(("clear_cache", doctype, name))
	frappe.logger = lambda module: _Logger()
	frappe.respond_as_web_page = lambda title, html, **kwargs: STORE.pages.append(
		dict(kwargs, title=title, html=html)
	)

	class _Local:
		@property
		def login_manager(self):
			return FakeLoginManager(STORE)

		@property
		def response(self):
			return STORE.response

	frappe.local = _Local()

	class _Conf:
		def get(self, key):
			return STORE.conf.get(key)

	frappe.conf = _Conf()

	rate_limiter = types.ModuleType("frappe.rate_limiter")
	rate_limiter.rate_limit = _rate_limit

	utils = types.ModuleType("frappe.utils")
	oauth = types.ModuleType("frappe.utils.oauth")
	oauth.consume_oauth_state = _consume_state
	oauth.get_oauth_keys = lambda provider: {"client_id": CLIENT, "client_secret": STORE.secret}
	oauth.get_redirect_uri = lambda provider: REDIRECT_URI
	oauth.redirect_post_login = lambda **kwargs: STORE.calls.append(("redirect", kwargs))
	oauth.login_oauth_user = _forbidden("login_oauth_user")
	oauth.update_oauth_user = _forbidden("update_oauth_user")
	oauth.get_info_via_oauth = _forbidden("get_info_via_oauth")
	utils.oauth = oauth
	frappe.utils = utils
	frappe.rate_limiter = rate_limiter

	modules = {
		"frappe": frappe,
		"frappe.rate_limiter": rate_limiter,
		"frappe.utils": utils,
		"frappe.utils.oauth": oauth,
	}
	saved = {name: sys.modules.get(name) for name in modules}
	sys.modules.update(modules)
	return saved


_saved_modules = {}
microsoft = None


def setUpModule():
	global microsoft
	_saved_modules.update(_install_fake_frappe())
	sys.modules.pop("sah_crm.auth.microsoft", None)
	microsoft = importlib.import_module("sah_crm.auth.microsoft")


def tearDownModule():
	for name, module in _saved_modules.items():
		if module is None:
			sys.modules.pop(name, None)
		else:
			sys.modules[name] = module
	sys.modules.pop("sah_crm.auth.microsoft", None)


def id_token(**overrides):
	now = int(time.time())
	claims = {
		"iss": f"https://login.microsoftonline.com/{TENANT}/v2.0",
		"aud": CLIENT,
		"tid": TENANT,
		"oid": OID,
		"iat": now,
		"exp": now + 3600,
		"email": "Jane.Doe@sahdiagnostics.com",
		"name": "Jane Doe",
		"xms_edov": True,
		"amr": ["pwd", "mfa"],
	}
	claims.update(overrides)
	return jwt.encode(claims, SIGNING_KEY, algorithm="RS256")


def token_response(status=200, payload=None, body=None):
	response = mock.Mock(status_code=status)
	if body is not None:
		response.json.side_effect = ValueError("not json")
		response.text = body
	else:
		response.json.return_value = payload if payload is not None else {"id_token": id_token()}
	return response


class AdapterTestCase(unittest.TestCase):
	def setUp(self):
		global STORE
		STORE.__init__()
		microsoft._key_clients.clear()
		key_patch = mock.patch.object(
			microsoft, "signing_key", lambda settings, token: SIGNING_KEY.public_key()
		)
		key_patch.start()
		self.addCleanup(key_patch.stop)
		self.post = mock.patch.object(microsoft.requests, "post", return_value=token_response()).start()
		self.addCleanup(mock.patch.stopall)

	def call(self, **params):
		params.setdefault("state", "good-state")
		if "error" not in params:
			params.setdefault("code", "auth-code")
		microsoft.callback(**params)

	def call_names(self):
		return [call[0] for call in STORE.calls]


class CallbackSuccess(AdapterTestCase):
	def test_signs_in_the_matched_user_commits_and_redirects(self):
		self.call()
		self.assertEqual(
			self.call_names(), ["consume_state", "sql", "clear_cache", "login_as", "commit", "redirect"]
		)
		self.assertIn(("login_as", USER), STORE.calls)
		self.assertEqual(
			STORE.calls[-1],
			(
				"redirect",
				{"desk_user": True, "redirect_to": "/app/leave-application", "provider": "microsoft"},
			),
		)
		self.assertEqual(STORE.pages, [])

	def test_first_sign_in_stores_the_link_without_saving_the_user(self):
		self.call()
		self.assertIn(
			{"parent": USER, "parenttype": "User", "provider": "microsoft", "userid": f"{TENANT}:{OID}"},
			STORE.social_logins,
		)
		self.assertIn(("info", {"event": "microsoft_sign_in_linked", "user": USER}), STORE.logs)

	def test_link_is_rechecked_with_a_locking_read_inside_the_lock(self):
		self.call()
		self.assertEqual(STORE.link_reads, [False, True])

	def test_row_lock_is_taken_before_the_link_is_checked(self):
		self.call()
		sql = next(call for call in STORE.calls if call[0] == "sql")
		self.assertEqual(sql[1:], ("select name from `tabUser` where name = %s for update", (USER,)))

	def test_website_user_is_redirected_as_a_website_user(self):
		STORE.desk_user = False
		self.call()
		self.assertFalse(STORE.calls[-1][1]["desk_user"])

	def test_second_sign_in_reuses_the_link(self):
		self.call()
		STORE.states["second-state"] = ""
		STORE.calls.clear()
		self.call(state="second-state")
		self.assertEqual(self.call_names(), ["consume_state", "login_as", "commit", "redirect"])
		self.assertEqual(len([r for r in STORE.social_logins if r["provider"] == "microsoft"]), 1)

	def test_code_is_redeemed_at_the_fixed_tenant_token_endpoint(self):
		self.call()
		self.post.assert_called_once_with(
			f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/token",
			data={
				"client_id": CLIENT,
				"client_secret": SECRET,
				"code": "auth-code",
				"redirect_uri": REDIRECT_URI,
				"grant_type": "authorization_code",
			},
			timeout=10,
		)


class CallbackFailures(AdapterTestCase):
	def assertFailurePage(self, title, message, status):
		self.assertEqual(len(STORE.pages), 1)
		page = STORE.pages[0]
		self.assertEqual((page["title"], page["html"], page["http_status_code"]), (title, message, status))
		self.assertEqual((page["primary_action"], page["indicator_color"]), ("/login", "red"))
		self.assertNotIn("login_as", self.call_names())
		self.assertNotIn("commit", self.call_names())
		self.assertNotIn("redirect", self.call_names())

	def test_cancelled_sign_in_shows_the_cancelled_page(self):
		self.call(error="access_denied")
		self.assertFailurePage("Sign-in cancelled", "Microsoft sign-in was cancelled.", 401)
		self.assertEqual(STORE.states, {})
		self.post.assert_not_called()

	def test_provider_error_shows_the_failed_page(self):
		self.call(error="server_error")
		self.assertFailurePage("Sign-in failed", "Microsoft sign-in failed. Please try again.", 401)

	def test_unknown_state_shows_the_expired_page(self):
		self.call(state="forged")
		self.assertFailurePage("Sign-in expired", "Your sign-in link has expired. Please try again.", 401)
		self.post.assert_not_called()

	def test_unknown_account_and_unauthorised_account_get_the_same_page(self):
		self.post.return_value = token_response(
			payload={"id_token": id_token(email="nobody@sahdiagnostics.com")}
		)
		self.call()
		unknown = STORE.pages[0]
		STORE.__init__()
		self.post.return_value = token_response(payload={"id_token": id_token(acct=1)})
		self.call()
		guest = STORE.pages[0]
		self.assertEqual(unknown, guest)
		self.assertFailurePage(
			"Sign-in not allowed",
			"This Microsoft account can't sign in to the ERP. Contact your administrator.",
			403,
		)

	def test_refusal_page_and_log_carry_no_claim_values(self):
		self.post.return_value = token_response(
			payload={"id_token": id_token(email="nobody@sahdiagnostics.com")}
		)
		self.call()
		self.assertNotIn("nobody", repr(STORE.pages))
		self.assertEqual(
			STORE.logs, [("warning", {"event": "microsoft_sign_in_refused", "reason": "no_user"})]
		)

	def test_disabled_social_login_key_fails_without_redeeming_the_code(self):
		STORE.key_enabled = 0
		self.call()
		self.assertFailurePage("Sign-in failed", "Microsoft sign-in failed. Please try again.", 401)
		self.assertEqual(STORE.states, {})
		self.post.assert_not_called()

	def test_login_refused_by_frappe_rolls_back_and_shows_the_not_allowed_page(self):
		STORE.login_error = AuthenticationError("Access not allowed from this IP Address: 203.0.113.9")
		self.call()
		self.assertFailurePage(
			"Sign-in not allowed",
			"This Microsoft account can't sign in to the ERP. Contact your administrator.",
			403,
		)
		self.assertEqual(self.call_names()[-2:], ["rollback", "clear_messages"])
		self.assertNotIn("203.0.113.9", repr(STORE.pages) + repr(STORE.logs))
		self.assertIn(
			("warning", {"event": "microsoft_sign_in_refused", "reason": "login_rejected"}), STORE.logs
		)

	def test_other_login_errors_are_left_to_frappe(self):
		STORE.login_error = RuntimeError("boom")
		with self.assertRaises(RuntimeError):
			self.call()
		self.assertNotIn("commit", self.call_names())

	def test_missing_site_config_fails_without_redeeming_the_code(self):
		STORE.conf = {}
		self.call()
		self.assertFailurePage("Sign-in failed", "Microsoft sign-in failed. Please try again.", 401)
		self.post.assert_not_called()


class TokenExchange(AdapterTestCase):
	def assertExchangeFails(self, detail):
		self.call()
		self.assertEqual(STORE.pages[0]["title"], "Sign-in failed")
		self.assertIn(("warning", {"event": "microsoft_token_exchange_failed", "detail": detail}), STORE.logs)

	def test_rejected_code_fails_and_logs_only_the_status(self):
		self.post.return_value = token_response(
			status=400, body='{"error":"invalid_grant","trace":"SECRET-BODY"}'
		)
		self.assertExchangeFails("http_400")
		self.assertNotIn("SECRET-BODY", repr(STORE.logs))

	def test_network_error_fails_and_logs_only_its_type(self):
		self.post.side_effect = requests.ConnectTimeout("connect timeout to host with details")
		self.assertExchangeFails("ConnectTimeout")
		self.assertNotIn("details", repr(STORE.logs))

	def test_non_json_reply_fails(self):
		self.post.return_value = token_response(body="<html>")
		self.assertExchangeFails("not_json")

	def test_reply_that_is_not_an_object_fails(self):
		self.post.return_value = token_response(payload=["id_token"])
		self.assertExchangeFails("no_id_token")

	def test_reply_without_id_token_fails(self):
		self.post.return_value = token_response(payload={"access_token": "x"})
		self.assertExchangeFails("no_id_token")

	def test_missing_client_secret_fails_without_a_request(self):
		STORE.secret = None
		self.assertExchangeFails("no_client_secret")
		self.post.assert_not_called()


class SigningKeys(unittest.TestCase):
	def setUp(self):
		microsoft._key_clients.clear()

	def test_key_client_is_built_once_per_tenant_and_reused(self):
		settings = microsoft.flow.Settings(TENANT, CLIENT, frozenset({"sahdiagnostics.com"}), True)
		with mock.patch.object(microsoft.jwt, "PyJWKClient") as client_class:
			client_class.return_value.get_signing_key_from_jwt.return_value = mock.Mock(key="public-key")
			self.assertEqual(microsoft.signing_key(settings, "t1"), "public-key")
			self.assertEqual(microsoft.signing_key(settings, "t2"), "public-key")
		client_class.assert_called_once_with(
			f"https://login.microsoftonline.com/{TENANT}/discovery/v2.0/keys", cache_keys=True, timeout=10
		)


class EndpointRegistration(unittest.TestCase):
	def test_callback_is_a_rate_limited_guest_get_endpoint(self):
		self.assertEqual(microsoft.callback.whitelisted, {"allow_guest": True, "methods": ["GET"]})
		self.assertEqual(microsoft.callback.rate_limited, {"limit": 20, "seconds": 60, "ip_based": True})


if __name__ == "__main__":
	unittest.main()
