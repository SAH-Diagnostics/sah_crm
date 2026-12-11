import os
import sys
import time
import unittest

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from sah_crm.auth import microsoft_flow as flow

TENANT = "11111111-2222-3333-4444-555555555555"
OTHER_TENANT = "99999999-8888-7777-6666-555555555555"
CLIENT = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
OID = "0f0f0f0f-0000-0000-0000-000000000001"
USERID = f"{TENANT}:{OID}"

SIGNING_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ROGUE_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)

SETTINGS = flow.Settings(
	tenant_id=TENANT,
	client_id=CLIENT,
	allowed_domains=frozenset({"sahdiagnostics.com"}),
	require_mfa=True,
)


def claims(**overrides):
	now = int(time.time())
	base = {
		"iss": f"https://login.microsoftonline.com/{TENANT}/v2.0",
		"aud": CLIENT,
		"tid": TENANT,
		"oid": OID,
		"sub": "pairwise-subject",
		"iat": now,
		"exp": now + 3600,
		"email": "Jane.Doe@SAHDiagnostics.com",
		"xms_edov": True,
		"acct": 0,
		"amr": ["pwd", "mfa"],
	}
	base.update(overrides)
	return {k: v for k, v in base.items() if v is not ...}


def token(payload=None, key=SIGNING_KEY, algorithm="RS256"):
	return jwt.encode(payload if payload is not None else claims(), key, algorithm=algorithm)


class FakeDirectory:
	def __init__(self, users=None, links=None):
		self.users = {name.lower(): dict(attrs, name=name) for name, attrs in (users or {}).items()}
		self.links = {userid: list(names) for userid, names in (links or {}).items()}
		self.linked = []
		self.link_attempts = []

	def users_linked_to(self, userid):
		return list(self.links.get(userid, []))

	def get_user(self, name):
		user = self.users.get(name.lower())
		if user is None:
			return None
		return flow.UserRecord(
			name=user["name"],
			enabled=user.get("enabled", True),
			microsoft_userid=user.get("microsoft_userid"),
		)

	def link(self, user, userid):
		self.link_attempts.append((user, userid))
		current = self.users[user.lower()].get("microsoft_userid")
		if current and current != userid:
			return False
		self.users[user.lower()]["microsoft_userid"] = userid
		self.links.setdefault(userid, []).append(user)
		self.linked.append((user, userid))
		return True


class Harness:
	def __init__(self, directory=None, id_token=None, exchange_error=False, states=None):
		self.directory = directory or FakeDirectory({"jane.doe@sahdiagnostics.com": {}})
		self.id_token = id_token if id_token is not None else token()
		self.exchange_error = exchange_error
		self.states = dict(states if states is not None else {"good-state": "/app/leave-application"})
		self.consumed = []
		self.exchanged = []

	def consume_state(self, state):
		self.consumed.append(state)
		return self.states.pop(state, None)

	def exchange_code(self, code):
		self.exchanged.append(code)
		if self.exchange_error:
			raise flow.TokenExchangeError("boom")
		return self.id_token

	def signing_key(self, _token):
		return SIGNING_KEY.public_key()

	def ports(self):
		return flow.Ports(
			consume_state=self.consume_state,
			exchange_code=self.exchange_code,
			signing_key=self.signing_key,
			directory=self.directory,
		)

	def run(self, settings=SETTINGS, **params):
		params.setdefault("state", "good-state")
		if "error" not in params:
			params.setdefault("code", "auth-code")
		return flow.sign_in(params, settings, self.ports())


class SignInHappyPath(unittest.TestCase):
	def test_first_sign_in_links_the_existing_user_and_returns_them(self):
		h = Harness()
		outcome = h.run()
		self.assertEqual(
			outcome, flow.Outcome(user="jane.doe@sahdiagnostics.com", redirect_to="/app/leave-application")
		)
		self.assertEqual(h.directory.linked, [("jane.doe@sahdiagnostics.com", USERID)])

	def test_empty_stored_redirect_means_frappe_default_landing_page(self):
		h = Harness(states={"good-state": ""})
		self.assertIsNone(h.run().redirect_to)

	def test_linked_identity_signs_in_the_linked_user_even_when_email_claim_changed(self):
		directory = FakeDirectory(
			{"jane.doe@sahdiagnostics.com": {"microsoft_userid": USERID}, "boss@sahdiagnostics.com": {}},
			links={USERID: ["jane.doe@sahdiagnostics.com"]},
		)
		h = Harness(directory=directory, id_token=token(claims(email="boss@sahdiagnostics.com")))
		self.assertEqual(h.run().user, "jane.doe@sahdiagnostics.com")
		self.assertEqual(directory.linked, [])

	def test_linked_identity_does_not_need_an_email_claim(self):
		directory = FakeDirectory(
			{"jane.doe@sahdiagnostics.com": {"microsoft_userid": USERID}},
			links={USERID: ["jane.doe@sahdiagnostics.com"]},
		)
		h = Harness(directory=directory, id_token=token(claims(email=..., xms_edov=...)))
		self.assertEqual(h.run().user, "jane.doe@sahdiagnostics.com")

	def test_guest_claim_absent_is_treated_as_member(self):
		h = Harness(id_token=token(claims(acct=...)))
		self.assertEqual(h.run().user, "jane.doe@sahdiagnostics.com")

	def test_mfa_not_required_accepts_a_password_only_token(self):
		settings = flow.Settings(TENANT, CLIENT, frozenset({"sahdiagnostics.com"}), require_mfa=False)
		h = Harness(id_token=token(claims(amr=["pwd"])))
		self.assertEqual(h.run(settings=settings).user, "jane.doe@sahdiagnostics.com")


class SignInState(unittest.TestCase):
	def test_state_is_consumed_exactly_once_on_success(self):
		h = Harness()
		h.run()
		self.assertEqual(h.consumed, ["good-state"])

	def test_unknown_state_is_refused_before_the_code_is_exchanged(self):
		h = Harness()
		outcome = h.run(state="forged")
		self.assertEqual((outcome.failure, outcome.reason), (flow.EXPIRED, "unknown_state"))
		self.assertEqual(h.exchanged, [])

	def test_missing_state_is_refused(self):
		h = Harness()
		self.assertEqual(h.run(state=None).failure, flow.EXPIRED)
		self.assertEqual(h.consumed, [""])

	def test_replayed_state_is_refused(self):
		h = Harness()
		self.assertIsNotNone(h.run().user)
		self.assertEqual(h.run().failure, flow.EXPIRED)
		self.assertEqual(h.exchanged, ["auth-code"])

	def test_cancelled_sign_in_consumes_the_state(self):
		h = Harness()
		outcome = h.run(error="access_denied")
		self.assertEqual((outcome.failure, outcome.user), (flow.CANCELLED, None))
		self.assertEqual(h.states, {})
		self.assertEqual(h.exchanged, [])


class SignInProviderFailures(unittest.TestCase):
	def test_other_provider_error_is_a_failure(self):
		h = Harness()
		outcome = h.run(error="server_error")
		self.assertEqual((outcome.failure, outcome.reason), (flow.FAILED, "provider_error"))

	def test_missing_code_is_a_failure(self):
		h = Harness()
		outcome = h.run(code="")
		self.assertEqual((outcome.failure, outcome.reason), (flow.FAILED, "missing_code"))
		self.assertEqual(h.exchanged, [])

	def test_failed_code_exchange_is_a_failure(self):
		h = Harness(exchange_error=True)
		outcome = h.run()
		self.assertEqual(
			(outcome.failure, outcome.reason, outcome.user), (flow.FAILED, "token_exchange", None)
		)

	def test_unconfigured_site_fails_after_consuming_state(self):
		h = Harness()
		outcome = h.run(settings=None)
		self.assertEqual((outcome.failure, outcome.reason), (flow.FAILED, "not_configured"))
		self.assertEqual(h.states, {})
		self.assertEqual(h.exchanged, [])


class TokenVerification(unittest.TestCase):
	def assertRefused(self, id_token, reason, directory=None, settings=SETTINGS):
		h = Harness(directory=directory, id_token=id_token)
		outcome = h.run(settings=settings)
		self.assertEqual((outcome.failure, outcome.reason, outcome.user), (flow.NOT_ALLOWED, reason, None))
		self.assertEqual(h.directory.linked, [])

	def test_token_signed_by_another_key_is_refused(self):
		self.assertRefused(token(key=ROGUE_KEY), "invalid_token")

	def test_symmetric_token_is_refused(self):
		self.assertRefused(
			token(key="client-secret-as-hmac-key-0123456789", algorithm="HS256"), "invalid_token"
		)

	def test_unsigned_token_is_refused(self):
		self.assertRefused(jwt.encode(claims(), None, algorithm="none"), "invalid_token")

	def test_garbage_token_is_refused(self):
		self.assertRefused("not-a-jwt", "invalid_token")

	def test_expired_token_is_refused(self):
		now = int(time.time())
		self.assertRefused(token(claims(iat=now - 7200, exp=now - 3600)), "invalid_token")

	def test_token_for_another_client_is_refused(self):
		self.assertRefused(token(claims(aud="00000000-0000-0000-0000-000000000000")), "invalid_token")

	def test_token_from_another_issuer_is_refused(self):
		self.assertRefused(
			token(claims(iss=f"https://login.microsoftonline.com/{OTHER_TENANT}/v2.0")), "invalid_token"
		)

	def test_token_from_right_issuer_naming_another_tenant_is_refused(self):
		self.assertRefused(token(claims(tid=OTHER_TENANT)), "wrong_tenant")

	def test_token_without_object_id_is_refused(self):
		self.assertRefused(token(claims(oid=...)), "invalid_token")

	def test_token_without_tenant_is_refused(self):
		self.assertRefused(token(claims(tid=...)), "invalid_token")

	def test_guest_account_is_refused(self):
		self.assertRefused(token(claims(acct=1)), "guest_account")

	def test_password_only_token_is_refused_when_mfa_is_required(self):
		self.assertRefused(token(claims(amr=["pwd"])), "no_mfa")

	def test_missing_amr_is_refused_when_mfa_is_required(self):
		self.assertRefused(token(claims(amr=...)), "no_mfa")

	def test_amr_as_a_string_is_not_read_as_a_list(self):
		self.assertRefused(token(claims(amr="mfa")), "no_mfa")


class FirstLinkRules(unittest.TestCase):
	def assertRefused(self, reason, id_token=None, directory=None):
		h = Harness(directory=directory, id_token=id_token)
		outcome = h.run()
		self.assertEqual((outcome.failure, outcome.reason, outcome.user), (flow.NOT_ALLOWED, reason, None))
		return h

	def test_unknown_email_is_refused_and_nothing_is_linked(self):
		h = self.assertRefused("no_user", directory=FakeDirectory({"someone.else@sahdiagnostics.com": {}}))
		self.assertEqual(h.directory.linked, [])

	def test_disabled_user_is_refused(self):
		self.assertRefused(
			"user_disabled", directory=FakeDirectory({"jane.doe@sahdiagnostics.com": {"enabled": False}})
		)

	def test_administrator_is_never_matched(self):
		directory = FakeDirectory({"Administrator": {}})
		self.assertRefused("domain_not_allowed", token(claims(email="administrator")), directory)

	def test_reserved_user_name_on_an_allowed_domain_is_refused(self):
		directory = FakeDirectory()
		directory.get_user = lambda _name: flow.UserRecord("Guest", True, None)
		self.assertRefused("reserved_user", token(claims(email="guest@sahdiagnostics.com")), directory)

	def test_email_outside_allowed_domains_is_refused(self):
		self.assertRefused("domain_not_allowed", token(claims(email="jane.doe@gmail.com")))

	def test_lookalike_subdomain_is_refused(self):
		self.assertRefused("domain_not_allowed", token(claims(email="jane.doe@evil.sahdiagnostics.com")))

	def test_email_without_local_part_is_refused(self):
		self.assertRefused("domain_not_allowed", token(claims(email="@sahdiagnostics.com")))

	def test_missing_email_is_refused(self):
		self.assertRefused("no_email", token(claims(email=...)))

	def test_unverified_email_domain_is_refused(self):
		self.assertRefused("email_domain_unverified", token(claims(xms_edov=False)))

	def test_missing_email_domain_verification_is_refused(self):
		self.assertRefused("email_domain_unverified", token(claims(xms_edov=...)))

	def test_string_true_email_domain_verification_is_accepted(self):
		h = Harness(id_token=token(claims(xms_edov="true")))
		self.assertEqual(h.run().user, "jane.doe@sahdiagnostics.com")

	def test_user_already_linked_to_another_identity_is_refused(self):
		directory = FakeDirectory(
			{"jane.doe@sahdiagnostics.com": {"microsoft_userid": f"{TENANT}:someone-else"}}
		)
		h = self.assertRefused("linked_to_other_identity", directory=directory)
		self.assertEqual(h.directory.link_attempts, [])

	def test_link_lost_to_a_concurrent_sign_in_is_refused(self):
		directory = FakeDirectory({"jane.doe@sahdiagnostics.com": {}})
		directory.link = lambda _user, _userid: False
		self.assertRefused("linked_to_other_identity", directory=directory)

	def test_identity_linked_to_two_users_is_refused(self):
		directory = FakeDirectory(
			{"a@sahdiagnostics.com": {}, "b@sahdiagnostics.com": {}},
			links={USERID: ["a@sahdiagnostics.com", "b@sahdiagnostics.com"]},
		)
		self.assertRefused("linked_to_several_users", directory=directory)

	def test_linked_user_who_was_disabled_is_refused(self):
		directory = FakeDirectory(
			{"jane.doe@sahdiagnostics.com": {"enabled": False, "microsoft_userid": USERID}},
			links={USERID: ["jane.doe@sahdiagnostics.com"]},
		)
		self.assertRefused("user_disabled", directory=directory)

	def test_link_to_a_deleted_user_is_refused(self):
		directory = FakeDirectory({}, links={USERID: ["gone@sahdiagnostics.com"]})
		self.assertRefused("no_user", directory=directory)


class SettingsFromConfig(unittest.TestCase):
	def test_complete_config_is_normalised(self):
		settings = flow.settings_from_config(
			{
				"tenant_id": TENANT.upper(),
				"client_id": f" {CLIENT} ",
				"allowed_domains": ["SAHDiagnostics.com", " "],
			}
		)
		self.assertEqual(settings, flow.Settings(TENANT, CLIENT, frozenset({"sahdiagnostics.com"}), True))

	def test_comma_separated_domains_are_accepted(self):
		settings = flow.settings_from_config(
			{
				"tenant_id": TENANT,
				"client_id": CLIENT,
				"allowed_domains": "a.com, b.com",
				"require_mfa": False,
			}
		)
		self.assertEqual(
			(settings.allowed_domains, settings.require_mfa), (frozenset({"a.com", "b.com"}), False)
		)

	def test_mfa_is_required_unless_switched_off(self):
		settings = flow.settings_from_config(
			{"tenant_id": TENANT, "client_id": CLIENT, "allowed_domains": ["a.com"]}
		)
		self.assertTrue(settings.require_mfa)

	def test_incomplete_config_is_unconfigured(self):
		for config in (
			None,
			"not-a-mapping",
			{},
			{"tenant_id": TENANT, "client_id": CLIENT},
			{"tenant_id": TENANT, "allowed_domains": ["a.com"]},
			{"client_id": CLIENT, "allowed_domains": ["a.com"]},
		):
			with self.subTest(config=config):
				self.assertIsNone(flow.settings_from_config(config))

	def test_endpoints_are_built_from_the_tenant(self):
		self.assertEqual(SETTINGS.issuer, f"https://login.microsoftonline.com/{TENANT}/v2.0")
		self.assertEqual(SETTINGS.token_url, f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/token")
		self.assertEqual(SETTINGS.keys_url, f"https://login.microsoftonline.com/{TENANT}/discovery/v2.0/keys")


if __name__ == "__main__":
	unittest.main()
