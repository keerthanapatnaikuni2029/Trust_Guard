import json
import tempfile
import unittest
from pathlib import Path
from werkzeug.security import check_password_hash
from app import create_app
from database import db, find_user, token_hash

PASSWORD = "test-password-123"  # Test fixture only; not an application credential.
class TrustGuardTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.app = create_app({"TESTING": True, "SECRET_KEY": "test-only-key",
                               "DATABASE": str(Path(self.temp.name) / "test.db")})
        self.admin = self.app.test_client()
        self.admin.get("/")
        self.assertEqual(self.post(self.admin, "/setup", username="localadmin",
                                   password=PASSWORD).status_code, 302)
        self.user = self.app.test_client()
        self.user.get("/")
        self.register(self.user, "learner")
        self.login(self.user, "learner")
        
    def tearDown(self):
        self.temp.cleanup()

    def post(self, client, url, **fields):
        client.get("/?page=sessions")
        with client.session_transaction() as cookie:
            fields["csrf"] = cookie["csrf"]
        return client.post(url, data=fields)

    def register(self, client, username, **kw):
        return self.post(client, "/register", username=username, password=PASSWORD, **kw)

    def login(self, client, username, password=PASSWORD):
        return self.post(client, "/login", username=username, password=password)

    def check(self, client, resource):
        return self.post(client, "/access", resource=resource)

    def context(self, client, device="Compliant", network="Campus", risk=15):
        return self.post(client, "/context", device=device, network=network, risk=risk)

    def learner_id(self):
        with self.app.app_context():
            return find_user("learner")["id"]

    def researcher(self):
        self.post(self.admin, "/assign-role", user_id=self.learner_id(), role="Researcher")
        self.login(self.user, "learner")

    def test_all_pages_render(self):
        for client in (self.admin, self.user):
            for page in ("overview", "access", "resources", "policies", "sessions",
                         "logs", "accounts", "guide"):
                self.assertEqual(client.get("/?page=" + page).status_code, 200)

    def test_password_is_hashed_and_salted(self):
        with self.app.app_context():
            a = find_user("localadmin")["password_hash"]
            b = find_user("learner")["password_hash"]
            self.assertNotEqual(a, PASSWORD)
            self.assertNotEqual(a, b)
            self.assertTrue(check_password_hash(a, PASSWORD))
            self.assertTrue(check_password_hash(b, PASSWORD))

    def test_registration_cannot_assign_admin(self):
        self.register(self.user, "intruder_fixture", role="Admin")
        with self.app.app_context():
            self.assertEqual(find_user("intruder_fixture")["role"], "Student")

    def test_duplicate_registration(self):
        response = self.register(self.user, "learner")
        self.assertEqual(response.status_code, 302)
        with self.app.app_context():
            self.assertEqual(db().execute("SELECT COUNT(*) FROM users WHERE username='learner'").fetchone()[0], 1)

    def test_short_password_rejected(self):
        self.post(self.user, "/register", username="shortpass", password="weak")
        with self.app.app_context():
            self.assertIsNone(find_user("shortpass"))

    def test_setup_only_once(self):
        self.assertEqual(self.post(self.user, "/setup", username="extraadmin", password=PASSWORD).status_code, 403)

    def test_wrong_password_denied(self):
        visitor = self.app.test_client()
        self.login(visitor, "learner", "incorrect-password")
        self.assertEqual(self.check(visitor, "course").status_code, 403)

    def test_guest_denied(self):
        self.assertEqual(self.check(self.app.test_client(), "course").status_code, 403)

    def test_student_course_permitted(self):
        response = self.check(self.user, "course")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Fictional course notes", response.data)

    def test_role_denial(self):
        response = self.check(self.user, "admin")
        self.assertEqual(response.status_code, 403)
        self.assertNotIn(b"Fictional administration configuration", response.data)

    def test_step_up_then_permit(self):
        self.researcher()
        self.assertIn(b"Step-up required", self.check(self.user, "research").data)
        self.post(self.user, "/verify")
        response = self.check(self.user, "research")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Fictional research dataset TG-101", response.data)

    def test_context_change_blocks_access(self):
        self.researcher()
        self.post(self.user, "/verify")
        self.assertEqual(self.check(self.user, "research").status_code, 200)
        self.context(self.user, device="Unknown")
        response = self.check(self.user, "research")
        self.assertEqual(response.status_code, 403)
        self.assertNotIn(b"Fictional research dataset TG-101", response.data)

    def test_context_update_clears_step_up(self):
        self.researcher()
        self.post(self.user, "/verify")
        self.context(self.user, risk=55)
        self.assertIn(b"Step-up required", self.check(self.user, "research").data)

    def test_high_risk_denied(self):
        self.context(self.user, network="Public Wi-Fi", risk=70)
        self.assertEqual(self.check(self.user, "course").status_code, 403)

    def test_revoke_session(self):
        self.post(self.user, "/revoke")
        self.assertEqual(self.check(self.user, "course").status_code, 403)

    def test_expired_session(self):
        with self.user.session_transaction() as cookie:
            digest = token_hash(cookie["token"])
        with self.app.app_context():
            with db():
                db().execute("UPDATE sessions SET expires=0 WHERE token_hash=?", (digest,))
        self.assertEqual(self.check(self.user, "course").status_code, 403)

    def test_logout_invalidates_old_cookie(self):
        old_cookie = self.user.get_cookie("session").value
        self.post(self.user, "/logout")
        attacker = self.app.test_client()
        attacker.set_cookie("session", old_cookie)
        self.assertEqual(self.check(attacker, "course").status_code, 403)

    def test_login_rotates_token(self):
        with self.user.session_transaction() as cookie:
            old = cookie["token"]
        self.login(self.user, "learner")
        with self.user.session_transaction() as cookie:
            self.assertNotEqual(old, cookie["token"])
        with self.app.app_context():
            self.assertEqual(db().execute("SELECT active FROM sessions WHERE token_hash=?",
                                          (token_hash(old),)).fetchone()["active"], 0)

    def test_non_admin_cannot_assign_roles(self):
        self.assertEqual(self.post(self.user, "/assign-role", user_id=self.learner_id(),
                                   role="Researcher").status_code, 403)

    def test_role_assignment_revokes_old_session(self):
        self.post(self.admin, "/assign-role", user_id=self.learner_id(), role="Researcher")
        self.assertEqual(self.check(self.user, "course").status_code, 403)
        self.login(self.user, "learner")
        self.assertIn(b"Step-up required", self.check(self.user, "research").data)

    def test_admin_revokes_user_sessions(self):
        self.post(self.admin, "/revoke-user", user_id=self.learner_id())
        self.assertEqual(self.check(self.user, "course").status_code, 403)

    def test_policy_change_applies_to_users(self):
        self.assertEqual(self.post(self.admin, "/policy", resource="course",
                                   roles=["Admin"], enabled="on").status_code, 302)
        self.assertEqual(self.check(self.user, "course").status_code, 403)

    def test_non_admin_cannot_edit_policy(self):
        self.assertEqual(self.post(self.user, "/policy", resource="admin",
                                   roles=["Student"], enabled="on").status_code, 403)

    def test_unknown_resource_denied(self):
        self.assertEqual(self.check(self.user, "missing").status_code, 403)

    def test_audit_access_is_scoped(self):
        self.check(self.user, "course")
        self.check(self.admin, "course")
        own = json.loads(self.user.get("/export").data)
        all_logs = json.loads(self.admin.get("/export").data)
        self.assertTrue(all(row["username"] == "learner" for row in own))
        self.assertTrue(any(row["username"] == "localadmin" for row in all_logs))
        self.assertTrue(any(row["decision"] == "PERMIT" for row in own))
        self.assertEqual(self.app.test_client().get("/export").status_code, 401)

    def test_csrf(self):
        self.assertEqual(self.user.post("/revoke").status_code, 400)

    def test_guest_cannot_modify_context_or_verify(self):
        guest = self.app.test_client()
        self.assertEqual(self.post(guest, "/verify").status_code, 401)
        self.assertEqual(self.context(guest).status_code, 401)

if __name__ == "__main__":
    unittest.main()