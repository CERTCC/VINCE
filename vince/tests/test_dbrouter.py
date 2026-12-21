from django.test import SimpleTestCase, override_settings
from django.test.client import RequestFactory
from django.urls import reverse

from vince.dbrouter import _db_for_request

MULTI = {
    "vince": "track.example",
    "vinny": "comm.example",
    "cogauth": "comm.example",
    "vincepub": "kb.example",
}


class DbForRequestTest(SimpleTestCase):
    """Which database the session/auth tables are read from, per request."""

    def db(self, path):
        return _db_for_request(RequestFactory().get(path))

    @override_settings(MULTIURL_CONFIG=MULTI, VINCE_NAMESPACE="vince", LOCALSTACK=None)
    def test_track_server(self):
        # Track pages use Track's own (default) database.
        self.assertIsNone(self.db(reverse("vince:dashboard")))
        # Paths that merely contain "comm" / "vuls" are still Track pages.
        self.assertIsNone(self.db(reverse("vince:commfilter", args=[7])))
        self.assertIsNone(self.db(reverse("vince:casevulstab", args=[7])))
        # Comm and KB links clicked in Track arrive here with the Track cookie
        # and are redirected to the other domain: the session must be read
        # from Track's database, or Django deletes the Track session cookie.
        self.assertIsNone(self.db(reverse("vinny:dashboard")))
        self.assertIsNone(self.db(reverse("cogauth:login")))
        self.assertIsNone(self.db(reverse("vincepub:index")))

    @override_settings(MULTIURL_CONFIG=MULTI, VINCE_NAMESPACE="vinny", LOCALSTACK=None)
    def test_comm_server(self):
        self.assertEqual(self.db(reverse("vinny:dashboard")), "vincecomm")
        self.assertEqual(self.db(reverse("cogauth:login")), "vincecomm")
        # Redirected away to Track / KB: this server's default database.
        self.assertIsNone(self.db(reverse("vince:dashboard")))
        self.assertIsNone(self.db(reverse("vincepub:index")))

    @override_settings(MULTIURL_CONFIG=False, VINCE_NAMESPACE="vince", LOCALSTACK=None)
    def test_single_domain(self):
        # No cross-domain redirects: route by the app that serves the URL.
        self.assertEqual(self.db(reverse("vinny:dashboard")), "vincecomm")
        self.assertEqual(self.db(reverse("cogauth:login")), "vincecomm")
        self.assertEqual(self.db(reverse("vincepub:index")), "vincepub")
        self.assertIsNone(self.db(reverse("vince:dashboard")))

    @override_settings(MULTIURL_CONFIG=MULTI, VINCE_NAMESPACE="vince", LOCALSTACK=None)
    def test_unknown_path(self):
        self.assertIsNone(self.db("/no/such/page/comm/vuls/"))
