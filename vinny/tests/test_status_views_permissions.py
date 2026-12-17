"""
Regression tests for GHSA-f82f-3wwq-2hjq: the vendor_id in the URL of ViewStatusView
(/vince/comm/case/<pk>/<vendor_id>/status/) and AddStatement (/vince/comm/vul/<pk>/providestmt/<vendor_id>/)
must be one of the requesting user's own vendor memberships in that case.

Negative tests: a vendor user must not read or change another vendor's statement and status, nor use a
CaseMember of another case. Positive tests: the user's own vendor_id, the URL without vendor_id, and a user
who legitimately belongs to two vendors of the same case keep working.
"""
import logging
import uuid
from unittest.mock import patch

from django.contrib.auth.models import Group, User
from django.test import TestCase, override_settings
from django.urls import reverse

from vince.dbrouter import request_cfg
from vinny.models import (
    Case,
    CaseMember,
    CaseMemberStatus,
    CaseStatement,
    CaseVulnerability,
    GroupContact,
    VinceCommContact,
)

DB = "vincecomm"
DENIED = (403, 404)

VICTIM_STATEMENT = "VICTIM-PRIVATE-STATEMENT"
VICTIM_REFERENCE = "https://victim.example/internal-ticket"
VICTIM_VUL_STATEMENT = "VICTIM-PRIVATE-VUL-STATEMENT"


def make_vendor(tag):
    contact = VinceCommContact.objects.db_manager(DB).create(
        vendor_id=int(uuid.uuid4().int % 900000) + 1000,
        vendor_name=f"Vendor {tag}",
        vendor_type="Vendor",
        active=True,
    )
    group = Group.objects.db_manager(DB).create(name=f"vendor-{tag}-{uuid.uuid4().hex[:6]}")
    GroupContact.objects.db_manager(DB).create(group=group, contact=contact, default_access=True)
    return group


def make_user(tag, group):
    user = User.objects.db_manager(DB).create_user(
        username=f"{tag}@example.com", email=f"{tag}@example.com", password="pw"
    )
    user.groups.add(group)
    profile = user.vinceprofile
    profile.multifactor, profile.pending = True, False
    profile.save()
    return user


@patch("vinny.views.vince_comm_send_sqs")
@override_settings(ALT_VERIFY_TOKEN=lambda user, session: True)
class StatusVendorIdPermissionTests(TestCase):
    databases = {"default", "vincecomm"}

    def setUp(self):
        # These tests deliberately trigger PermissionDenied and other expected
        # errors. Django's "django.request" logger would otherwise print a
        # WARNING and full traceback for every denial, and vince.signals emits
        # DEBUG lines on user creation. Silence logging below CRITICAL for the
        # duration of each test so passing runs stay readable; restored in
        # tearDown via addCleanup.
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)

        self.group_a = make_vendor("a")
        self.group_b = make_vendor("b")
        self.user_a = make_user("vendor-a-user", self.group_a)
        self.user_b = make_user("vendor-b-user", self.group_b)

        self.case = Case.objects.db_manager(DB).create(vuid="123456", title="Case 1", summary="case 1")
        self.member_a = CaseMember.objects.db_manager(DB).create(case=self.case, group=self.group_a)
        self.member_b = CaseMember.objects.db_manager(DB).create(case=self.case, group=self.group_b)
        self.vul = CaseVulnerability.objects.db_manager(DB).create(case=self.case, description="vul 1")

        CaseStatement.objects.db_manager(DB).create(
            case=self.case,
            member=self.member_b,
            statement=VICTIM_STATEMENT,
            references=VICTIM_REFERENCE,
            share=False,
        )
        CaseMemberStatus.objects.db_manager(DB).create(
            member=self.member_b,
            vulnerability=self.vul,
            status=1,
            user=self.user_b,
            statement=VICTIM_VUL_STATEMENT,
        )
        self.login(self.user_a)

    def login(self, user):
        with patch.object(request_cfg, "cfg", DB, create=True):
            self.client.force_login(user, backend="django.contrib.auth.backends.ModelBackend")

    def vendor_b_state(self):
        statement = CaseStatement.objects.using(DB).get(case=self.case, member=self.member_b)
        status = CaseMemberStatus.objects.using(DB).get(member=self.member_b, vulnerability=self.vul)
        return statement.statement, statement.references, statement.share, status.status, status.user_id

    def status_post_data(self, vul, value, statement="new statement"):
        return {"statement": statement, "references": "", "share": "on", f"status_{vul.id}": value}

    def other_case_with_vendor(self, group):
        other = Case.objects.db_manager(DB).create(vuid="654321", title="Case 2", summary="case 2")
        member = CaseMember.objects.db_manager(DB).create(case=other, group=group)
        vul = CaseVulnerability.objects.db_manager(DB).create(case=other, description="vul 2")
        CaseMemberStatus.objects.db_manager(DB).create(member=member, vulnerability=vul, status=1)
        return other, member, vul

    # Negative scenarios

    def test_get_status_with_other_vendor_id_is_denied(self, sqs):
        url = reverse("vinny:status", args=[self.case.id, self.member_b.id])
        response = self.client.get(url)
        self.assertIn(response.status_code, DENIED)
        body = response.content.decode()
        self.assertNotIn(VICTIM_STATEMENT, body)
        self.assertNotIn(VICTIM_REFERENCE, body)

    def test_post_status_with_other_vendor_id_is_denied_and_changes_nothing(self, sqs):
        before = self.vendor_b_state()
        url = reverse("vinny:status", args=[self.case.id, self.member_b.id])
        response = self.client.post(url, self.status_post_data(self.vul, "unaffected", "ATTACKER-TEXT"))
        self.assertIn(response.status_code, DENIED)
        self.assertEqual(self.vendor_b_state(), before)
        sqs.assert_not_called()

    def test_get_providestmt_with_other_vendor_id_is_denied(self, sqs):
        url = reverse("vinny:providestmt", args=[self.vul.id, self.member_b.id])
        response = self.client.get(url)
        self.assertIn(response.status_code, DENIED)
        self.assertNotIn(VICTIM_VUL_STATEMENT, response.content.decode())

    def test_post_providestmt_with_other_vendor_id_is_denied(self, sqs):
        before = self.vendor_b_state()
        url = reverse("vinny:providestmt", args=[self.vul.id, self.member_b.id])
        response = self.client.post(url, {"statement": "ATTACKER-TEXT", "references": ""})
        self.assertIn(response.status_code, DENIED)
        self.assertEqual(self.vendor_b_state(), before)

    def test_status_with_vendor_id_of_a_case_the_user_is_not_in_is_denied(self, sqs):
        group_c = make_vendor("c")
        other, member_c, vul_c = self.other_case_with_vendor(group_c)
        url = reverse("vinny:status", args=[self.case.id, member_c.id])
        self.assertIn(self.client.get(url).status_code, DENIED)
        response = self.client.post(url, self.status_post_data(vul_c, "unaffected", "ATTACKER-TEXT"))
        self.assertIn(response.status_code, DENIED)
        status = CaseMemberStatus.objects.using(DB).get(member=member_c, vulnerability=vul_c)
        self.assertEqual((status.status, status.user_id), (1, None))
        self.assertFalse(CaseStatement.objects.using(DB).filter(member=member_c).exists())
        sqs.assert_not_called()

    def test_status_with_own_vendor_id_from_another_case_is_denied(self, sqs):
        # vendor_id must belong to the case in the URL, even when it is one of the user's own memberships
        other, member_a_other, vul_other = self.other_case_with_vendor(self.group_a)
        url = reverse("vinny:status", args=[self.case.id, member_a_other.id])
        response = self.client.post(url, self.status_post_data(vul_other, "unaffected"))
        self.assertIn(response.status_code, DENIED)
        status = CaseMemberStatus.objects.using(DB).get(member=member_a_other, vulnerability=vul_other)
        self.assertEqual(status.status, 1)
        self.assertFalse(CaseStatement.objects.using(DB).filter(member=member_a_other).exists())

    # Positive scenarios

    def test_status_with_own_vendor_id_is_allowed(self, sqs):
        url = reverse("vinny:status", args=[self.case.id, self.member_a.id])
        self.assertEqual(self.client.get(url).status_code, 200)
        response = self.client.post(url, self.status_post_data(self.vul, "affected", "own statement"))
        self.assertEqual(response.status_code, 302)
        own = CaseStatement.objects.using(DB).get(case=self.case, member=self.member_a)
        self.assertEqual(own.statement, "own statement")
        self.assertTrue(
            CaseMemberStatus.objects.using(DB).filter(member=self.member_a, vulnerability=self.vul).exists()
        )

    def test_status_without_vendor_id_is_allowed(self, sqs):
        url = reverse("vinny:status", args=[self.case.id])
        self.assertEqual(self.client.get(url).status_code, 200)
        response = self.client.post(url, self.status_post_data(self.vul, "affected", "own statement"))
        self.assertEqual(response.status_code, 302)
        own = CaseStatement.objects.using(DB).get(case=self.case, member=self.member_a)
        self.assertEqual(own.statement, "own statement")

    def test_providestmt_with_own_vendor_id_is_allowed(self, sqs):
        url = reverse("vinny:providestmt", args=[self.vul.id, self.member_a.id])
        self.assertEqual(self.client.get(url).status_code, 200)

    def test_vendor_b_user_can_still_read_and_update_own_status(self, sqs):
        self.login(self.user_b)
        url = reverse("vinny:status", args=[self.case.id, self.member_b.id])
        response = self.client.get(url)
        self.assertEqual(response.status_code, 200)
        self.assertIn(VICTIM_STATEMENT, response.content.decode())
        response = self.client.post(url, self.status_post_data(self.vul, "unaffected", "vendor b update"))
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.vendor_b_state()[0], "vendor b update")

    def test_user_in_two_vendors_of_the_case_can_use_the_second_vendor_id(self, sqs):
        self.user_a.groups.add(self.group_b)
        url = reverse("vinny:status", args=[self.case.id, self.member_b.id])
        self.assertEqual(self.client.get(url).status_code, 200)
        response = self.client.post(url, self.status_post_data(self.vul, "unknown", "multi-vendor statement"))
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.vendor_b_state()[0], "multi-vendor statement")

    def test_status_post_ignores_vulnerability_ids_of_another_case(self, sqs):
        # The user's own vendor_id is fine, but a status_<id> field naming a vulnerability of a case the
        # user is not part of must not create or change a CaseMemberStatus for it.
        group_c = make_vendor("c")
        other, member_c, vul_c = self.other_case_with_vendor(group_c)
        url = reverse("vinny:status", args=[self.case.id, self.member_a.id])
        data = self.status_post_data(self.vul, "affected", "own statement")
        data[f"status_{vul_c.id}"] = "unaffected"
        response = self.client.post(url, data)
        self.assertEqual(response.status_code, 302)
        # own case still updated
        self.assertTrue(
            CaseMemberStatus.objects.using(DB).filter(member=self.member_a, vulnerability=self.vul).exists()
        )
        # nothing attached to the foreign vulnerability, neither for the user's member nor for the other vendor
        self.assertFalse(CaseMemberStatus.objects.using(DB).filter(vulnerability=vul_c, member=self.member_a).exists())
        status_c = CaseMemberStatus.objects.using(DB).get(member=member_c, vulnerability=vul_c)
        self.assertEqual((status_c.status, status_c.user_id), (1, None))
