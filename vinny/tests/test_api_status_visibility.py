#########################################################################
# VINCE
#
# Tests for the API's publicdate field and the coordinator-only
# status_visibility field (shared / withheld / not_provided).
#
#########################################################################
from unittest.mock import MagicMock, patch

from django.test import SimpleTestCase
from rest_framework import serializers

from vinny.serializers import (
    STATUS_NOT_PROVIDED,
    STATUS_SHARED,
    STATUS_WITHHELD,
    CaseSerializer,
    VendorSerializer,
    VendorStatusSerializer,
)


class CaseSerializerPublicDateTests(SimpleTestCase):
    def test_publicdate_is_in_case_fields(self):
        self.assertIn("publicdate", CaseSerializer.Meta.fields)


class VendorSerializerVisibilityTests(SimpleTestCase):
    def _member(self, shared):
        member = MagicMock()
        member.share_status.return_value = shared
        return member

    @patch("vinny.serializers.CaseMemberStatus")
    def test_no_status_given_is_not_provided(self, mock_cms):
        mock_cms.objects.filter.return_value.exists.return_value = False
        s = VendorSerializer()
        # even if the vendor ticked "share", there is nothing to share
        self.assertEqual(s.get_status_visibility(self._member(shared=True)), STATUS_NOT_PROVIDED)
        self.assertEqual(s.get_status_visibility(self._member(shared=False)), STATUS_NOT_PROVIDED)

    @patch("vinny.serializers.CaseMemberStatus")
    def test_status_given_and_shared(self, mock_cms):
        mock_cms.objects.filter.return_value.exists.return_value = True
        self.assertEqual(VendorSerializer().get_status_visibility(self._member(shared=True)), STATUS_SHARED)

    @patch("vinny.serializers.CaseMemberStatus")
    def test_status_given_and_not_shared_is_withheld(self, mock_cms):
        mock_cms.objects.filter.return_value.exists.return_value = True
        self.assertEqual(VendorSerializer().get_status_visibility(self._member(shared=False)), STATUS_WITHHELD)

    def test_withheld_status_is_still_reported_as_unknown(self):
        self.assertEqual(VendorSerializer().get_status(self._member(shared=False)), "Unknown")


class VendorStatusSerializerVisibilityTests(SimpleTestCase):
    def _status(self, shared):
        obj = MagicMock()
        obj.member.share_status.return_value = shared
        obj.get_status_display.return_value = "Affected"
        return obj

    def test_shared(self):
        self.assertEqual(VendorStatusSerializer().get_status_visibility(self._status(True)), STATUS_SHARED)

    def test_withheld_does_not_reveal_status(self):
        s = VendorStatusSerializer()
        obj = self._status(False)
        self.assertEqual(s.get_status_visibility(obj), STATUS_WITHHELD)
        self.assertEqual(s.get_status(obj), "Unknown")


class StatusVisibilityIsCoordinatorOnlyTests(SimpleTestCase):
    """status_visibility is dropped from the output unless the requester is a coordinator."""

    def _render(self, serializer_cls, request, is_coordinator):
        fake = {"vendor": "Acme", "status": "Unknown", "status_visibility": STATUS_WITHHELD}
        with patch.object(serializers.ModelSerializer, "to_representation", return_value=dict(fake)), patch(
            "vinny.serializers.is_in_group_vincetrack", return_value=is_coordinator
        ):
            context = {"request": request} if request is not None else {}
            return serializer_cls(context=context).to_representation(MagicMock())

    def _request(self):
        request = MagicMock()
        request.user.is_authenticated = True
        return request

    def test_coordinator_sees_field(self):
        for cls in (VendorSerializer, VendorStatusSerializer):
            out = self._render(cls, self._request(), is_coordinator=True)
            self.assertEqual(out["status_visibility"], STATUS_WITHHELD, cls.__name__)

    def test_non_coordinator_does_not_see_field(self):
        for cls in (VendorSerializer, VendorStatusSerializer):
            out = self._render(cls, self._request(), is_coordinator=False)
            self.assertNotIn("status_visibility", out, cls.__name__)
            self.assertEqual(out["status"], "Unknown")

    def test_no_request_in_context_does_not_see_field(self):
        # e.g. the CVE lookup view builds serializers without a request
        for cls in (VendorSerializer, VendorStatusSerializer):
            out = self._render(cls, None, is_coordinator=True)
            self.assertNotIn("status_visibility", out, cls.__name__)


class VendorStatementSharingTests(SimpleTestCase):
    """A vendor's unshared statement, references, statement date and addendum are
    hidden from other case participants, but not from coordinators or the
    vendor's own users."""

    def _member(self, shared):
        member = MagicMock()
        member.share_status.return_value = shared
        member.group_id = 42
        stmt = MagicMock(statement="big problem", references="https://example.com", date_modified="2026-12-16")
        stmt.addendum = "CERT note"
        member.get_statement.return_value = [stmt]
        return member, stmt

    def _serializer(self, in_vendor_group=False):
        request = MagicMock()
        request.user.is_authenticated = True
        request.user.groups.filter.return_value.exists.return_value = in_vendor_group
        return VendorSerializer(context={"request": request}), request

    def _fields(self, serializer, member):
        with patch("vinny.serializers.CaseStatement") as mock_cs:
            mock_cs.objects.filter.return_value.first.return_value = member.get_statement.return_value[0]
            return (
                serializer.get_statement(member),
                serializer.get_references(member),
                serializer.get_statement_date(member),
                serializer.get_cert_addendum(member),
            )

    @patch("vinny.serializers.is_in_group_vincetrack", return_value=False)
    def test_other_vendor_cannot_see_unshared_statement(self, _):
        member, _stmt = self._member(shared=False)
        serializer, request = self._serializer(in_vendor_group=False)
        self.assertEqual(self._fields(serializer, member), (None, None, None, None))
        request.user.groups.filter.assert_called_with(id=42)

    @patch("vinny.serializers.is_in_group_vincetrack", return_value=False)
    def test_other_vendor_sees_shared_statement(self, _):
        member, stmt = self._member(shared=True)
        serializer, _req = self._serializer(in_vendor_group=False)
        self.assertEqual(
            self._fields(serializer, member), (stmt.statement, stmt.references, stmt.date_modified, stmt.addendum)
        )

    @patch("vinny.serializers.is_in_group_vincetrack", return_value=False)
    def test_own_vendor_sees_unshared_statement(self, _):
        member, stmt = self._member(shared=False)
        serializer, _req = self._serializer(in_vendor_group=True)
        self.assertEqual(self._fields(serializer, member)[0], stmt.statement)

    @patch("vinny.serializers.is_in_group_vincetrack", return_value=True)
    def test_coordinator_sees_unshared_statement(self, _):
        member, stmt = self._member(shared=False)
        serializer, _req = self._serializer(in_vendor_group=False)
        self.assertEqual(self._fields(serializer, member)[0], stmt.statement)

    def test_no_request_cannot_see_unshared_statement(self):
        member, _stmt = self._member(shared=False)
        self.assertEqual(self._fields(VendorSerializer(), member), (None, None, None, None))
