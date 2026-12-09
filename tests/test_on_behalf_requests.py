"""Tests for on-behalf requests: teamcreateRequestOnBehalf and the teamRouter approval and revoke paths.

Run from the repository root with: python3 -m unittest discover tests
"""
import contextlib
import importlib.util
import io
import os
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True

FUNCTIONS = Path(__file__).resolve().parent.parent / "amplify" / "backend" / "function"

ACCOUNT_ID = "111111111111"
USERS = {  # email -> (UserId, UserName)
    "alice@example.com": ("uid-alice", "alice"),
    "bob@example.com": ("uid-bob", "bob"),
    "carol@example.com": ("uid-carol", "carol"),
}
APPROVER_IDS = {"uid-bob"}
CLIENT = {"claims": {"client_id": "slack-app"}}
OTHER_CLIENT = {"claims": {"client_id": "other-app"}}


def load(function_name, env, stub_modules=()):
    for name in stub_modules:
        module = types.ModuleType(name)
        module.AWSV4Sign = object
        sys.modules.setdefault(name, module)
    path = FUNCTIONS / function_name / "src" / "index.py"
    spec = importlib.util.spec_from_file_location(function_name, path)
    module = importlib.util.module_from_spec(spec)
    sso = mock.MagicMock()
    sso.list_instances.return_value = {"Instances": [{"IdentityStoreId": "d-1", "InstanceArn": "arn"}]}
    with mock.patch.dict(os.environ, env), mock.patch("boto3.resource"), mock.patch("boto3.client", return_value=sso):
        spec.loader.exec_module(module)
    return module


def quiet(fn, *args, **kwargs):
    with contextlib.redirect_stdout(io.StringIO()):
        return fn(*args, **kwargs)


class OnBehalfTest(unittest.TestCase):
    def setUp(self):
        self.m = load("teamcreateRequestOnBehalf", {
            "REQUESTS_TABLE_NAME": "r", "SETTINGS_TABLE_NAME": "s", "APPROVERS_TABLE_NAME": "a"})
        self.m.requests_table = mock.MagicMock()
        self.m.settings_table = mock.MagicMock()
        self.m.settings_table.get_item.return_value = {"Item": {"id": "settings", "ticketNo": False, "comments": False}}
        by_id = {uid: (name, email) for email, (uid, name) in USERS.items()}
        identitystore = mock.MagicMock()
        identitystore.is_member_in_groups.side_effect = lambda IdentityStoreId, MemberId, GroupIds: {
            "Results": [{"GroupId": g, "MembershipExists": MemberId["UserId"] in APPROVER_IDS} for g in GroupIds]}
        patches = [
            mock.patch.object(self.m, "get_sso_instance", return_value={"IdentityStoreId": "d-1"}),
            mock.patch.object(self.m, "get_user_from_identity_center",
                              side_effect=lambda store, value, path="userName": USERS.get(value.lower(), (None,))[0]),
            mock.patch.object(self.m, "get_user_details", side_effect=lambda store, uid, client=None: by_id[uid]),
            mock.patch.object(self.m, "get_approver_group_ids", return_value=["g-approvers"]),
            mock.patch("boto3.client", return_value=identitystore),
        ]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)

    def create(self, identity=CLIENT, **overrides):
        request = {
            "email": "alice@example.com", "accountId": ACCOUNT_ID, "accountName": "acct", "role": "ReadOnly",
            "roleId": "arn:aws:sso:::permissionSet/ssoins-1234567890abcdef/ps-1234567890abcdef",
            "startTime": "2026-01-01T00:00:00Z", "duration": "2", "justification": "deploy fix", **overrides}
        event = {"fieldName": "createRequestOnBehalf", "arguments": {"input": request}, "identity": identity}
        return quiet(self.m.handler, event, None)

    def test_valid_approver_marks_request_pre_approved(self):
        item = self.create(approvedBy="Bob@example.com")
        self.assertTrue(item["preApproved"])
        self.assertEqual((item["approver"], item["approverId"]), ("bob@example.com", "idc_bob"))
        self.assertEqual(item["requestedBy"], "slack-app")

    def test_without_approver_request_is_not_pre_approved(self):
        item = self.create()
        self.assertNotIn("preApproved", item)
        self.assertNotIn("approver", item)

    def test_non_approver_is_rejected(self):
        with self.assertRaisesRegex(Exception, "not a TEAM approver"):
            self.create(approvedBy="carol@example.com")

    def test_self_approval_is_rejected(self):
        with self.assertRaisesRegex(Exception, "cannot be the requester"):
            self.create(approvedBy="alice@example.com")

    def test_ticket_required_when_no_settings_item(self):
        self.m.settings_table.get_item.return_value = {}
        with self.assertRaisesRegex(Exception, "ticketNo"):
            self.create()
        self.assertEqual(self.create(ticketNo="CHG1")["ticketNo"], "CHG1")

    def stored(self, **overrides):
        item = {"id": "r1", "status": "in progress", "email": "alice@example.com", "requestedBy": "slack-app",
                "approvers": ["bob@example.com"], **overrides}
        self.m.requests_table.get_item.return_value = {"Item": item}
        self.m.requests_table.update_item.return_value = {"Attributes": {**item, "status": "revoked"}}

    def call(self, field, identity=CLIENT, **args):
        return quiet(self.m.handler, {"fieldName": field, "arguments": {"id": "r1", **args}, "identity": identity}, None)

    def test_status_only_for_the_creating_client(self):
        self.stored()
        self.assertEqual(self.call("getRequestOnBehalf")["status"], "in progress")
        with self.assertRaisesRegex(Exception, "not found"):
            self.call("getRequestOnBehalf", identity=OTHER_CLIENT)
        self.stored(requestedBy=None)
        with self.assertRaisesRegex(Exception, "not found"):
            self.call("getRequestOnBehalf")

    def test_revoke_by_approver_is_conditioned_on_client_and_status(self):
        self.stored()
        self.assertEqual(self.call("revokeRequestOnBehalf", revokedBy="bob@example.com")["status"], "revoked")
        kwargs = self.m.requests_table.update_item.call_args.kwargs
        self.assertEqual(kwargs["ConditionExpression"], "requestedBy = :client AND #status = :from")
        self.assertEqual(kwargs["ExpressionAttributeValues"][":client"], "slack-app")

    def test_revoke_rejects_other_clients_and_unrelated_revokers(self):
        self.stored()
        with self.assertRaisesRegex(Exception, "not found"):
            self.call("revokeRequestOnBehalf", identity=OTHER_CLIENT, revokedBy="bob@example.com")
        with self.assertRaisesRegex(Exception, "requester or an approver"):
            self.call("revokeRequestOnBehalf", revokedBy="carol@example.com")
        self.m.requests_table.update_item.assert_not_called()

    def test_revoke_requires_comment_when_setting_on(self):
        self.stored()
        self.m.settings_table.get_item.return_value = {"Item": {"id": "settings", "comments": True}}
        with self.assertRaisesRegex(Exception, "comment"):
            self.call("revokeRequestOnBehalf", revokedBy="alice@example.com")


class RouterTest(unittest.TestCase):
    def setUp(self):
        env = {name: "x" for name in [
            "POLICY_TABLE_NAME", "SETTINGS_TABLE_NAME", "APPROVER_TABLE_NAME", "REQUESTS_TABLE_NAME",
            "AUTH_TEAM06DBB7FC_USERPOOLID"]}
        env.update({"GRANT_SM": "grant", "SCHEDULE_SM": "schedule", "APPROVAL_SM": "approval",
                    "REVOKE_SM": "revoke", "REJECT_SM": "reject"})
        self.r = load("teamRouter", env, stub_modules=("requests", "requests_aws_sign"))

    def run_router(self, eligible=True, **fields):
        item = {"id": "r1", "status": "pending", "username": "idc_alice", "email": "alice@example.com",
                "accountId": ACCOUNT_ID, "accountName": "acct", "role": "RO", "roleId": "ps-1", "duration": "2",
                "startTime": "2026-01-01T00:00:00Z", "justification": "x", "approvers": ["bob@example.com"], **fields}
        image = {}
        for key, value in item.items():
            if isinstance(value, bool):
                image[key] = {"BOOL": value}
            elif isinstance(value, list):
                image[key] = {"L": [{"S": v} for v in value]}
            else:
                image[key] = {"S": value}
        calls = []
        settings = {"approval_required": True, "notification_config": {}, "expiry": 3600, "max_duration": "9"}
        with mock.patch.object(self.r, "check_settings", return_value=settings), \
                mock.patch.object(self.r, "get_user", return_value="uid-alice"), \
                mock.patch.object(self.r, "get_eligibility", return_value={"approval": True} if eligible else None), \
                mock.patch.object(self.r, "invoke_approval_sm", side_effect=lambda req, sm, *a: calls.append(sm)), \
                mock.patch.object(self.r, "updateRequest", side_effect=lambda i: calls.append(i["status"])):
            quiet(self.r.handler, {"Records": [{"dynamodb": {"NewImage": image}}]}, None)
        return calls

    def test_pre_approved_request_is_scheduled(self):
        self.assertEqual(self.run_router(preApproved=True, approver="bob@example.com"), ["schedule"])

    def test_pre_approved_request_with_invalid_approver_errors(self):
        self.assertEqual(self.run_router(preApproved=True, approver="carol@example.com"), ["error"])
        self.assertEqual(self.run_router(preApproved=True, approver="alice@example.com"), ["error"])

    def test_stored_approver_without_marker_goes_through_approval(self):
        # A request moved back to pending keeps its old approver; it must not skip approval
        self.assertEqual(self.run_router(approver="bob@example.com"), ["approval"])

    def test_revoke_does_not_depend_on_current_eligibility(self):
        calls = self.run_router(eligible=False, status="revoked", revoker="bob@example.com", duration="99")
        self.assertEqual(calls, ["revoke"])


if __name__ == "__main__":
    unittest.main()
