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
    stubs = {}
    for name in stub_modules:
        stubs[name] = types.ModuleType(name)
        stubs[name].AWSV4Sign = object
        stubs[name].WebClient = object
    path = FUNCTIONS / function_name / "src" / "index.py"
    spec = importlib.util.spec_from_file_location(function_name, path)
    module = importlib.util.module_from_spec(spec)
    sso = mock.MagicMock()
    sso.list_instances.return_value = {"Instances": [{"IdentityStoreId": "d-1", "InstanceArn": "arn"}]}
    with mock.patch.dict(sys.modules, stubs), mock.patch.dict(os.environ, env), \
            mock.patch("boto3.resource"), mock.patch("boto3.client", return_value=sso):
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
        self.returned = quiet(self.m.handler, event, None)
        return self.m.requests_table.put_item.call_args.kwargs["Item"]

    def test_create_returns_only_request_status_fields(self):
        stored = self.create(approvedBy="bob@example.com")
        self.assertEqual(self.returned["id"], stored["id"])
        self.assertEqual((self.returned["status"], self.returned["approver"]), ("pending", "bob@example.com"))
        for field in ("justification", "username", "owner", "preApproved", "approverId"):
            self.assertNotIn(field, self.returned)

    def test_valid_approver_marks_request_pre_approved(self):
        item = self.create(approvedBy="Bob@example.com")
        self.assertTrue(item["preApproved"])
        self.assertEqual((item["approver"], item["approverId"]), ("bob@example.com", "idc_bob"))
        self.assertEqual(item["requestedBy"], "slack-app")

    def test_stores_identity_center_email_spelling(self):
        self.assertEqual(self.create(email="Alice@Example.COM")["email"], "alice@example.com")

    def test_create_requires_a_client_identity(self):
        with self.assertRaisesRegex(Exception, "identity"):
            self.create(identity={})
        self.m.requests_table.put_item.assert_not_called()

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

    def run_router(self, eligible=True, old_status="pending", old_fields=(), **fields):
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
        image = {key: value for key, value in image.items() if fields.get(key, "") is not None}
        calls = []
        self.updates = []

        def update(request):
            self.updates.append(request)
            calls.append(request.get("status", "update"))
        settings = {"approval_required": True, "notification_config": {}, "expiry": 3600, "max_duration": "9"}
        with mock.patch.object(self.r, "check_settings", return_value=settings), \
                mock.patch.object(self.r, "get_user", return_value="uid-alice"), \
                mock.patch.object(self.r, "get_eligibility", return_value={"approval": True} if eligible else None), \
                mock.patch.object(self.r, "invoke_approval_sm", side_effect=lambda req, sm, *a: calls.append(sm)), \
                mock.patch.object(self.r, "get_email", return_value="bob@example.com"), \
                mock.patch.object(self.r, "updateRequest", side_effect=update):
            record = {"NewImage": image}
            if old_status:
                record["OldImage"] = {"status": {"S": old_status}, **{f: {"S": "x"} for f in old_fields}}
            quiet(self.r.handler, {"Records": [{"dynamodb": record}]}, None)
        return calls

    def test_workflow_input_names_the_integration(self):
        started = []
        with mock.patch.object(self.r, "invoke_workflow", side_effect=lambda req, *a: started.append(req)):
            self.run_router(preApproved=True, approver="bob@example.com", requestedBy="slack-app")
        self.assertEqual(started[0]["requestedBy"], "slack-app")

    def test_pre_approved_request_is_scheduled(self):
        self.assertEqual(self.run_router(preApproved=True, approver="bob@example.com"), ["schedule"])

    def test_pre_approved_request_with_invalid_approver_errors(self):
        self.assertEqual(self.run_router(preApproved=True, approver="carol@example.com"), ["error"])
        self.assertEqual(self.run_router(preApproved=True, approver="alice@example.com"), ["error"])

    def test_stored_approver_without_marker_goes_through_approval(self):
        # A request moved back to pending keeps its old approver; it must not skip approval
        self.assertEqual(self.run_router(approver="bob@example.com"), ["approval"])

    def test_revoke_does_not_depend_on_current_eligibility(self):
        calls = self.run_router(eligible=False, old_status="in progress", status="revoked",
                                revoker="bob@example.com", duration="99")
        self.assertEqual(calls, ["revoke"])

    def test_revoke_of_a_request_that_was_never_active_is_ignored(self):
        for old_status in ("pending", "rejected", "error", "ended", None):
            calls = self.run_router(old_status=old_status, status="revoked", revoker="bob@example.com")
            self.assertEqual(calls, [], old_status)

    def test_revoke_of_a_scheduled_session_ends_it_without_the_revoke_workflow(self):
        calls = self.run_router(old_status="scheduled", status="revoked", revokerId="idc_bob")
        self.assertEqual(calls, ["update"])
        self.assertEqual(self.updates[0]["revoker"], "bob@example.com")
        self.assertIn("endTime", self.updates[0])
        # The follow-up record carries the end time, so nothing is removed from Identity Center
        calls = self.run_router(old_status="revoked", status="revoked", revokerId="idc_bob",
                                revoker="bob@example.com", endTime="2026-01-01T00:00:00.000Z")
        self.assertEqual(calls, [])

    def test_revoke_of_an_active_session_runs_after_the_follow_up(self):
        calls = self.run_router(old_status="revoked", status="revoked", revokerId="idc_bob", revoker="bob@example.com")
        self.assertEqual(calls, ["revoke"])

    def test_approving_a_rejected_request_is_ignored(self):
        # The approver stored by the rejection must not let the requester approve it later
        for old_status in ("rejected", "ended", "cancelled", "error", None):
            calls = self.run_router(old_status=old_status, status="approved", approver="bob@example.com")
            self.assertEqual(calls, [], old_status)

    def test_repeating_a_status_starts_no_workflow(self):
        # A second user write shows the same old and new status and already has the approver or revoker
        calls = self.run_router(old_status="approved", old_fields=("approver",), status="approved",
                                approver="bob@example.com")
        self.assertEqual(calls, [])
        calls = self.run_router(old_status="revoked", old_fields=("revoker",), status="revoked",
                                revoker="bob@example.com")
        self.assertEqual(calls, [])
        self.assertEqual(self.run_router(old_status="cancelled", status="cancelled"), [])

    def test_reject_and_cancel_only_from_pending(self):
        calls = self.run_router(old_status="rejected", status="rejected", approver="bob@example.com")
        self.assertEqual(calls, ["reject"])
        self.assertEqual(self.run_router(old_status="pending", status="cancelled"), ["reject"])
        self.assertEqual(self.run_router(old_status="in progress", status="cancelled"), [])
        self.assertEqual(self.run_router(old_status="scheduled", status="rejected", approver="bob@example.com"), [])

    def test_record_without_status_is_ignored(self):
        self.assertEqual(self.run_router(status=None), [])

    def test_approval_from_pending_is_scheduled(self):
        calls = self.run_router(old_status="pending", status="approved", approver="bob@example.com")
        self.assertEqual(calls, ["schedule"])
        # The router's own follow-up event keeps the status and must still be processed
        calls = self.run_router(old_status="approved", status="approved", approver="bob@example.com")
        self.assertEqual(calls, ["schedule"])

    def test_self_approval_is_detected_without_case(self):
        calls = self.run_router(old_status="approved", status="approved", approver="Alice@Example.com")
        self.assertEqual(calls, ["error"])

    def test_workflow_start_failures_propagate(self):
        class AlreadyExists(Exception):
            pass
        sfn = mock.MagicMock()
        sfn.exceptions.ExecutionAlreadyExists = AlreadyExists
        request = {"id": "r1"}
        with mock.patch("boto3.client", return_value=sfn):
            sfn.start_execution.side_effect = AlreadyExists()
            self.assertIsNone(quiet(self.r.invoke_approval_sm, request, "revoke", {}, {}))
            sfn.start_execution.side_effect = RuntimeError("throttled")
            with self.assertRaises(RuntimeError):
                quiet(self.r.invoke_approval_sm, request, "revoke", {}, {})


if __name__ == "__main__":
    unittest.main()


class NotificationsTest(unittest.TestCase):
    def setUp(self):
        self.n = load("teamNotifications", {}, stub_modules=("slack_sdk",))

    def notify(self, **fields):
        event = {"slack_notifications_enabled": True, "approvalRequired": False, "status": "pending",
                 "grant": {"AccountAssignmentCreationStatus": {"Status": "IN_PROGRESS"}},
                 "email": "alice@example.com", "approvers": ["bob@example.com"], "accountName": "acct",
                 "accountId": ACCOUNT_ID, "role": "RO", "startTime": "2026-01-01T00:00:00Z", "time": "2",
                 "justification": "x", "sso_login_url": "https://example.awsapps.com/start", **fields}
        with mock.patch.object(self.n, "send_slack_notifications") as slack:
            quiet(self.n.lambda_handler, event, None)
        return slack

    def test_requests_from_the_team_app_get_slack_messages(self):
        self.assertTrue(self.notify().called)

    def test_requests_from_an_integration_get_no_slack_messages(self):
        self.assertFalse(self.notify(requestedBy="slack-app").called)
