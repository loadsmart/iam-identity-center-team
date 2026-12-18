# © 2023 Amazon Web Services, Inc. or its affiliates. All Rights Reserved.
# This AWS Content is provided subject to the terms of the AWS Customer Agreement available at
# http: // aws.amazon.com/agreement or other written agreement between Customer and either
# Amazon Web Services, Inc. or Amazon Web Services EMEA SARL or both.
import os
import json
import boto3
import requests
from botocore.exceptions import ClientError
from requests_aws_sign import AWSV4Sign
import asyncio
from datetime import datetime, timezone
from botocore.config import Config
    
policy_table_name = os.getenv("POLICY_TABLE_NAME")
settings_table_name = os.getenv("SETTINGS_TABLE_NAME")
approver_table_name = os.getenv("APPROVER_TABLE_NAME")
requests_table_name = os.getenv("REQUESTS_TABLE_NAME")
user_pool_id = os.getenv("AUTH_TEAM06DBB7FC_USERPOOLID")
dynamodb = boto3.resource('dynamodb')
approver_table = dynamodb.Table(approver_table_name)
policy_table = dynamodb.Table(policy_table_name)
settings_table = dynamodb.Table(settings_table_name)

grant = os.getenv("GRANT_SM")
revoke = os.getenv("REVOKE_SM")
reject = os.getenv("REJECT_SM")
schedule = os.getenv("SCHEDULE_SM")
approval = os.getenv("APPROVAL_SM")
notification_topic_arn = os.getenv("NOTIFICATION_TOPIC_ARN")
sso_login_url = os.getenv("SSO_LOGIN_URL")
fn_teamstatus_arn = os.getenv("FN_TEAMSTATUS_ARN")
fn_teamnotifications_arn = os.getenv("FN_TEAMNOTIFICATIONS_ARN")
team_config = {
    "sso_login_url": sso_login_url,
    "requests_table": requests_table_name,
    "revoke_sm": revoke,
    "grant_sm": grant,
    "fn_teamstatus_arn": fn_teamstatus_arn,
    "fn_teamnotifications_arn": fn_teamnotifications_arn,
}



def list_account_for_ou(ouId):
    account = []
    client = boto3.client('organizations')
    try:
        p = client.get_paginator('list_accounts_for_parent')
        paginator = p.paginate(ParentId=ouId,)

        for page in paginator:
            for acct in page['Accounts']:
                account.extend([{"name": acct['Name'], 'id':acct['Id']}])
        return account
    except ClientError as e:
        print(e.response['Error']['Message'])


def get_entitlements(id):
    response = policy_table.get_item(
        Key={
            'id': id
        }
    )
    return response


def get_settings():
    response = settings_table.get_item(
        Key={
            'id': 'settings'
        }
    )
    return response

def getEntitlements(userId, groupIds):
    eligibility = []
    maxDuration = 0
    for id in [userId] + groupIds:
        if not id:
            continue
        entitlement = get_entitlements(id)
        if "Item" not in entitlement.keys():
            continue
        duration = entitlement['Item']['duration']
        if int(duration) > maxDuration:
            maxDuration = int(duration)
        policy = {}
        policy['accounts'] = entitlement['Item']['accounts']
        
        for ou in entitlement["Item"]["ous"]:
            data = list_account_for_ou(ou["id"])
            policy['accounts'].extend(data)
            
        policy['permissions'] = entitlement['Item']['permissions']
        policy['approvalRequired'] = entitlement['Item']['approvalRequired']
        policy['duration'] = str(maxDuration)
        
        eligibility.append(policy)

    return eligibility

def list_idc_group_membership(userId):
    try:
        client = boto3.client('identitystore')
        p = client.get_paginator('list_group_memberships_for_member')
        paginator = p.paginate(IdentityStoreId=sso_instance['IdentityStoreId'],
            MemberId={
                'UserId': userId
            })
        all_idc_groups = []
        for page in paginator:
            all_idc_groups.extend(page["GroupMemberships"])
        return all_idc_groups
    except ClientError as e:
        print(e.response['Error']['Message'])
        return []

def updateRequest(input):
    session = boto3.session.Session()
    credentials = session.get_credentials()
    credentials = credentials.get_frozen_credentials()
    region = session.region_name

    input = input
    query = """
        mutation UpdateRequests(
            $input: UpdateRequestsInput!
            $condition: ModelRequestsConditionInput
        ) {
            updateRequests(input: $input, condition: $condition) {
            id
            email
            accountId
            accountName
            role
            roleId
            startTime
            duration
            justification
            status
            comment
            username
            approver
            approverId
            approvers
            approver_ids
            revoker
            revokerId
            endTime
            ticketNo
            revokeComment
            createdAt
            updatedAt
            owner
            }
        }
    """

    endpoint = os.environ.get('API_TEAM_GRAPHQLAPIENDPOINTOUTPUT', None)
    headers = {"Content-Type": "application/json"}
    payload = {"query": query, 'variables': {'input': input}}

    appsync_region = region
    auth = AWSV4Sign(credentials, appsync_region, 'appsync')

    try:
        response = requests.post(
            endpoint,
            auth=auth,
            json=payload,
            headers=headers
        ).json()
        if 'errors' in response:
            print('Error attempting to query AppSync')
            print(response['errors'])
        else:
            print('Mutation successful')
            return response
    except Exception as exception:
        print('Error with Query')
        print(exception)

    return None


def list_existing_sso_instances():
    client = boto3.client('sso-admin')
    try:
        response = client.list_instances()
        return response['Instances'][0]
    except ClientError as e:
        print(e.response['Error']['Message'])


def get_user(username):
    try:
        client = boto3.client('identitystore')
        response = client.get_user_id(
            IdentityStoreId=sso_instance['IdentityStoreId'],
            AlternateIdentifier={
                'UniqueAttribute': {
                    'AttributePath': 'userName',
                    'AttributeValue': username
                },
            }
        )
        if response['UserId']:
            return response['UserId']
        else:
            return
    except ClientError as e:
        print(e.response['Error']['Message'])


def invoke_approval_sm(request, sm_arn, notification_config, team_config):
    sfn_client = boto3.client('stepfunctions')
    try:
        response = sfn_client.start_execution(
            stateMachineArn=sm_arn,
            name=request["id"],
            input=(json.dumps({**request, **notification_config, **team_config})))
    except sfn_client.exceptions.ExecutionAlreadyExists:
        # Executions are named after the request; other start failures propagate so Lambda retries the record
        print("Workflow already started for this request")
    else:
        sfn_arn = response.get('executionArn')
        return sfn_arn


sso_instance = list_existing_sso_instances()


def get_request_data(data, expire, approval_required):
    request = {
        "email": data.get("email", {}).get("S"),
        "username": data["username"]["S"],
        "duration": str(int(data["duration"]["S"]) * 60 * 60),
        "accountId": data["accountId"]["S"],
        "status": data["status"]["S"],
        "accountName": data["accountName"]["S"],
        "id": data["id"]["S"],
        "role": data["role"]["S"],
        "roleId": data["roleId"]["S"],
        "time": data["duration"]["S"],
        "startTime": data["startTime"]["S"],
        "justification": data["justification"]["S"],
        "ticketNo": data.get("ticketNo", {}).get("S"),
        "approver": data.get("approver", {}).get("S"),
        "revoker": data.get("revoker", {}).get("S"),
        "instanceARN": sso_instance['InstanceArn'],
        "approvers": [approver["S"] for approver in data.get("approvers", {}).get("L",[]) if approver["S"] != data.get("email", {}).get("S")],
        "expire": expire,
        "approvalRequired": approval_required,
        # Set only when an integration created the request on behalf of the user
        "requestedBy": data.get("requestedBy", {}).get("S"),
    }
    return request

def eligibility_error(request):
    print("Error - Invalid Eligibility")
    input = {
            'id': request["id"],
            'status': 'error'
            }
    updateRequest(input)
    
def get_eligibility(request, userId):
    eligible = False
    # Initially assume approval is required
    approvalRequired = True
    groupIds = [group['GroupId'] for group in list_idc_group_membership(userId)]
    entitlement = getEntitlements(userId=userId, groupIds=groupIds)
    print(entitlement)
    max_duration_error = True
    for eligibility in entitlement:
        if int(request["time"]) <= int(eligibility["duration"]):
            max_duration_error = False
        for account in eligibility["accounts"]:
            if request["accountId"] ==  account["id"]:
                for permission in eligibility["permissions"]:
                    if request["roleId"] == permission["id"]:
                        eligible = True
                        # Only need a single eligibility to not require approval to
                        # bypass approval for this request.
                        if not eligibility["approvalRequired"]:
                            approvalRequired = False

    if max_duration_error:
        print("Error - Invalid Duration")
        return eligibility_error(request) 
    if eligible:
        return {"approval": approvalRequired}
    else:
        return eligibility_error(request)          

def check_settings():
    settings = get_settings()
    item_settings = settings.get("Item", {})
    approval_required = item_settings.get("approval", True)
    expiry = int(item_settings.get("expiry", 3)) * 60 * 60
    max_duration = item_settings.get("duration", "9")
    ses_notifications_enabled = item_settings.get("sesNotificationsEnabled", False)
    sns_notifications_enabled = item_settings.get("snsNotificationsEnabled", False)
    slack_notifications_enabled = item_settings.get("slackNotificationsEnabled", False)
    ses_source_email = item_settings.get("sesSourceEmail", "")
    ses_source_arn = item_settings.get("sesSourceArn", "")
    notification_config = {
        "ses_notifications_enabled": ses_notifications_enabled,
        "sns_notifications_enabled": sns_notifications_enabled,
        "slack_notifications_enabled": slack_notifications_enabled,
        "ses_source_email": ses_source_email,
        "ses_source_arn": ses_source_arn,
        "notification_topic_arn": notification_topic_arn,
    }
    return {
        "approval_required": approval_required, 
        "expiry": expiry, 
        "max_duration": max_duration,
        "notification_config": notification_config,
    }

        
def invoke_workflow(request, approval_required, notification_config, team_config):
    workflow = None
    # Cognito, Identity Center and API callers can spell the same email with different case
    self_review = (request["email"] or "").lower() == (request["approver"] or "").lower()
    if approval_required and request["status"] == "pending":
        print("sending approval")
        workflow = approval
    elif approval_required and request["status"] == "approved" and not self_review:
        print("scheduling session")
        workflow = schedule
    elif approval_required and request["status"] == "rejected" and not self_review:
        print("rejecting request")
        workflow = reject
    elif request["status"] == "revoked":
        print("revoking session")
        workflow = revoke
    elif request["status"] == "pending" and not approval_required:
        print("scheduling session - approval not required")
        workflow = schedule
    elif request["status"] == "cancelled":
        print("cancelling request")
        workflow = reject
    elif approval_required and request["status"] in ["approved","rejected"] and self_review:
        print("Error: Invalid Approver")
        input = {
                'id': request["id"],
                'status': 'error'
                }
        updateRequest(input)
    else:
        print("no action")
    if workflow:
        invoke_approval_sm(request, workflow, notification_config, team_config)

def get_email(username):
    cognito = boto3.client('cognito-idp', config=Config(user_agent_extra="team-idc"))
    next_page = None
    kwargs = {
        'UserPoolId': user_pool_id,
        "Filter": f"username = \"{username}\"",
        "AttributesToGet": [
            "email"
        ],
    }
    users_remain = True
    while(users_remain):
        if next_page:
            kwargs['PaginationToken'] = next_page
        response = cognito.list_users(**kwargs)
        next_page = response.get('PaginationToken', None)
        users_remain = next_page is not None

    email_id = response['Users'][0]['Attributes'][0]['Value']
    return email_id

def get_ou(id):
    client = boto3.client('organizations')
    try:
        response = client.list_parents(
            ChildId=id
        )
        return response["Parents"][0]
    except ClientError as e:
        print(e.response['Error']['Message'])

async def getPsDuration(ps):
    client = boto3.client('sso-admin')
    response = client.describe_permission_set(
    InstanceArn=sso_instance['InstanceArn'],
    PermissionSetArn=ps
    )
    return response['PermissionSet']['SessionDuration']

def list_approvers(id):
    try:
        response = approver_table.get_item(
            Key={
                'id': id
            }
        )
        if "Item" in response.keys():
            return (response['Item']['groupIds'])
        else:
            return []
    except ClientError as e:
        print(e.response['Error']['Message'])
        
def get_approver_group_ids(accountId):
    approvers = []
    approvers.extend(list_approvers(accountId))
    ou = get_ou(accountId)
    if ou:
        approvers.extend(list_approvers(ou["Id"]))
    return approvers

def get_approvers(userId):
    client = boto3.client('identitystore')
    response = client.describe_user(
        IdentityStoreId=sso_instance['IdentityStoreId'],
        UserId=userId
    )
    approver_id = "idc_" + response['UserName']
    for email in response['Emails']:
        if email:
            approver = email["Value"]
            break
    return {"approver_id": approver_id, "approver": approver}

def list_group_membership(groupId):
    try:
        client = boto3.client('identitystore')
        p = client.get_paginator('list_group_memberships')
        paginator = p.paginate(IdentityStoreId=sso_instance['IdentityStoreId'],
        GroupId=groupId,
        )
        all_groups = []
        for page in paginator:
            all_groups.extend(page["GroupMemberships"])
        return all_groups
    except ClientError as e:
        print(e.response['Error']['Message'])
        
async def get_approvers_details(accountId):
    approver_groups = get_approver_group_ids(accountId)
    approvers = []
    approver_ids = []
    if approver_groups:
        for group in approver_groups:
            approvers_data = [get_approvers(result["MemberId"]["UserId"])
                for result in list_group_membership(group)]
            for data in approvers_data:
                if data["approver"] not in approvers:
                    approvers.append(data["approver"])
                    approver_ids.append(data["approver_id"].lower())
    return {"approvers":approvers, "approver_ids":approver_ids}

async def updateRequestDetails(request_id, username, accountId, roleId, existing_email=None):
    # Use existing email if provided (machine auth), otherwise look up from Cognito (UI auth)
    if existing_email:
        email = existing_email
    else:
        email = get_email(username)
    approver_details = await get_approvers_details(accountId)
    approver_ids = approver_details["approver_ids"]
    approvers = approver_details["approvers"]
    session_duration = await getPsDuration(roleId)
    
    input = {
        'id': request_id,
        'email': email,
        'approvers': approvers,
        'approver_ids': approver_ids,
        'session_duration': session_duration        
    }
    
    updateRequest(input)

def updateApproverDetails(request_id,username):
    approver = get_email(username)
    input = {
            'id': request_id,
            'approver': approver
            }
    updateRequest(input)

def updateRevokerDetails(request_id,username):
    revoker = get_email(username)
    input = {
            'id': request_id,
            'revoker': revoker
            }
    updateRequest(input)

def request_is_updated(status,data,username,request_id):
    updated = False
    if status in ["error", "ended"]:
        return updated
    elif status == "pending" and "approvers" not in data.keys():
        existing_email = data.get("email", {}).get("S")
        asyncio.run(updateRequestDetails(request_id, username, data["accountId"]["S"], data["roleId"]["S"], existing_email))
        print("updating request details")
    elif status in ["approved","rejected"] and "approver" not in data.keys():
        updateApproverDetails(request_id,data["approverId"]["S"])
    elif status == "revoked" and "revoker" not in data.keys():
        updateRevokerDetails(request_id,data["revokerId"]["S"])
    else:
        updated = True
    return updated

# Statuses a user can set through updateRequests, and the stored status each one may follow
USER_STATUS_CHANGES = {
    "approved": ["pending"],
    "rejected": ["pending"],
    "cancelled": ["pending"],
    "revoked": ["in progress", "scheduled"],
}
# The email field the router adds in its own follow-up update
FOLLOW_UP_FIELD = {"approved": "approver", "rejected": "approver", "revoked": "revoker"}

def end_scheduled_session(request_id, data):
    # Nothing is granted yet, so the revoke workflow would delete an assignment that TEAM did not create
    update = {'id': request_id, 'endTime': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3] + 'Z'}
    if "revoker" not in data and "revokerId" in data:
        update['revoker'] = get_email(data["revokerId"]["S"])
    return updateRequest(update)

def handler(event, context):
    record = event["Records"].pop()["dynamodb"]
    data = record["NewImage"]
    print("Checking if request is updated")
    status = data.get("status", {}).get("S")
    if not status:
        print("Request has no status, ignoring")
        return
    username = data["username"]["S"]
    request_id = data["id"]["S"]
    old_image = record.get("OldImage", {})
    old_status = old_image.get("status", {}).get("S")
    if status in USER_STATUS_CHANGES:
        if status != old_status:
            if old_status not in USER_STATUS_CHANGES[status]:
                # The status is left as written: correcting it here would race with later writes
                print(f"Ignoring invalid status change from {old_status} to {status}")
                return
            if status == "revoked" and old_status == "scheduled":
                return end_scheduled_session(request_id, data)
        else:
            # A user repeating a status must not start a workflow; only the router's own follow-up continues
            field = FOLLOW_UP_FIELD.get(status)
            if not field or field not in data or field in old_image:
                print(f"Ignoring update that keeps status {status}")
                return
            if status == "revoked" and "endTime" in data:
                print("Session ended before it started, nothing to revoke")
                return
    if request_is_updated(status,data,username,request_id):
        settings = check_settings()
        approval_required = settings["approval_required"]
        notification_config = settings["notification_config"]
        expiry_time = settings["expiry"]
        request = get_request_data(data, expiry_time, approval_required)
        # Revocation removes access already granted, so it must not depend on the current duration or eligibility rules
        if status == "revoked":
            request["userId"] = get_user((data["username"]["S"])[4:])
            return invoke_workflow(request, approval_required, notification_config, team_config)
        if int(request["time"]) > int(settings["max_duration"]):
            print("Error: Invalid Duration")
            input = {
                    'id': request["id"],
                    'status': 'error'
                    }
            return updateRequest(input)
        print(f"Processing request {request_id} with status {status}")
        userId = get_user((data["username"]["S"])[4:])
        request["userId"] = userId
        eligible = get_eligibility(request, userId)
        if eligible:
            if approval_required:
                approval_required = eligible["approval"]
                request["approvalRequired"] = eligible["approval"]
            # preApproved is not in the GraphQL schema, so only createRequestOnBehalf can set it
            if status == "pending" and data.get("preApproved", {}).get("BOOL"):
                approver = (request["approver"] or "").lower()
                if approver == (request["email"] or "").lower() or approver not in [a.lower() for a in request["approvers"]]:
                    print("Error: Invalid Approver")
                    return updateRequest({'id': request["id"], 'status': 'error'})
                approval_required = False
                request["approvalRequired"] = False
            invoke_workflow(request, approval_required, notification_config, team_config)
    else:
        print("Request not updated")
        
