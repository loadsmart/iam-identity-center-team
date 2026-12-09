# © 2023 Amazon Web Services, Inc. or its affiliates. All Rights Reserved.
# This AWS Content is provided subject to the terms of the AWS Customer Agreement available at
# http: // aws.amazon.com/agreement or other written agreement between Customer and either
# Amazon Web Services, Inc. or Amazon Web Services EMEA SARL or both.
import os
import re
import boto3

# Email format validation
EMAIL_REGEX = re.compile(r'^[^@]+@[^@]+\.[^@]+$')

dynamodb = boto3.resource('dynamodb')
policy_table = dynamodb.Table(os.environ['POLICY_TABLE_NAME'])
settings_table = dynamodb.Table(os.environ['SETTINGS_TABLE_NAME'])


def get_sso_instance():
    """Get SSO instance details"""
    client = boto3.client('sso-admin')
    response = client.list_instances()
    instances = response.get('Instances') or []
    if not instances:
        raise Exception("No IAM Identity Center instance found in this account/region")
    return instances[0]


def get_user_by_email(identity_store_id, email):
    """Look up user in Identity Center by email, return UserId or None"""
    client = boto3.client('identitystore')
    try:
        response = client.get_user_id(
            IdentityStoreId=identity_store_id,
            AlternateIdentifier={
                'UniqueAttribute': {
                    'AttributePath': 'emails.value',
                    'AttributeValue': email
                }
            }
        )
        return response['UserId']
    except client.exceptions.ResourceNotFoundException:
        return None


def list_group_memberships(identity_store_id, user_id):
    """Get all group IDs for a user"""
    client = boto3.client('identitystore')
    paginator = client.get_paginator('list_group_memberships_for_member')
    pages = paginator.paginate(
        IdentityStoreId=identity_store_id,
        MemberId={'UserId': user_id}
    )
    group_ids = []
    for page in pages:
        for membership in page.get('GroupMemberships', []):
            group_ids.append(membership['GroupId'])
    return group_ids


def get_entitlements(entity_id):
    """Get entitlements for a user or group ID from policy table"""
    response = policy_table.get_item(Key={'id': entity_id})
    return response.get('Item')


_mgmt_account_id = None


def get_mgmt_account_id():
    """Get the organization management account ID (cached per container)"""
    global _mgmt_account_id
    if _mgmt_account_id is None:
        client = boto3.client('organizations')
        _mgmt_account_id = client.describe_organization()['Organization']['MasterAccountId']
    return _mgmt_account_id


def list_accounts_for_ou(ou_id):
    """List active accounts in an OU, skipping the management account unless deployed there (same as teamgetEntitlement)"""
    client = boto3.client('organizations')
    mgmt_account_id = get_mgmt_account_id()
    deployed_in_mgmt = os.environ['ACCOUNT_ID'] == mgmt_account_id
    accounts = []
    paginator = client.get_paginator('list_accounts_for_parent')
    pages = paginator.paginate(ParentId=ou_id)
    for page in pages:
        for account in page.get('Accounts', []):
            # State replaces Status (retired Sep 2026); older botocore models only parse Status
            if (account.get('State') or account.get('Status')) != 'ACTIVE':
                continue
            if not deployed_in_mgmt and account['Id'] == mgmt_account_id:
                continue
            accounts.append({
                'id': account['Id'],
                'name': account['Name']
            })
    return accounts


def get_settings():
    """Get TEAM global settings (same defaults as teamRouter.check_settings)"""
    return settings_table.get_item(Key={'id': 'settings'}).get('Item', {})


def sorted_options(options_map):
    return [{'id': k, 'name': v} for k, v in sorted(options_map.items(), key=lambda x: x[1])]


def build_eligibility(entitlements_list, settings):
    """Build one entry per eligibility rule, mirroring how teamRouter validates requests.

    teamRouter accepts a request when accountId and roleId appear in the same rule,
    requires approval unless settings disable it or a matching rule waives it, and
    caps duration by the largest rule duration and settings.duration.
    """
    approval_enabled = bool(settings.get('approval', True))
    entries = []
    max_duration = 0

    for entitlement in entitlements_list:
        # Defensive against None/non-numeric duration
        try:
            duration = int(entitlement.get('duration') or 0)
        except (TypeError, ValueError):
            duration = 0
        max_duration = max(max_duration, duration)

        accounts_map = {a['id']: a['name'] for a in entitlement.get('accounts', [])}
        for ou in entitlement.get('ous', []):
            for account in list_accounts_for_ou(ou['id']):
                accounts_map[account['id']] = account['name']
        permissions_map = {p['id']: p['name'] for p in entitlement.get('permissions', [])}

        # A rule without accounts or permissions cannot produce a valid request
        if not accounts_map or not permissions_map:
            continue

        entries.append({
            'accounts': sorted_options(accounts_map),
            'permissions': sorted_options(permissions_map),
            'approvalRequired': approval_enabled and bool(entitlement.get('approvalRequired', True)),
        })

    return {
        'entitlements': entries,
        'maxDuration': min(max_duration, int(settings.get('duration', 9))) if entries else 0,
    }


def get_caller(event):
    """Machine client ID for audit (client-credentials tokens carry it in claims)"""
    identity = event.get('identity') or {}
    claims = identity.get('claims') or {}
    return claims.get('client_id') or identity.get('sub') or identity.get('username') or 'unknown'


def handler(event, context):
    """Get eligibility for a user by email"""
    print(f"Received getEligibilityForUser event from client {get_caller(event)}")

    # Extract email from arguments
    email = event.get('arguments', {}).get('email')
    if not email:
        print("Outcome: rejected, email missing")
        raise Exception("Email is required")

    # Validate email format
    if not EMAIL_REGEX.match(email):
        print("Outcome: rejected, invalid email format")
        raise Exception("Invalid email format")

    # Get SSO instance
    sso_instance = get_sso_instance()
    identity_store_id = sso_instance['IdentityStoreId']

    # Look up user by email
    user_id = get_user_by_email(identity_store_id, email)
    if not user_id:
        print("Outcome: rejected, user not found")
        # Generic error to prevent user enumeration
        raise Exception("Unable to retrieve eligibility for this user")

    # Get user's group memberships
    group_ids = list_group_memberships(identity_store_id, user_id)
    print(f"User {user_id} is in {len(group_ids)} group(s)")

    # Collect entitlements for user and all their groups
    entitlements = []

    # Check user-level entitlements
    user_entitlement = get_entitlements(user_id)
    if user_entitlement:
        entitlements.append(user_entitlement)

    # Check group-level entitlements
    for group_id in group_ids:
        group_entitlement = get_entitlements(group_id)
        if group_entitlement:
            entitlements.append(group_entitlement)

    result = build_eligibility(entitlements, get_settings())
    print(f"Outcome: {len(result['entitlements'])} eligibility rule(s), max duration {result['maxDuration']}h")

    return result
