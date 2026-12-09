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


def merge_eligibility(entitlements_list):
    """Merge multiple entitlements into a single eligibility result"""
    accounts_map = {}  # id -> name (dedup)
    permissions_map = {}  # id -> name (dedup)
    max_duration = 0
    approval_required = True  # Default to requiring approval

    for entitlement in entitlements_list:
        if not entitlement:
            continue

        # Track max duration (defensive against None/non-numeric)
        raw_duration = entitlement.get('duration') or 0
        try:
            duration = int(raw_duration)
        except (TypeError, ValueError):
            duration = 0
        if duration > max_duration:
            max_duration = duration

        # If any entitlement doesn't require approval, set to False
        if not entitlement.get('approvalRequired', True):
            approval_required = False

        # Collect accounts
        for account in entitlement.get('accounts', []):
            accounts_map[account['id']] = account['name']

        # Expand OUs to accounts
        for ou in entitlement.get('ous', []):
            ou_accounts = list_accounts_for_ou(ou['id'])
            for account in ou_accounts:
                accounts_map[account['id']] = account['name']

        # Collect permissions
        for permission in entitlement.get('permissions', []):
            permissions_map[permission['id']] = permission['name']

    return {
        'accounts': [{'id': k, 'name': v} for k, v in sorted(accounts_map.items(), key=lambda x: x[1])],
        'permissions': [{'id': k, 'name': v} for k, v in sorted(permissions_map.items(), key=lambda x: x[1])],
        'maxDuration': max_duration,
        'approvalRequired': approval_required
    }


def handler(event, context):
    """Get eligibility for a user by email"""
    print("Received getEligibilityForUser event")

    # Extract email from arguments
    email = event.get('arguments', {}).get('email')
    if not email:
        raise Exception("Email is required")

    # Validate email format
    if not EMAIL_REGEX.match(email):
        raise Exception("Invalid email format")

    # Get SSO instance
    sso_instance = get_sso_instance()
    identity_store_id = sso_instance['IdentityStoreId']

    # Look up user by email
    user_id = get_user_by_email(identity_store_id, email)
    if not user_id:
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

    if not entitlements:
        # Return empty eligibility if no entitlements found
        return {
            'accounts': [],
            'permissions': [],
            'maxDuration': 0,
            'approvalRequired': True
        }

    # Merge all entitlements
    result = merge_eligibility(entitlements)
    print(f"Eligibility: {len(result.get('accounts', []))} accounts, {len(result.get('permissions', []))} permissions")

    return result
