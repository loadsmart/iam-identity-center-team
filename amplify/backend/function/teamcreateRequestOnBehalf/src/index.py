# © 2023 Amazon Web Services, Inc. or its affiliates. All Rights Reserved.
# This AWS Content is provided subject to the terms of the AWS Customer Agreement available at
# http: // aws.amazon.com/agreement or other written agreement between Customer and either
# Amazon Web Services, Inc. or Amazon Web Services EMEA SARL or both.
import os
import json
import uuid
import re
import boto3
from datetime import datetime

dynamodb = boto3.resource('dynamodb')
requests_table = dynamodb.Table(os.environ['REQUESTS_TABLE_NAME'])
settings_table = dynamodb.Table(os.environ['SETTINGS_TABLE_NAME'])
approvers_table = dynamodb.Table(os.environ['APPROVERS_TABLE_NAME'])

# Validation patterns (same as createRequests VTL)
ACCOUNT_ID_PATTERN = re.compile(r'^\d{12}$')
ROLE_ID_PATTERN = re.compile(r'^arn:aws:sso:::permissionSet/ssoins-[a-zA-Z0-9-.]{16}/ps-[a-zA-Z0-9-.]{16}$')
EMAIL_PATTERN = re.compile(r'^[^@]+@[^@]+\.[^@]+$')


def get_sso_instance():
    """Get Identity Store ID from SSO Admin"""
    client = boto3.client('sso-admin')
    response = client.list_instances()
    return response['Instances'][0]


def get_user_from_identity_center(identity_store_id, value, attribute_path='userName'):
    """Look up user in Identity Center by userName or emails.value, return UserId or None"""
    client = boto3.client('identitystore')
    try:
        response = client.get_user_id(
            IdentityStoreId=identity_store_id,
            AlternateIdentifier={
                'UniqueAttribute': {
                    'AttributePath': attribute_path,
                    'AttributeValue': value
                }
            }
        )
        return response['UserId']
    except client.exceptions.ResourceNotFoundException:
        return None


def get_user_details(identity_store_id, user_id):
    """Get the stored UserName and email of an Identity Center user.
    
    Note: AWS Identity Center only supports 1 email per user.
    See: https://docs.aws.amazon.com/singlesignon/latest/IdentityStoreAPIReference/API_User.html
    """
    client = boto3.client('identitystore')
    response = client.describe_user(
        IdentityStoreId=identity_store_id,
        UserId=user_id
    )
    emails = response.get('Emails', [])
    email = emails[0].get('Value') if emails else None
    return response['UserName'], email


def get_settings():
    """Get TEAM global settings"""
    return settings_table.get_item(Key={'id': 'settings'}).get('Item', {})


def validate_input(input_data, settings):
    """Validate input format (same rules as createRequests)"""
    errors = []

    if not input_data.get('email'):
        errors.append('Missing required field: email')
    elif not EMAIL_PATTERN.match(input_data.get('email', '')):
        errors.append('Invalid email format')

    if not ACCOUNT_ID_PATTERN.match(input_data.get('accountId', '')):
        errors.append('Invalid accountId format (must be 12 digits)')

    if not ROLE_ID_PATTERN.match(input_data.get('roleId', '')):
        errors.append('Invalid roleId format (must be permission set ARN)')

    duration = input_data.get('duration', '')
    if not duration or not duration.isdigit() or int(duration) < 1 or int(duration) > 8000:
        errors.append('Invalid duration (must be 1-8000)')

    role = input_data.get('role', '')
    if not role:
        errors.append('Missing required field: role')
    elif len(role) > 32 or not re.match(r'^[\w+=,.@-]+$', role):
        errors.append('Invalid role format (max 32 chars, allowed: letters, digits, _ + = , . @ -)')

    account_name = input_data.get('accountName', '')
    if not account_name:
        errors.append('Missing required field: accountName')
    elif len(account_name) > 50:
        errors.append('accountName too long (max 50)')

    if not input_data.get('startTime'):
        errors.append('Missing required field: startTime')

    # Justification is required and must start with alphanumeric (same as VTL; teamRouter reads it unconditionally)
    justification = input_data.get('justification', '')
    if not justification:
        errors.append('Missing required field: justification')
    elif not re.match(r'^[\w]', justification):
        errors.append('justification must start with alphanumeric')

    # ticketNo must start with alphanumeric if provided (same as VTL), and is required when the TEAM setting says so (same as the UI)
    ticket_no = input_data.get('ticketNo', '')
    if not ticket_no and settings.get('ticketNo', False):
        errors.append('Missing required field: ticketNo')
    elif ticket_no and not re.match(r'^[A-Za-z0-9]', ticket_no):
        errors.append('ticketNo must start with alphanumeric')

    approved_by = input_data.get('approvedBy')
    if approved_by is not None and not EMAIL_PATTERN.match(approved_by):
        errors.append('Invalid approvedBy format (must be an email)')

    return errors


def resolve_user_by_email(identity_store_id, email, label):
    """Resolve an Identity Center user by email, return (UserName, email) or raise"""
    user_id = get_user_from_identity_center(identity_store_id, email, 'emails.value')
    if not user_id:
        raise Exception(f"{label} not found in Identity Center")
    return get_user_details(identity_store_id, user_id)


def get_approver_group_ids(account_id):
    """Approver groups set on the account or its direct parent OU (same lookup as teamRouter)"""
    group_ids = list(approvers_table.get_item(Key={'id': account_id}).get('Item', {}).get('groupIds', []))
    parents = boto3.client('organizations').list_parents(ChildId=account_id).get('Parents', [])
    if parents:
        group_ids.extend(approvers_table.get_item(Key={'id': parents[0]['Id']}).get('Item', {}).get('groupIds', []))
    return group_ids


def get_account_approvers(identity_store_id, account_id):
    """Emails of TEAM approvers for an account, the same list teamRouter stores on the request"""
    client = boto3.client('identitystore')
    paginator = client.get_paginator('list_group_memberships')
    approvers = []
    for group_id in get_approver_group_ids(account_id):
        for page in paginator.paginate(IdentityStoreId=identity_store_id, GroupId=group_id):
            for membership in page.get('GroupMemberships', []):
                user_id = membership.get('MemberId', {}).get('UserId')
                if not user_id:
                    continue
                _, email = get_user_details(identity_store_id, user_id)
                if email and email not in approvers:
                    approvers.append(email)
    return approvers


def get_approvers_for_account(event):
    account_id = event['arguments']['accountId']
    if not ACCOUNT_ID_PATTERN.match(account_id or ''):
        raise Exception("Invalid accountId format (must be 12 digits)")
    approvers = get_account_approvers(get_sso_instance()['IdentityStoreId'], account_id)
    print(f"Approvers lookup by client {get_requested_by(event)}: {len(approvers)} approver(s)")
    return approvers


def get_requested_by(event):
    """Machine client ID for audit (client-credentials tokens carry client_id in claims, not sub/username)"""
    identity = event.get('identity', {}) or {}
    claims = identity.get('claims', {}) or {}
    return (
        claims.get('client_id')
        or identity.get('sub')
        or identity.get('username')
        or 'unknown'
    )


def to_status(item):
    """Project a request item to the RequestStatus GraphQL type"""
    fields = ['id', 'status', 'email', 'accountId', 'accountName', 'role', 'roleId', 'startTime', 'duration',
              'endTime', 'approver', 'revoker', 'requestedBy', 'createdAt', 'updatedAt']
    return {f: item.get(f) for f in fields}


def update_on_behalf_request(request_id, updates, allowed_status):
    """Update a request created through this API, only from the given status (the update triggers teamRouter)"""
    names = {f'#{k}': k for k in updates}
    values = {f':{k}': v for k, v in updates.items()}
    values[':from'] = allowed_status
    names['#status'] = 'status'
    try:
        response = requests_table.update_item(
            Key={'id': request_id},
            UpdateExpression='SET ' + ', '.join(f'#{k} = :{k}' for k in updates),
            # Only requests created on behalf carry requestedBy, so UI requests stay out of reach
            ConditionExpression='attribute_exists(requestedBy) AND #status = :from',
            ExpressionAttributeNames=names,
            ExpressionAttributeValues=values,
            ReturnValues='ALL_NEW',
        )
    except requests_table.meta.client.exceptions.ConditionalCheckFailedException:
        raise Exception(f"Request not found or not in '{allowed_status}' status")
    return response['Attributes']


def get_request_on_behalf(event):
    request_id = event['arguments']['id']
    item = requests_table.get_item(Key={'id': request_id}).get('Item')
    if not item or 'requestedBy' not in item:
        raise Exception("Request not found")
    return to_status(item)


def revoke_request_on_behalf(event):
    args = event['arguments']
    request_id = args['id']
    if not EMAIL_PATTERN.match(args.get('revokedBy') or ''):
        raise Exception("Invalid revokedBy format (must be an email)")
    comment = args.get('comment')
    # Same rule as the updateRequests VTL: first character must be a letter or digit
    if comment and not re.match(r'^[^\W_]', comment):
        raise Exception("comment must start with alphanumeric")

    identity_store_id = get_sso_instance()['IdentityStoreId']
    revoker_username, revoker_email = resolve_user_by_email(identity_store_id, args['revokedBy'], "Revoker")

    # Setting revoker and revokerId directly stops teamRouter from looking the revoker up in Cognito
    updates = {
        'status': 'revoked',
        'revoker': revoker_email,
        'revokerId': f"idc_{revoker_username}",
        'updatedAt': datetime.utcnow().isoformat() + 'Z',
    }
    if comment:
        updates['revokeComment'] = comment
    item = update_on_behalf_request(request_id, updates, 'in progress')
    print(f"Request {request_id} revoked by client {get_requested_by(event)}")
    return to_status(item)


def handler(event, context):
    field_name = (event.get('info') or {}).get('fieldName') or event.get('fieldName')
    if field_name == 'getApproversForAccount':
        return get_approvers_for_account(event)
    if field_name == 'getRequestOnBehalf':
        return get_request_on_behalf(event)
    if field_name == 'revokeRequestOnBehalf':
        return revoke_request_on_behalf(event)
    return create_request_on_behalf(event)


def create_request_on_behalf(event):
    print(f"Received event: {json.dumps(event)}")

    input_data = event.get('arguments', {}).get('input', {})

    # Validate input format
    errors = validate_input(input_data, get_settings())
    if errors:
        error_msg = f"Invalid input: {', '.join(errors)}"
        print(f"Validation failed: {error_msg}")
        raise Exception(error_msg)

    # Validate user exists in Identity Center and email matches
    sso_instance = get_sso_instance()
    identity_store_id = sso_instance['IdentityStoreId']

    # Look up by username when given, otherwise by email (Identity Center emails are unique)
    if input_data.get('username'):
        user_ref = input_data['username']
        user_id = get_user_from_identity_center(identity_store_id, user_ref)
    else:
        user_ref = input_data['email']
        user_id = get_user_from_identity_center(identity_store_id, user_ref, 'emails.value')
    if not user_id:
        error_msg = f"User '{user_ref}' not found in Identity Center"
        print(f"Validation failed: {error_msg}")
        raise Exception(error_msg)

    idc_username, actual_email = get_user_details(identity_store_id, user_id)
    if not actual_email:
        error_msg = f"User '{user_ref}' has no email in Identity Center"
        print(f"Validation failed: {error_msg}")
        raise Exception(error_msg)

    if actual_email.lower() != input_data['email'].lower():
        error_msg = f"Email mismatch: provided '{input_data['email']}' does not match Identity Center"
        print(f"Validation failed: {error_msg}")
        raise Exception(error_msg)

    # approvedBy means the caller already approved the request; teamRouter then skips TEAM's approval workflow
    approver_fields = {}
    if input_data.get('approvedBy'):
        approver_username, approver_email = resolve_user_by_email(identity_store_id, input_data['approvedBy'], "Approver")
        if approver_email.lower() == actual_email.lower():
            error_msg = "Approver cannot be the requester"
            print(f"Validation failed: {error_msg}")
            raise Exception(error_msg)
        # TEAM's approver groups are the only source of approvers; teamRouter checks again before granting
        account_approvers = get_account_approvers(identity_store_id, input_data['accountId'])
        if approver_email.lower() not in [a.lower() for a in account_approvers]:
            error_msg = "Approver is not a TEAM approver for this account"
            print(f"Validation failed: {error_msg}")
            raise Exception(error_msg)
        # Setting approver and approverId directly stops teamRouter from looking the approver up in Cognito
        approver_fields = {'approver': approver_email, 'approverId': f"idc_{approver_username}"}

    # Generate request ID and timestamps
    request_id = str(uuid.uuid4())
    now = datetime.utcnow().isoformat() + 'Z'

    # Use the stored UserName, not the caller's input, so owner matches the user's Cognito username ("idc_<UserName>")
    username = f"idc_{idc_username}"

    requested_by = get_requested_by(event)

    # Build request item
    item = {
        'id': request_id,
        'username': username,
        'email': input_data['email'],
        'accountId': input_data['accountId'],
        'accountName': input_data['accountName'],
        'role': input_data['role'],
        'roleId': input_data['roleId'],
        'startTime': input_data['startTime'],
        'duration': input_data['duration'],
        'justification': input_data['justification'],
        'ticketNo': input_data.get('ticketNo'),
        'session_duration': input_data.get('session_duration'),
        'status': 'pending',
        'requestedBy': requested_by,
        'createdAt': now,
        'updatedAt': now,
        '__typename': 'requests',
        'owner': username,  # Required for @auth owner rules
        **approver_fields,
    }

    # Omit unset optional fields instead of storing them as NULL attributes (boto3 maps None to NULL)
    item = {k: v for k, v in item.items() if v is not None}

    print(f"Writing request to DynamoDB: {json.dumps(item)}")

    # Write to DynamoDB
    requests_table.put_item(Item=item)

    print(f"Request created successfully: {request_id}")

    return item
