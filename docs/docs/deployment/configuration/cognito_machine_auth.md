---
layout: default
title: Cognito Machine Authentication Setup Guide 
nav_order: 7
parent: Configuration
grand_parent: Solution deployment
---

# Cognito Machine Authentication Setup Guide 

The TEAM Cognito machine authentication configuration is an optional configuration to make the TEAM graph API accessible programmatically.

### Run API Machine Authentication configuration script

The **api-machine-auth.sh** bash script in the **deployment** folder performs the following actions within the **TEAM_ACCOUNT**:

- Creates a Resource Server with an id of `api` on the Cognito User Pool with the custom scopes `admin` and `requests`.
- Creates a User Pool Client on the Cognito User Pool with client secret generation enabled along with the other needed configuration for machine auth flows and allows it access to the `api/admin` custom scope.

> Ensure that the named profile for the **TEAM Deployment account** has sufficient permissions before executing the **api-machine-auth.sh** script
{: .important}

Execute the following command in the root directory:

```sh
cd deployment
./api-machine-auth.sh
```
The **api-machine-auth.sh** script should be deployed successfully without any errors.

The configuration to enable machine authentication against your AWS TEAM API is now complete.

### Retrieve Machine Authentication Credentials

The simplest method to retrieve the machine authentication credentials is to run the **get-machine-auth-credentials.sh** script. The script will output the following information to your terminal: 

- `token_endpoint` - The oath token endpoint for the configured aws cognito pool.
- `graph_endpoint` - The graph endpoint for the TEAM deployment.
- `client_id` - The client id of the `machine_auth` cognito user pool client.
- `client_secret` - The client secret of the `machine_auth` cognito user pool client.

> Ensure that the named profile for the **TEAM Deployment account** has sufficient permissions before executing the **get-machine-auth-credentials.sh** script
{: .important}

```sh
cd deployment
./get-machine-auth-credentials.sh
# example script output
token_endpoint="https://my.token.endpoint/oauth2/token"
graph_endpoint="https://my.graph.endpoint/graphql"
client_id="MyClientID"
client_secret="MyClientSecret"
```

These credentials can then be used for accessing the TEAM graph API programmatically with the language of your choice and can also be used to configure the [terraform provider for awsteam](https://registry.terraform.io/providers/brittandeyoung/awsteam/latest). 


### Using Machine Authentication with the Graph API

In order to use machine authentication on the Graph API, you need:
1. Obtain the client Id and Secret from the Cognito User Pool Client named `machine_auth` or using the **get-machine-auth-credentials.sh** script.
2. Use these to obtain a token from the token endpoint for the Cognito User Pool. This process is detailed in the [AWS Cognito Guide](https://docs.aws.amazon.com/cognito/latest/developerguide/token-endpoint.html).
3. Use this token in the `Authorization` header when making calls to the TEAM Graph API. 

### Requesting access on behalf of users

Among the operations that check scopes, the `api/requests` scope allows only the on-behalf access request operations below. Give an integration such as a Slack app a client limited to this scope instead of `api/admin`, which can also change eligibility policies, approvers, and settings. Operations open to any signed-in user, such as `getAccounts` and `getUsers`, also accept a token with this scope. Request only one scope per token: TEAM matches the token's `scope` claim as a single value.

| Operation | Purpose |
| --- | --- |
| `getEligibilityForUser(email)` | Lists the accounts and permission sets a user can request, one entry per eligibility policy, and the maximum duration. |
| `getApproversForAccount(accountId)` | Lists the emails of the TEAM approvers for an account: members of the approver groups set on the account or its parent OU. |
| `createRequestOnBehalf(input)` | Creates a request for a user and returns its `id` and status fields. `username` is optional; without it, TEAM finds the user by `email`. |
| `getRequestOnBehalf(id)` | Returns the status of a request that the same client created. |
| `revokeRequestOnBehalf(id, revokedBy, comment)` | Ends an active (`in progress`) session that the same client created. `revokedBy` must be the requester or one of the request's approvers. `comment` is required when the TEAM comments setting is on. Pending and scheduled requests can't be cancelled through this API. |

TEAM approvers stay the only source of approvers. When the integration collects the approval itself, it sends approval requests to the people returned by `getApproversForAccount` and passes the approver's email in `approvedBy`. TEAM checks that the approver is a TEAM approver for the account and is not the requester, records the approver, and skips its own approval workflow. `teamRouter` checks the approver again against the approvers stored on the request, and sets the request to `error` if the check fails. TEAM still checks the request against the user's eligibility and the TEAM settings before granting access.

> TEAM can't confirm that the person named in `approvedBy` actually approved. A client with the `api/requests` scope can grant any eligible access in the name of any TEAM approver for the account, so protect its client secret like an approver's credentials. Each request records the client in `requestedBy` for audit.
{: .important}

To follow requests after creation, enable SNS notifications in TEAM settings and subscribe the integration to the notification topic, or poll `getRequestOnBehalf`.

If the `api` resource server already exists, add the `requests` scope and create a client limited to it:

```sh
aws cognito-idp update-resource-server --user-pool-id <user-pool-id> \
  --identifier api --name api \
  --scopes "ScopeName=admin,ScopeDescription=Provides Admin access to machine authentication flows" \
           "ScopeName=requests,ScopeDescription=Provides access to on-behalf access request operations only"

aws cognito-idp create-user-pool-client --user-pool-id <user-pool-id> \
  --client-name access_requests --generate-secret \
  --allowed-o-auth-flows client_credentials \
  --allowed-o-auth-scopes "api/requests" \
  --allowed-o-auth-flows-user-pool-client
```
