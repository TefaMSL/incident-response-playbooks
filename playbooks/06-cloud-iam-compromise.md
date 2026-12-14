# IR Playbook 06 — Compromised Cloud IAM Credentials (AWS / Azure)

## 1. Immediate Containment (First 10 Minutes)
- **AWS:** Deactivate compromised Access Key (`aws iam update-access-key --status Inactive`), attach an explicit Deny-All policy, and revoke STS sessions (`DateLessThan` condition).
- **Azure / Entra ID:** Revoke refresh tokens (`Revoke-MgUserSignInSession`), disable compromised Service Principal or App Registration secrets.

## 2. Scope & Persistence Investigation
- Query AWS CloudTrail (`CreateUser`, `CreateAccessKey`, `AttachUserPolicy`, `RunInstances`, `PutBucketPolicy`) over the last 7 days.
- Query Azure Activity Log & Entra Audit Logs for newly added federated credentials, Role Assignments (`Owner`/`Contributor`), or conditional access exclusions.

## 3. Recovery & Prevention
- Rotate all affected keys/secrets in Key Vault / Secrets Manager.
- Enforce short-lived OIDC / Managed Identity authentication instead of static long-lived keys.
