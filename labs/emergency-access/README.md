# Emergency access (break-glass) account

Creates a cloud-only emergency access account that follows Microsoft's guidance in [Manage emergency access accounts in Microsoft Entra ID](https://learn.microsoft.com/entra/identity/role-based-access-control/security-emergency-access).

## What the script does

`New-EmergencyAccessAccount.ps1`:

1. Creates a cloud-only user on the tenant's initial `*.onmicrosoft.com` domain, with a random 64-character password.
2. Creates (or reuses) a **role-assignable** security group, so only Global Administrators and Privileged Role Administrators can change its membership, and adds the user to it.
3. Excludes the group from **every** Conditional Access policy. Report-only policies are included too, which is harmless.
4. Assigns **Global Administrator** as an active, permanent assignment (not PIM-eligible).
5. Optionally issues a one-time **Temporary Access Pass** so you can register a passkey (FIDO2).

Each step checks what already exists, so the script can be re-run safely.

## Required modules

```powershell
Install-Module Microsoft.Graph.Authentication, Microsoft.Graph.Users, Microsoft.Graph.Groups,
  Microsoft.Graph.Identity.SignIns, Microsoft.Graph.Identity.DirectoryManagement,
  Microsoft.Graph.Identity.Governance -Scope AllUsers
```

## Required permissions

Sign in with a **Global Administrator**. The script requests these Microsoft Graph scopes:

`Domain.Read.All`, `User.ReadWrite.All`, `Group.ReadWrite.All`, `RoleManagement.ReadWrite.Directory`, `Policy.Read.All`, `Policy.ReadWrite.ConditionalAccess`, `UserAuthenticationMethod.ReadWrite.All`

Temporary Access Pass and Passkey (FIDO2) must be enabled in **Authentication methods > Policies** for the target user.

If you were already connected with fewer scopes, run `Disconnect-MgGraph` first, so the new scopes are requested at sign-in.

## Usage

```powershell
# Preview every change without applying anything
./New-EmergencyAccessAccount.ps1 -AccountName ea-adm01 -WhatIf

# Create the account and issue a TAP for passkey registration
./New-EmergencyAccessAccount.ps1 -AccountName ea-adm01 -DisplayName "EA Admin 01" -IssueTemporaryAccessPass

# Second account, same exclusion group
./New-EmergencyAccessAccount.ps1 -AccountName ea-adm02 -DisplayName "EA Admin 02" -IssueTemporaryAccessPass
```

The password (right after the user is created) and the TAP (at the end) are shown **once** on screen and never written to disk. Store the password in your vault or physical safe immediately.

## After running the script

1. In a private browser window, open `https://mysignins.microsoft.com/security-info`, sign in with the TAP and add a **Passkey** on a security key.
2. Sign in to `https://entra.microsoft.com` with the passkey and check **Sign-in logs**: the method should be passkey (FIDO2) and Conditional Access should show *Not applied*.
3. Send sign-in logs to a Log Analytics workspace and create an alert rule that fires on any sign-in by these accounts (threshold greater than 0).
4. Test sign-in at least every 90 days, and after IT staff changes.

## Design notes

- Use **at least two** emergency access accounts with independent credentials.
- Use an authentication method **different** from your regular admin accounts. For example, if admins use Microsoft Authenticator, use FIDO2 security keys for break-glass accounts.
- The account name is deliberately neutral (`ea-adm01`), so it doesn't advertise its purpose.
- Keep the accounts out of automated cleanup, inactive-user access reviews and MFA registration campaigns.
