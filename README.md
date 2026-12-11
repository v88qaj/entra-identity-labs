# entra-identity-labs

Hands-on Microsoft Entra ID and Active Directory labs with reusable Microsoft Graph PowerShell scripts: emergency access, Conditional Access, hybrid identity, PIM and identity governance. Parameterized, idempotent, `-WhatIf`-safe, no tenant data.

## Why this repo

Each lab turns a Microsoft Learn recommendation into a script you can run, re-run and audit. Every script is built and tested in a dedicated lab tenant, and each lab links to the Microsoft Learn page it is based on.

## Prerequisites

- PowerShell 7.4 or later
- Microsoft Graph PowerShell SDK

  ```powershell
  Install-Module Microsoft.Graph -Scope CurrentUser
  ```

- An account with the Entra roles listed in each lab's README

## Labs

| Lab | What it does | Learn reference |
|-----|--------------|-----------------|
| [Emergency access](labs/emergency-access/) | Creates a cloud-only break-glass account with a permanent Global Administrator assignment, a role-assignable exclusion group and Conditional Access exclusions | [Manage emergency access accounts](https://learn.microsoft.com/entra/identity/role-based-access-control/security-emergency-access) |

## Conventions

- **Microsoft Graph PowerShell only.** No MSOnline or AzureAD modules (both retired).
- **Safe by default.** Every script that changes the tenant supports `-WhatIf` and `-Confirm`.
- **Idempotent.** Re-running a script detects existing objects instead of duplicating them.
- **No tenant data.** No tenant IDs, domains, UPNs or secrets are hard-coded or committed. Pass them as parameters.
- **Test first.** Run everything in a lab or test tenant before production.

## Disclaimer

These scripts are provided as-is, without warranty, under the [MIT License](LICENSE). Review each script and adapt it to your environment before use.
