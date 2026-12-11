#Requires -Version 7.4
#Requires -Modules Microsoft.Graph.Authentication, Microsoft.Graph.Users, Microsoft.Graph.Groups, Microsoft.Graph.Identity.SignIns, Microsoft.Graph.Identity.DirectoryManagement, Microsoft.Graph.Identity.Governance

<#
.SYNOPSIS
    Creates a cloud-only emergency access (break-glass) account in Microsoft Entra ID.

.DESCRIPTION
    Follows the guidance in "Manage emergency access accounts in Microsoft Entra ID":
      1. Creates a cloud-only user on the tenant's initial *.onmicrosoft.com domain.
      2. Creates or reuses a role-assignable security group and adds the user to it.
      3. Excludes that group from every Conditional Access policy.
      4. Assigns Global Administrator as an active, permanent assignment.
      5. Optionally issues a one-time Temporary Access Pass for passkey (FIDO2) registration.

    Every step is idempotent: existing objects are detected and reused.
    Supports -WhatIf and -Confirm.

.PARAMETER AccountName
    Mail nickname and UPN prefix of the account, for example "ea-adm01".

.PARAMETER DisplayName
    Display name of the account. Defaults to AccountName.

.PARAMETER GroupName
    Name of the role-assignable exclusion group. Defaults to "EmergencyAccess".

.PARAMETER UsageLocation
    Two-letter ISO country code. Defaults to "US".

.PARAMETER IssueTemporaryAccessPass
    Issues a one-time Temporary Access Pass, valid for TapLifetimeMinutes.

.PARAMETER TapLifetimeMinutes
    Lifetime of the Temporary Access Pass, in minutes. Defaults to 60.

.EXAMPLE
    ./New-EmergencyAccessAccount.ps1 -AccountName ea-adm01 -WhatIf

.EXAMPLE
    ./New-EmergencyAccessAccount.ps1 -AccountName ea-adm01 -DisplayName "EA Admin 01" -IssueTemporaryAccessPass

.NOTES
    Author     : v88qaj (https://github.com/v88qaj)
    Repository : https://github.com/v88qaj/entra-identity-labs
    License    : MIT

.LINK
    https://learn.microsoft.com/entra/identity/role-based-access-control/security-emergency-access
#>

# Write-Host is intentional: interactive, colored console output, and secrets are
# shown on screen only, never sent down the pipeline where they could be captured.
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '',
    Justification = 'Interactive script; secrets must not reach the pipeline.')]
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$')]
    [string] $AccountName,

    [string] $DisplayName,

    [string] $GroupName = 'EmergencyAccess',

    [ValidatePattern('^[A-Z]{2}$')]
    [string] $UsageLocation = 'US',

    [switch] $IssueTemporaryAccessPass,

    [ValidateRange(10, 480)]
    [int] $TapLifetimeMinutes = 60
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Well-known template ID of the Global Administrator role (identical in every tenant)
$GlobalAdminRoleId = '62e90394-69f5-4237-9190-012177145e10'

if (-not $DisplayName) { $DisplayName = $AccountName }

function Get-RandomPassword {
    # Cryptographically random password; excludes look-alike characters (0/O, 1/l/I)
    param([int] $Length = 64)
    $chars = [char[]]'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_=+'
    -join (1..$Length | ForEach-Object {
        $chars[[System.Security.Cryptography.RandomNumberGenerator]::GetInt32($chars.Length)]
    })
}

# --- Connect -----------------------------------------------------------------
$scopes = @(
    'Domain.Read.All'
    'User.ReadWrite.All'
    'Group.ReadWrite.All'
    'RoleManagement.ReadWrite.Directory'
    'Policy.Read.All'
    'Policy.ReadWrite.ConditionalAccess'
    'UserAuthenticationMethod.ReadWrite.All'
)
Connect-MgGraph -Scopes $scopes -NoWelcome

# Use the initial *.onmicrosoft.com domain: never federated, never removed
$domain = Get-MgDomain -All | Where-Object IsInitial | Select-Object -ExpandProperty Id
if (-not $domain) {
    throw 'Could not read the initial *.onmicrosoft.com domain. Check that the Domain.Read.All scope was granted.'
}
$upn    = "$AccountName@$domain"
Write-Verbose "Target UPN: $upn"

# --- 1. User -----------------------------------------------------------------
$user = Get-MgUser -Filter "userPrincipalName eq '$upn'" -ErrorAction SilentlyContinue
$password = $null

if ($user) {
    Write-Host "User already exists: $upn" -ForegroundColor Yellow
}
elseif ($PSCmdlet.ShouldProcess($upn, 'Create cloud-only emergency access user')) {
    $password = Get-RandomPassword
    $user = New-MgUser -DisplayName $DisplayName -UserPrincipalName $upn -MailNickname $AccountName `
        -AccountEnabled -UsageLocation $UsageLocation `
        -PasswordProfile @{ Password = $password; ForceChangePasswordNextSignIn = $false }
    Write-Host "Created user: $upn" -ForegroundColor Green
    # Show the password immediately: if a later step fails, it is not lost
    Write-Host "`n=== Store this password now. It will not be shown again. ===" -ForegroundColor Cyan
    Write-Host "Password : $password`n"
}

# --- 2. Role-assignable exclusion group --------------------------------------
$group = Get-MgGroup -Filter "displayName eq '$GroupName'" -ErrorAction SilentlyContinue | Select-Object -First 1

if ($group -and -not $group.IsAssignableToRole) {
    Write-Warning "Group '$GroupName' exists but is not role-assignable. Its membership is not protected. Consider recreating it."
}

if (-not $group -and $PSCmdlet.ShouldProcess($GroupName, 'Create role-assignable security group')) {
    $group = New-MgGroup -DisplayName $GroupName -MailEnabled:$false -MailNickname $GroupName `
        -SecurityEnabled -IsAssignableToRole `
        -Description 'Emergency access accounts. Excluded from all Conditional Access policies.'
    Write-Host "Created group: $GroupName" -ForegroundColor Green
}

if ($user -and $group) {
    $isMember = Get-MgGroupMember -GroupId $group.Id -All | Where-Object Id -eq $user.Id
    if (-not $isMember -and $PSCmdlet.ShouldProcess("$upn -> $GroupName", 'Add group member')) {
        New-MgGroupMember -GroupId $group.Id -DirectoryObjectId $user.Id
        Write-Host "Added $upn to $GroupName" -ForegroundColor Green
    }
}

# --- 3. Conditional Access exclusions ----------------------------------------
if ($group) {
    foreach ($policy in Get-MgIdentityConditionalAccessPolicy -All) {
        $excluded = @($policy.Conditions.Users.ExcludeGroups)
        if ($excluded -contains $group.Id) {
            Write-Verbose "Already excluded: $($policy.DisplayName)"
            continue
        }
        if ($PSCmdlet.ShouldProcess($policy.DisplayName, "Exclude group '$GroupName'")) {
            try {
                Update-MgIdentityConditionalAccessPolicy -ConditionalAccessPolicyId $policy.Id -BodyParameter @{
                    conditions = @{ users = @{ excludeGroups = @($excluded + $group.Id) } }
                }
                Write-Host "Excluded from CA policy: $($policy.DisplayName)" -ForegroundColor Green
            }
            catch {
                Write-Warning "Could not update '$($policy.DisplayName)': $($_.Exception.Message)"
            }
        }
    }
}

# --- 4. Global Administrator, active and permanent ---------------------------
if ($user) {
    $assignment = Get-MgRoleManagementDirectoryRoleAssignment -All `
        -Filter "principalId eq '$($user.Id)' and roleDefinitionId eq '$GlobalAdminRoleId'"

    if ($assignment) {
        Write-Host 'Global Administrator already assigned' -ForegroundColor Yellow
    }
    elseif ($PSCmdlet.ShouldProcess($upn, 'Assign Global Administrator (active, permanent)')) {
        New-MgRoleManagementDirectoryRoleAssignment -PrincipalId $user.Id -DirectoryScopeId '/' `
            -RoleDefinitionId $GlobalAdminRoleId | Out-Null
        Write-Host 'Assigned Global Administrator (active, permanent)' -ForegroundColor Green
    }
}

# --- 5. Temporary Access Pass ------------------------------------------------
$tap = $null
if ($IssueTemporaryAccessPass -and $user -and
    $PSCmdlet.ShouldProcess($upn, "Issue one-time Temporary Access Pass ($TapLifetimeMinutes min)")) {
    $tap = New-MgUserAuthenticationTemporaryAccessPassMethod -UserId $user.Id -BodyParameter @{
        lifetimeInMinutes = $TapLifetimeMinutes
        isUsableOnce      = $true
    }
}

# --- TAP: shown once, never written to disk ---------------------------------
if ($tap) {
    Write-Host "`n=== Store this TAP now. It will not be shown again. ===" -ForegroundColor Cyan
    Write-Host "TAP      : $($tap.TemporaryAccessPass)  (expires in $TapLifetimeMinutes min, single use)"
    Write-Host "Next     : register a passkey at https://mysignins.microsoft.com/security-info`n" -ForegroundColor Cyan
}
