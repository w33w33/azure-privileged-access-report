# Azure RBAC Privileged Users Report

A read-only PowerShell script that inventories **all privileged users in Azure RBAC** (Azure Resource Manager) and exports them to CSV. It follows every assignment path — direct role assignments, PIM for Azure Resources (eligible + activated), and access inherited through groups (nested groups and PIM for Groups) — across your whole resource hierarchy, so nobody with privileged access is missed.

> Looking for **Entra ID directory roles** (Global Admin, User Admin, etc.)? That's a separate concern handled by the companion script `Get-PrivilegedUsers.ps1`. Azure RBAC and Entra roles are two different access systems — this repo covers the Azure/resource side.

## What it finds

| Path | How it's captured |
|---|---|
| Direct Azure role assignment | `Get-AzRoleAssignment` at every scope |
| Management group / subscription / resource group / resource scope | Scanned per subscription (inherited assignments included) + per management group |
| PIM for Azure Resources — activated | `Get-AzRoleAssignmentScheduleInstance` (flagged as time-bound vs permanent) |
| PIM for Azure Resources — eligible | `Get-AzRoleEligibilityScheduleInstance` |
| Role held by a group | Group members expanded via Microsoft Graph |
| Nested groups | Recursive, cycle-safe, full path recorded (`GroupA -> GroupB`) |
| PIM for Groups | Eligible + time-bound members of privileged groups (incl. nested) |

Default privileged roles: **Owner, Contributor, User Access Administrator, Role Based Access Control Administrator, Reservations Administrator**. Use `-AllAzureRoles` to include every role.

## Requirements

| Requirement | Detail |
|---|---|
| **PowerShell** | Windows PowerShell 5.1, or PowerShell 7+ |
| **Modules** | `Az.Accounts` and `Az.Resources` (**Az.Resources ≥ 6.5** for the PIM cmdlets). For group expansion also `Microsoft.Graph.Authentication`. |
| **Azure role** | **Reader on the root management group** (or Reader on each subscription). Reader inherits down, so one grant at root covers everything. |
| **For group expansion** | **Global Reader** in Entra + admin-consented Graph scopes `Directory.Read.All`, `PrivilegedEligibilitySchedule.Read.AzureADGroup`, `PrivilegedAssignmentSchedule.Read.AzureADGroup`. |
| **License** | Microsoft Entra ID **P2** for PIM data. Without it the script still runs and warns that PIM data was skipped. |

### About the permissions

Two access systems are involved. **Azure RBAC Reader** controls what resource assignments you can see; **Microsoft Graph** is used only to expand groups into their members. If you don't need member lists, add `-SkipGroupExpansion` and the Graph dependency disappears entirely — groups are still reported, just not expanded.

If you can't get Reader at the root management group, the script still works on every subscription you *can* read (inherited management-group assignments show up there too); it only misses roles assigned directly on management groups that have no readable subscription beneath them, and it warns when that happens.

## Setup

Install the modules (one time):

```powershell
Install-Module Az.Accounts, Az.Resources -Scope CurrentUser
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser   # only if you want group expansion
```

## Usage

```powershell
# 1. Sign in to Azure (opens a browser). Use -UseDeviceAuthentication on a headless/remote box.
Connect-AzAccount

# 2. Run the script (it will also prompt for Microsoft Graph sign-in if group expansion is on)
.\Get-PrivilegedUsers-Azure.ps1
```

If Windows blocks the script ("not digitally signed"), unblock it first or bypass for one run:

```powershell
Unblock-File .\Get-PrivilegedUsers-Azure.ps1
# or:
powershell -ExecutionPolicy Bypass -File .\Get-PrivilegedUsers-Azure.ps1
```

### Options

| Parameter | What it does |
|---|---|
| *(none)* | Default: the five privileged admin roles listed above |
| `-AllAzureRoles` | Include **every** Azure RBAC role, not just the privileged ones |
| `-SkipGroupExpansion` | Report groups without expanding members (no Microsoft Graph needed) |
| `-IncludeGroupOwners` | Also report owners of privileged groups (they can change membership) |
| `-AzurePrivilegedRoles <names>` | Override the privileged-role list |
| `-OutputFolder <path>` | Where to write the CSVs (default: a timestamped folder in the current directory) |

Example:

```powershell
.\Get-PrivilegedUsers-Azure.ps1 -SkipGroupExpansion -OutputFolder C:\Temp\AzReport
```

## Output

A timestamped folder containing:

| File | Contents |
|---|---|
| **AllPrivilegedAzureUsers_Master.csv** | One row per unique user, with aggregated roles + scopes, standing-vs-PIM access, and disabled/guest flags. **Start here.** |
| **Azure_PrivilegedAccess_Detail.csv** | One row per user/role/scope, showing the exact scope (`ScopeLevel`), subscription, and how each user got the role (`Direct` or `Group: A -> B`). |
| **Summary.txt** | Counts and warnings (disabled privileged accounts, guests, orphaned group assignments, MG visibility gaps). |

## Notes

- Service principals with privileged roles appear in the detail CSV (not the user master list) — worth reviewing too.
- An RBAC assignment pointing at a **deleted or cross-tenant group** is reported as `Group (orphaned/not found)` — exactly the kind of stale privileged access an audit should flag for cleanup.
- Broad groups holding roles mean one Graph call per unique member, so runtime scales with membership.
- PIM eligible/activated data requires Az.Resources ≥ 6.5; the script warns and continues without it.

## Security

**Never commit the generated report folders** — they list your real privileged accounts. The included `.gitignore` already excludes them.

## Usage rights

Free for anyone to use, modify, and share.
