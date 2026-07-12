#Requires -Modules Az.Accounts, Az.Resources
<#
.SYNOPSIS
    Inventories ALL privileged users in Azure RBAC (Azure Resource Manager).

.DESCRIPTION
    Companion to the Entra ID script. Covers Azure role assignments that Microsoft
    Graph cannot see:
      - Privileged admin roles at management group / subscription / resource group /
        resource scope (Owner, Contributor, User Access Administrator,
        Role Based Access Control Administrator, Reservations Administrator)
      - PIM for Azure Resources: eligible + activated (time-bound) assignments
      - Groups holding Azure roles are expanded to their members via Microsoft Graph,
        including nested groups and PIM-for-Groups (unless -SkipGroupExpansion).

    Read-only. Produces CSV files:
      Azure_PrivilegedAccess_Detail.csv       - one row per user/role/scope/path
      AllPrivilegedAzureUsers_Master.csv       - deduplicated user list, aggregated roles
      Summary.txt                              - counts and warnings

.PARAMETER OutputFolder
    Where CSVs are written. Default: .\AzurePrivilegedReport_<timestamp>

.PARAMETER AzurePrivilegedRoles
    Role names treated as privileged. Default: Owner, Contributor,
    User Access Administrator, Role Based Access Control Administrator,
    Reservations Administrator.

.PARAMETER AllAzureRoles
    Include ALL Azure RBAC roles, not only the privileged administrator roles.

.PARAMETER SkipGroupExpansion
    Do not expand groups to members (skips the Microsoft Graph dependency).
    Groups are still reported, but you won't see who is inside them.

.PARAMETER IncludeGroupOwners
    Also report OWNERS of privileged groups (they can change membership).
    Requires group expansion.

.EXAMPLE
    .\Get-PrivilegedUsers-Azure.ps1

.EXAMPLE
    .\Get-PrivilegedUsers-Azure.ps1 -SkipGroupExpansion -OutputFolder C:\Temp\AzReport

.NOTES
    Requirements:
      - Modules: Az.Accounts, Az.Resources (>= 6.5 for PIM cmdlets).
        For group expansion also: Microsoft.Graph.Authentication.
      - Azure role: Reader on the root management group (or on every subscription).
      - For group expansion: Global Reader in Entra + admin-consented Graph scopes
        Directory.Read.All, PrivilegedEligibilitySchedule.Read.AzureADGroup,
        PrivilegedAssignmentSchedule.Read.AzureADGroup.
      - PIM data requires Microsoft Entra ID P2; the script degrades gracefully without it.
#>
[CmdletBinding()]
param(
    [string]$OutputFolder = (Join-Path (Get-Location) ("AzurePrivilegedReport_{0:yyyyMMdd_HHmmss}" -f (Get-Date))),
    [string[]]$AzurePrivilegedRoles = @(
        'Owner',
        'Contributor',
        'User Access Administrator',
        'Role Based Access Control Administrator',
        'Reservations Administrator'
    ),
    [switch]$AllAzureRoles,
    [switch]$SkipGroupExpansion,
    [switch]$IncludeGroupOwners
)

# Insulate from strict variable checking inherited from the session/profile.
Set-PSDebug -Off
Set-StrictMode -Off

$ErrorActionPreference = 'Stop'
$script:Warnings    = [System.Collections.Generic.List[string]]::new()
$script:AzureRows   = [System.Collections.Generic.List[object]]::new()
$script:UserCache   = @{}
$script:GroupCache  = @{}
$script:GraphOn     = $false

function Write-Info { param([string]$Msg) Write-Host "[*] $Msg" -ForegroundColor Cyan }
function Add-ReportWarning { param([string]$Msg) Write-Warning $Msg; $script:Warnings.Add($Msg) }

#region ---------- Graph helpers (only used for group expansion) ----------------

function Invoke-GraphPaged {
    param([Parameter(Mandatory)][string]$Uri)
    $items = [System.Collections.Generic.List[object]]::new()
    $next = $Uri
    while ($next) {
        $resp = Invoke-MgGraphRequest -Method GET -Uri $next -OutputType PSObject
        if ($null -ne $resp.value) { foreach ($v in $resp.value) { $items.Add($v) } }
        $next = $resp.'@odata.nextLink'
    }
    return $items
}

function Resolve-UserInfo {
    param([Parameter(Mandatory)][string]$Id, $Seed)
    if ($script:UserCache.ContainsKey($Id)) { return $script:UserCache[$Id] }
    $u = $null
    if ($Seed -and $Seed.PSObject.Properties.Match('userPrincipalName').Count -gt 0 -and $Seed.userPrincipalName) {
        $u = [pscustomobject]@{
            Id = $Id; DisplayName = $Seed.displayName; UserPrincipalName = $Seed.userPrincipalName
            AccountEnabled = $Seed.accountEnabled; UserType = $Seed.userType
        }
    }
    elseif ($script:GraphOn) {
        try {
            $r = Invoke-MgGraphRequest -Method GET -OutputType PSObject `
                -Uri ("v1.0/users/$Id" + '?$select=id,displayName,userPrincipalName,accountEnabled,userType')
            $u = [pscustomobject]@{
                Id = $Id; DisplayName = $r.displayName; UserPrincipalName = $r.userPrincipalName
                AccountEnabled = $r.accountEnabled; UserType = $r.userType
            }
        }
        catch {
            $u = [pscustomobject]@{ Id = $Id; DisplayName = '(user not found)'; UserPrincipalName = ''; AccountEnabled = $null; UserType = '' }
        }
    }
    else {
        $u = [pscustomobject]@{ Id = $Id; DisplayName = ''; UserPrincipalName = ''; AccountEnabled = $null; UserType = '' }
    }
    $script:UserCache[$Id] = $u
    return $u
}

function Expand-PrivGroup {
    # Recursively expands a group: direct members, nested groups (cycle-safe),
    # PIM-for-Groups eligible + activated members, and optionally owners.
    param(
        [Parameter(Mandatory)][string]$GroupId,
        [Parameter(Mandatory)][string]$GroupName,
        [System.Collections.Generic.HashSet[string]]$Visited
    )
    if ($null -eq $Visited) { $Visited = [System.Collections.Generic.HashSet[string]]::new() }
    # Check the cache BEFORE the cycle check, so a group reachable by two different
    # paths (diamond nesting) returns its members instead of being mislabeled a cycle.
    if ($script:GroupCache.ContainsKey($GroupId)) { return $script:GroupCache[$GroupId] }
    if ($Visited.Contains($GroupId)) {
        Add-ReportWarning "Group nesting cycle detected at '$GroupName' ($GroupId) - branch skipped."
        return @()
    }
    [void]$Visited.Add($GroupId)

    # Verify the group still exists. Azure RBAC can reference a deleted or cross-tenant
    # group (orphaned assignment) whose id returns 404 in Graph - report it, do not crash.
    try {
        [void](Invoke-MgGraphRequest -Method GET -OutputType PSObject -Uri ("v1.0/groups/$GroupId" + '?$select=id'))
    }
    catch {
        Add-ReportWarning "Group '$GroupName' ($GroupId) not found in directory - orphaned or cross-tenant RBAC assignment. Reported without member expansion."
        $orphan = [pscustomobject]@{
            Kind = 'Group (orphaned/not found)'; Id = $GroupId; DisplayName = $GroupName; UPN = ''
            AccountEnabled = $null; UserType = ''
            MembershipType = 'Group not found in directory (deleted or external)'; MembershipEnd = $null; Path = $GroupName
        }
        $script:GroupCache[$GroupId] = @($orphan)
        return $script:GroupCache[$GroupId]
    }

    $rows = [System.Collections.Generic.List[object]]::new()

    # PIM for Groups: time-bound ACTIVE members
    $pimActive = @{}
    try {
        $f = [uri]::EscapeDataString("groupId eq '$GroupId'")
        $ai = Invoke-GraphPaged ('v1.0/identityGovernance/privilegedAccess/group/assignmentScheduleInstances?$filter=' + $f)
        foreach ($a in $ai) {
            if ($a.accessId -eq 'member' -and $a.assignmentType -eq 'Activated') { $pimActive[$a.principalId] = $a.endDateTime }
        }
    }
    catch { Write-Verbose "PIM-for-Groups assignment data unavailable for '$GroupName'." }

    # Direct USER members
    $users = Invoke-GraphPaged ("v1.0/groups/$GroupId/members/microsoft.graph.user" + '?$select=id,displayName,userPrincipalName,accountEnabled,userType')
    foreach ($m in $users) {
        $mt = 'Member'; $end = $null
        if ($pimActive.ContainsKey($m.id)) { $mt = 'PIM-Activated member (time-bound)'; $end = $pimActive[$m.id] }
        $rows.Add([pscustomobject]@{
            Kind = 'User'; Id = $m.id; DisplayName = $m.displayName; UPN = $m.userPrincipalName
            AccountEnabled = $m.accountEnabled; UserType = $m.userType
            MembershipType = $mt; MembershipEnd = $end; Path = $GroupName
        })
    }

    # Direct SERVICE PRINCIPAL members
    $sps = Invoke-GraphPaged ("v1.0/groups/$GroupId/members/microsoft.graph.servicePrincipal" + '?$select=id,displayName,accountEnabled')
    foreach ($m in $sps) {
        $rows.Add([pscustomobject]@{
            Kind = 'ServicePrincipal'; Id = $m.id; DisplayName = $m.displayName; UPN = ''
            AccountEnabled = $m.accountEnabled; UserType = ''
            MembershipType = 'Member'; MembershipEnd = $null; Path = $GroupName
        })
    }

    # NESTED group members (recurse)
    $childGroups = Invoke-GraphPaged ("v1.0/groups/$GroupId/members/microsoft.graph.group" + '?$select=id,displayName')
    foreach ($g in $childGroups) {
        foreach ($c in (Expand-PrivGroup -GroupId $g.id -GroupName $g.displayName -Visited $Visited)) {
            $rows.Add([pscustomobject]@{
                Kind = $c.Kind; Id = $c.Id; DisplayName = $c.DisplayName; UPN = $c.UPN
                AccountEnabled = $c.AccountEnabled; UserType = $c.UserType
                MembershipType = $c.MembershipType; MembershipEnd = $c.MembershipEnd
                Path = "$GroupName -> $($c.Path)"
            })
        }
    }

    # PIM for Groups: ELIGIBLE members (not in member list until activated)
    try {
        $f = [uri]::EscapeDataString("groupId eq '$GroupId'")
        $ei = Invoke-GraphPaged ('v1.0/identityGovernance/privilegedAccess/group/eligibilityScheduleInstances?$filter=' + $f + '&$expand=principal')
        foreach ($e in $ei) {
            $isOwner = ($e.accessId -eq 'owner')
            if ($isOwner -and -not $IncludeGroupOwners) { continue }
            $p = $e.principal
            switch -Wildcard ($p.'@odata.type') {
                '*.user' {
                    $u = Resolve-UserInfo -Id $p.id -Seed $p
                    $mt = if ($isOwner) { 'PIM-Eligible group OWNER (activation required)' } else { 'PIM-Eligible member (activation required)' }
                    $rows.Add([pscustomobject]@{
                        Kind = 'User'; Id = $u.Id; DisplayName = $u.DisplayName; UPN = $u.UserPrincipalName
                        AccountEnabled = $u.AccountEnabled; UserType = $u.UserType
                        MembershipType = $mt; MembershipEnd = $e.endDateTime; Path = $GroupName
                    })
                }
                '*.group' {
                    foreach ($c in (Expand-PrivGroup -GroupId $p.id -GroupName $p.displayName -Visited $Visited)) {
                        $rows.Add([pscustomobject]@{
                            Kind = $c.Kind; Id = $c.Id; DisplayName = $c.DisplayName; UPN = $c.UPN
                            AccountEnabled = $c.AccountEnabled; UserType = $c.UserType
                            MembershipType = "Via PIM-eligible nested group: $($c.MembershipType)"
                            MembershipEnd = $e.endDateTime; Path = "$GroupName -(PIM eligible)-> $($c.Path)"
                        })
                    }
                }
                '*.servicePrincipal' {
                    $rows.Add([pscustomobject]@{
                        Kind = 'ServicePrincipal'; Id = $p.id; DisplayName = $p.displayName; UPN = ''
                        AccountEnabled = $null; UserType = ''
                        MembershipType = 'PIM-Eligible member (activation required)'; MembershipEnd = $e.endDateTime; Path = $GroupName
                    })
                }
            }
        }
    }
    catch { Write-Verbose "PIM-for-Groups eligibility data unavailable for '$GroupName'." }

    # Group OWNERS
    if ($IncludeGroupOwners) {
        try {
            $owners = Invoke-GraphPaged ("v1.0/groups/$GroupId/owners/microsoft.graph.user" + '?$select=id,displayName,userPrincipalName,accountEnabled,userType')
            foreach ($o in $owners) {
                $rows.Add([pscustomobject]@{
                    Kind = 'User'; Id = $o.id; DisplayName = $o.displayName; UPN = $o.userPrincipalName
                    AccountEnabled = $o.accountEnabled; UserType = $o.userType
                    MembershipType = 'Group OWNER (can modify membership)'; MembershipEnd = $null; Path = $GroupName
                })
            }
        }
        catch { Write-Verbose "Could not read owners of '$GroupName'." }
    }

    $script:GroupCache[$GroupId] = $rows
    return $rows
}

#endregion

#region ---------- Row builders ------------------------------------------------

function Get-EffectiveAccess {
    param([string]$State, [string]$MembershipType)
    if ($State -like 'Eligible*' -or $MembershipType -like '*Eligible*') { return 'Requires PIM activation' }
    if ($State -like '*PIM-activated*' -or $MembershipType -like '*Activated*') { return 'Time-bound (currently active)' }
    if ($MembershipType -like '*OWNER*') { return 'Indirect (group owner)' }
    return 'Standing access'
}

function Get-ScopeLevel {
    param([string]$Scope)
    if ($Scope -eq '/') { return 'Root' }
    if ($Scope -like '/providers/Microsoft.Management/managementGroups/*') { return 'ManagementGroup' }
    if ($Scope -match '^/subscriptions/[^/]+$') { return 'Subscription' }
    if ($Scope -match '/resourceGroups/[^/]+$') { return 'ResourceGroup' }
    return 'Resource'
}

function Add-AzureRows {
    param($RoleName, $Scope, $Subscription, $State, $PrincipalId, $PrincipalType, $DisplayNameSeed, $SignInName, $EndDateTime)
    $ptype = $PrincipalType
    if ([string]::IsNullOrEmpty($ptype) -or $ptype -eq 'Unknown') { $ptype = 'Unknown' }
    $lvl = Get-ScopeLevel -Scope $Scope
    switch ($ptype) {
        'User' {
            $u = Resolve-UserInfo -Id $PrincipalId
            $upn = if ($u.UserPrincipalName) { $u.UserPrincipalName } else { $SignInName }
            $dn  = if ($u.DisplayName) { $u.DisplayName } else { $DisplayNameSeed }
            $script:AzureRows.Add([pscustomobject]@{
                Source = 'Azure RBAC'; RoleName = $RoleName; AssignmentState = $State
                EffectiveAccess = (Get-EffectiveAccess -State $State -MembershipType '')
                PrincipalType = 'User'; DisplayName = $dn; UserPrincipalName = $upn
                ObjectId = $PrincipalId; AccountEnabled = $u.AccountEnabled; UserType = $u.UserType
                AssignmentVia = 'Direct'; MembershipDetail = ''
                Scope = $Scope; ScopeLevel = $lvl; Subscription = $Subscription; EndDateTime = $EndDateTime
            })
        }
        'Group' {
            if ($SkipGroupExpansion -or -not $script:GraphOn) {
                $script:AzureRows.Add([pscustomobject]@{
                    Source = 'Azure RBAC'; RoleName = $RoleName; AssignmentState = $State
                    EffectiveAccess = (Get-EffectiveAccess -State $State -MembershipType '')
                    PrincipalType = 'Group (NOT expanded)'; DisplayName = $DisplayNameSeed; UserPrincipalName = ''
                    ObjectId = $PrincipalId; AccountEnabled = $null; UserType = ''
                    AssignmentVia = 'Direct group assignment'; MembershipDetail = 'Members not expanded'
                    Scope = $Scope; ScopeLevel = $lvl; Subscription = $Subscription; EndDateTime = $EndDateTime
                })
            }
            else {
                $gname = $DisplayNameSeed
                if (-not $gname) {
                    try { $gname = (Invoke-MgGraphRequest -Method GET -OutputType PSObject -Uri ("v1.0/groups/$PrincipalId" + '?$select=displayName')).displayName }
                    catch { $gname = "(group $PrincipalId)" }
                }
                foreach ($r in (Expand-PrivGroup -GroupId $PrincipalId -GroupName $gname)) {
                    $end = if ($r.MembershipEnd) { $r.MembershipEnd } else { $EndDateTime }
                    $script:AzureRows.Add([pscustomobject]@{
                        Source = 'Azure RBAC'; RoleName = $RoleName; AssignmentState = $State
                        EffectiveAccess = (Get-EffectiveAccess -State $State -MembershipType $r.MembershipType)
                        PrincipalType = $r.Kind; DisplayName = $r.DisplayName; UserPrincipalName = $r.UPN
                        ObjectId = $r.Id; AccountEnabled = $r.AccountEnabled; UserType = $r.UserType
                        AssignmentVia = "Group: $($r.Path)"; MembershipDetail = $r.MembershipType
                        Scope = $Scope; ScopeLevel = $lvl; Subscription = $Subscription; EndDateTime = $end
                    })
                }
            }
        }
        'ServicePrincipal' {
            $script:AzureRows.Add([pscustomobject]@{
                Source = 'Azure RBAC'; RoleName = $RoleName; AssignmentState = $State
                EffectiveAccess = (Get-EffectiveAccess -State $State -MembershipType '')
                PrincipalType = 'ServicePrincipal'; DisplayName = $DisplayNameSeed; UserPrincipalName = ''
                ObjectId = $PrincipalId; AccountEnabled = $null; UserType = ''
                AssignmentVia = 'Direct'; MembershipDetail = ''
                Scope = $Scope; ScopeLevel = $lvl; Subscription = $Subscription; EndDateTime = $EndDateTime
            })
        }
        default {
            $script:AzureRows.Add([pscustomobject]@{
                Source = 'Azure RBAC'; RoleName = $RoleName; AssignmentState = $State
                EffectiveAccess = (Get-EffectiveAccess -State $State -MembershipType '')
                PrincipalType = "Unknown/Orphaned ($ptype)"; DisplayName = $DisplayNameSeed; UserPrincipalName = $SignInName
                ObjectId = $PrincipalId; AccountEnabled = $null; UserType = ''
                AssignmentVia = 'Direct'; MembershipDetail = ''
                Scope = $Scope; ScopeLevel = $lvl; Subscription = $Subscription; EndDateTime = $EndDateTime
            })
        }
    }
}

function Test-AzRolePrivileged { param([string]$Name) return ($AllAzureRoles -or ($AzurePrivilegedRoles -contains $Name)) }

#endregion

#region ---------- Connect -----------------------------------------------------

Write-Info 'Connecting to Azure...'
if (-not (Get-AzContext)) { Connect-AzAccount | Out-Null }
$azCtx = Get-AzContext
Write-Info "Connected to Azure tenant $($azCtx.Tenant.Id) as $($azCtx.Account.Id)"

if (-not $SkipGroupExpansion) {
    if (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication) {
        try {
            if (-not (Get-MgContext)) {
                Write-Info 'Connecting to Microsoft Graph for group expansion...'
                Connect-MgGraph -Scopes 'Directory.Read.All','PrivilegedEligibilitySchedule.Read.AzureADGroup','PrivilegedAssignmentSchedule.Read.AzureADGroup' -NoWelcome
            }
            $script:GraphOn = $true
        }
        catch { Add-ReportWarning "Could not connect to Microsoft Graph - groups will be reported but NOT expanded. $($_.Exception.Message)" }
    }
    else {
        Add-ReportWarning 'Microsoft.Graph.Authentication not installed - groups will be reported but NOT expanded. Install-Module Microsoft.Graph.Authentication, or run with -SkipGroupExpansion to silence this.'
    }
}

#endregion

#region ---------- Enumerate scopes --------------------------------------------

$subs = @(Get-AzSubscription -TenantId $azCtx.Tenant.Id -ErrorAction SilentlyContinue)
Write-Info "Found $($subs.Count) subscription(s)."
$mgs = @()
try { $mgs = @(Get-AzManagementGroup -ErrorAction Stop) }
catch { Add-ReportWarning 'Cannot list management groups (need Reader on root MG). MG-only assignments may be missed; inherited ones still appear per subscription.' }

$allScopes = @()
foreach ($mg in $mgs) { $allScopes += $mg.Id }
foreach ($s in $subs) { $allScopes += "/subscriptions/$($s.Id)" }

# Role definition id -> name map (for PIM instances that return only the id)
$azRoleDefMap = @{}
try {
    if ($subs.Count -gt 0) { Set-AzContext -SubscriptionId $subs[0].Id -TenantId $azCtx.Tenant.Id | Out-Null }
    foreach ($rd in Get-AzRoleDefinition) { $azRoleDefMap[$rd.Id.ToString().ToLower()] = $rd.Name }
}
catch { Add-ReportWarning "Could not build Azure role definition map: $($_.Exception.Message)" }

# PIM for Azure Resources availability
$pimAzCmdlets = (Get-Command Get-AzRoleEligibilityScheduleInstance -ErrorAction SilentlyContinue) -and
                (Get-Command Get-AzRoleAssignmentScheduleInstance  -ErrorAction SilentlyContinue)
if (-not $pimAzCmdlets) {
    Add-ReportWarning 'Az.Resources lacks PIM cmdlets (need >= 6.5). Azure PIM eligible assignments will be missed. Update-Module Az.Resources'
}

#endregion

#region ---------- 1. PIM activation annotation map ----------------------------

$azPimMap = @{}
if ($pimAzCmdlets) {
    Write-Info 'Reading PIM for Azure Resources assignment schedule instances...'
    foreach ($scope in $allScopes) {
        try {
            foreach ($i in @(Get-AzRoleAssignmentScheduleInstance -Scope $scope -ErrorAction Stop)) {
                $rdGuid = ($i.RoleDefinitionId -split '/')[-1].ToLower()
                $k = "$($i.PrincipalId)|$rdGuid|$($i.Scope.ToLower())"
                if (-not $azPimMap.ContainsKey($k)) { $azPimMap[$k] = $i }
            }
        }
        catch { Write-Verbose "No PIM assignment data at scope $scope." }
    }
}

#endregion

#region ---------- 2. Active role assignments ----------------------------------

Write-Info 'Reading Azure role assignments per subscription...'
$seenRA = @{}
foreach ($sub in $subs) {
    try {
        Set-AzContext -SubscriptionId $sub.Id -TenantId $azCtx.Tenant.Id | Out-Null
        $ras = @(Get-AzRoleAssignment)   # whole subscription: sub + RGs + resources + inherited MG/root
    }
    catch { Add-ReportWarning "Cannot read role assignments in subscription '$($sub.Name)': $($_.Exception.Message)"; continue }

    foreach ($ra in $ras) {
        if (-not (Test-AzRolePrivileged -Name $ra.RoleDefinitionName)) { continue }
        if ($seenRA.ContainsKey($ra.RoleAssignmentId)) { continue }
        $seenRA[$ra.RoleAssignmentId] = $true

        $state = 'Active (permanent)'; $end = $null
        $k = "$($ra.ObjectId)|$($ra.RoleDefinitionId.ToString().ToLower())|$($ra.Scope.ToLower())"
        if ($azPimMap.ContainsKey($k)) {
            $i = $azPimMap[$k]
            if ($i.AssignmentType -eq 'Activated') { $state = 'Active (PIM-activated)' }
            $end = $i.EndDateTime
        }
        Add-AzureRows -RoleName $ra.RoleDefinitionName -Scope $ra.Scope -Subscription $sub.Name `
            -State $state -PrincipalId $ra.ObjectId -PrincipalType $ra.ObjectType `
            -DisplayNameSeed $ra.DisplayName -SignInName $ra.SignInName -EndDateTime $end
    }
}

# Management-group-scope assignments (covers MGs with no subscriptions underneath)
foreach ($mg in $mgs) {
    try { $ras = @(Get-AzRoleAssignment -Scope $mg.Id) } catch { continue }
    foreach ($ra in $ras) {
        if (-not (Test-AzRolePrivileged -Name $ra.RoleDefinitionName)) { continue }
        if ($seenRA.ContainsKey($ra.RoleAssignmentId)) { continue }
        $seenRA[$ra.RoleAssignmentId] = $true
        Add-AzureRows -RoleName $ra.RoleDefinitionName -Scope $ra.Scope -Subscription '(management group)' `
            -State 'Active (permanent)' -PrincipalId $ra.ObjectId -PrincipalType $ra.ObjectType `
            -DisplayNameSeed $ra.DisplayName -SignInName $ra.SignInName -EndDateTime $null
    }
}
Write-Info "Kept $($seenRA.Count) unique privileged Azure role assignments."

#endregion

#region ---------- 3. PIM ELIGIBLE assignments ---------------------------------

if ($pimAzCmdlets) {
    Write-Info 'Reading PIM ELIGIBLE Azure role assignments...'
    $seenElig = @{}
    foreach ($scope in $allScopes) {
        $eis = @()
        try { $eis = @(Get-AzRoleEligibilityScheduleInstance -Scope $scope -ErrorAction Stop) }
        catch { Write-Verbose "No PIM eligibility data at scope $scope."; continue }
        foreach ($ei in $eis) {
            $rdGuid = ($ei.RoleDefinitionId -split '/')[-1].ToLower()
            $roleName = $azRoleDefMap[$rdGuid]
            if (-not $roleName) { $roleName = "(role $rdGuid)" }
            if (-not (Test-AzRolePrivileged -Name $roleName)) { continue }
            $k = "$($ei.PrincipalId)|$rdGuid|$($ei.Scope.ToLower())"
            if ($seenElig.ContainsKey($k)) { continue }
            $seenElig[$k] = $true
            $subName = ''
            if ($ei.Scope -match '^/subscriptions/([^/]+)') {
                $sid = $Matches[1]
                $subName = ($subs | Where-Object Id -eq $sid | Select-Object -First 1).Name
            }
            Add-AzureRows -RoleName $roleName -Scope $ei.Scope -Subscription $subName `
                -State 'Eligible (PIM)' -PrincipalId $ei.PrincipalId -PrincipalType $ei.PrincipalType `
                -DisplayNameSeed $null -SignInName '' -EndDateTime $ei.EndDateTime
        }
    }
    Write-Info "Kept $($seenElig.Count) unique privileged eligible Azure assignments."
}

#endregion

#region ---------- 4. Output ---------------------------------------------------

New-Item -Path $OutputFolder -ItemType Directory -Force | Out-Null
$azureCsv   = Join-Path $OutputFolder 'Azure_PrivilegedAccess_Detail.csv'
$masterCsv  = Join-Path $OutputFolder 'AllPrivilegedAzureUsers_Master.csv'
$summaryTxt = Join-Path $OutputFolder 'Summary.txt'

if (@($script:AzureRows).Count -gt 0) {
    $script:AzureRows | Sort-Object RoleName, Scope, DisplayName | Export-Csv -Path $azureCsv -NoTypeInformation -Encoding UTF8
}
else { Set-Content -Path $azureCsv -Value '# no privileged Azure role assignments found' -Encoding UTF8 }

# Deduplicated master user list
$userRows = @($script:AzureRows | Where-Object { $_.PrincipalType -eq 'User' })
$master = foreach ($grp in ($userRows | Group-Object ObjectId)) {
    $first = $grp.Group | Select-Object -First 1
    $roles = @($grp.Group | ForEach-Object { "$($_.RoleName) @ $($_.Scope) [$($_.AssignmentState); $($_.AssignmentVia)]" } | Sort-Object -Unique)
    [pscustomobject]@{
        UserPrincipalName = $first.UserPrincipalName
        DisplayName       = $first.DisplayName
        ObjectId          = $grp.Name
        AccountEnabled    = $first.AccountEnabled
        UserType          = $first.UserType
        HasStandingAccess = $(if (@($grp.Group | Where-Object EffectiveAccess -eq 'Standing access').Count -gt 0) { 'Yes' } else { 'No (PIM/owner only)' })
        AzureRoleCount    = $roles.Count
        AzureRoles        = ($roles -join ' ; ')
    }
}
if (@($master).Count -gt 0) {
    $master | Sort-Object DisplayName | Export-Csv -Path $masterCsv -NoTypeInformation -Encoding UTF8
}
else { Set-Content -Path $masterCsv -Value '# no privileged Azure users found' -Encoding UTF8 }

$disabled = @($master | Where-Object { $_.AccountEnabled -eq $false })
$guests   = @($master | Where-Object { $_.UserType -eq 'Guest' })
$spRows   = @($script:AzureRows | Where-Object { $_.PrincipalType -eq 'ServicePrincipal' } | Sort-Object ObjectId -Unique)
$unexp    = @($script:AzureRows | Where-Object { $_.PrincipalType -eq 'Group (NOT expanded)' })

$summary = @"
Azure RBAC Privileged Access Report - $(Get-Date -Format 'yyyy-MM-dd HH:mm')
Azure tenant: $($azCtx.Tenant.Id)
Role set: $(if ($AllAzureRoles) {'ALL RBAC roles'} else {$AzurePrivilegedRoles -join ', '})
Group expansion: $(if ($SkipGroupExpansion) {'DISABLED (-SkipGroupExpansion)'} elseif ($script:GraphOn) {'ON (via Microsoft Graph)'} else {'UNAVAILABLE (groups not expanded)'})
Subscriptions scanned: $($subs.Count)  |  Management groups: $($mgs.Count)

Unique privileged USERS (master list) : $(@($master).Count)
  - with standing (permanent) access  : $(@($master | Where-Object HasStandingAccess -eq 'Yes').Count)
  - PIM-managed / indirect only       : $(@($master | Where-Object HasStandingAccess -ne 'Yes').Count)
  - DISABLED accounts (review!)       : $($disabled.Count)$(if ($disabled.Count) { ' -> ' + (($disabled | ForEach-Object UserPrincipalName) -join ', ') })
  - Guest accounts (review!)          : $($guests.Count)$(if ($guests.Count) { ' -> ' + (($guests | ForEach-Object UserPrincipalName) -join ', ') })
Privileged SERVICE PRINCIPALS         : $($spRows.Count) (see detail CSV)
Groups reported but NOT expanded      : $($unexp.Count)
Azure detail rows                     : $($script:AzureRows.Count)

Warnings:
$(if ($script:Warnings.Count) { ($script:Warnings | ForEach-Object { " - $_" }) -join "`r`n" } else { ' (none)' })
"@
$summary | Set-Content -Path $summaryTxt -Encoding UTF8

Write-Host ''
Write-Host $summary
Write-Info "Report written to: $OutputFolder"

#endregion
