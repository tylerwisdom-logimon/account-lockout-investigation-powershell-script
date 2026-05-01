<#
.SYNOPSIS
    Automated Active Directory account lockout source investigation tool.

.DESCRIPTION
    Traces the full chain of an AD account lockout from domain controllers to the
    originating source machine, identifying the exact process, logon type, and
    component responsible for generating bad-password attempts.

    The script performs the following phases:

      Phase 0: Pre-flight checks (AD module, domain/DC discovery, account validation,
               lockout policy query, account name parsing for UPN/DOMAIN\user formats).

      Phase 1: Queries all domain controllers for the account's lockout attributes
               (badPwdCount, badPasswordTime, lockoutTime) to identify which DC
               recorded the lockout and the current account status.

      Phase 2: Searches the PDC Emulator (or all DCs with -SearchAllDCs) for
               account lockout events (Event ID 4740), extracting the CallerComputer
               field that identifies the source machine.

      Phase 3: Searches DCs for NTLM failures (4776), Kerberos pre-auth failures
               (4771), and failed logon events (4625). Provides a breakdown by
               logon type, failure reason, and authentication protocol.
               Deduplicates source machines (including localhost/DC alias collapsing).

      Phase 4: Drills into each identified source machine to find the offending
               process via 4625 (failed logon) and 4648 (explicit credential) events.
               Handles localhost (::1) by normalizing to the local machine name.

      Phase 5: Enumerates scheduled tasks, Windows services, IIS app pools, and
               Credential Manager entries running under the target account on each
               reachable source machine.

      Timeline Analysis: For each lockout event, separates CAUSAL events (bad-password
               attempts within the observation window that incremented badPwdCount)
               from POST-LOCKOUT events (consequences of the already-locked account).
               Injects explicitly correlated process names from Phase 4.

      Phase 6: Automated root-cause analysis. Groups failed logons by logon type and
               process, generates actionable hints (e.g., "A Windows service on X is
               configured with a stale password"). Also generates hints from 4740
               CallerComputer when no 4625 events exist for that source.

      Phase 7: Verifies that required audit policies (Credential Validation, Kerberos
               Authentication Service, User Account Management, Logon, Account Lockout)
               are configured for both Success and Failure.

    Additional features:
      - HTML report generation (-OutputHTML) with all findings in a dark-themed report
      - Diagnostic mode (-Diagnostic) with 6 validation checks:
          DIAG 1: Domain lockout policy and Fine-Grained Password Policies
          DIAG 2: Raw event property dump with resolved status codes and field analysis
          DIAG 3: Source machine connectivity diagnostics (DNS, ICMP, WinRM, RPC, WS-Man)
          DIAG 4: Event log health plus per-host/per-event coverage warnings
          DIAG 5: Logon type analysis with known Windows quirks (e.g., NLA/RDP as Type 3)
          DIAG 6: Investigation confidence score (0-100%) with factor breakdown
      - Automatic account unlock (-UnlockAccount)
      - Cross-domain support via UPN or DOMAIN\user input format
      - Alternate credential support (-Credential)

.PARAMETER AccountName
    The account to investigate. Accepts any of these formats:
      - sAMAccountName:   tswisdom
      - UPN:              tswisdom@wisdomlabdom.local
      - DOMAIN\user:      WISDOMLABDOM\tswisdom
    The script automatically parses the username and, when a domain is
    specified, targets that domain instead of the current one.

.PARAMETER HoursBack
    How many hours of event log history to search. Default: 24.

.PARAMETER StartTime
    Explicit search window start time. Requires -EndTime and cannot be combined
    with an explicit -HoursBack value.

.PARAMETER EndTime
    Search window end time. When used with -HoursBack, anchors the relative
    window to a historical end time instead of now. When used with -StartTime,
    defines an explicit start/end range.

.PARAMETER SearchAllDCs
    If specified, searches event logs on ALL domain controllers instead of just the
    PDC Emulator. Slower but more thorough in multi-site environments.

.PARAMETER IncludeSuccessEvents
    If specified, also collects successful logon events (4624) for the account to
    provide a baseline comparison alongside the failures.

.PARAMETER OutputHTML
    If specified, generates an HTML report file in addition to console output.

.PARAMETER OutputPath
    Directory for the HTML report. Defaults to the current directory.

.PARAMETER UnlockAccount
    If specified, unlocks the account after the investigation completes.
    Requires appropriate AD permissions.

.PARAMETER Diagnostic
    If specified, runs additional validation checks after the investigation:
      - Dumps raw event property fields so you can verify correct parsing
      - Tests WinRM/connectivity to each identified source machine with detail
      - Shows the domain lockout policy (threshold, duration, observation window)
      - Validates that the event log sizes are adequate
      - Highlights data-quality issues (blank fields, missing events, sparse detail)
      - Provides an overall confidence score for the investigation results

.PARAMETER Credential
    Optional PSCredential for authenticating to remote machines and DCs.
    If omitted, the current user's context is used.

.PARAMETER SourceCredential
    Optional PSCredential that overrides `-Credential` for source-host
    operations only (source event queries, WinRM commands, CIM/WMI, and live
    process snapshots). DC and AD queries continue to use `-Credential`.

.PARAMETER SourceCredentialMap
    Optional hashtable of per-source PSCredential overrides keyed by source
    alias, hostname, or canonical source name. Example:
      @{ 'server1' = $cred1; '10.0.0.15' = $cred2 }
    These overrides apply only to source-host operations and are resolved
    through the canonical source alias map after source discovery.

.PARAMETER RemediationMode
    Optional remediation mode. `Plan` derives the exact prerequisite-fix
    target/action rows from the current investigation without changing host
    state. `Apply` executes the same findings-driven rows using local or WinRM
    mutation only.

.PARAMETER RemediationActions
    Optional subset of remediation actions to include in remediation mode.
    Supported values:
      - DcAuditPolicy
      - SourceAuditPolicy
      - ProcessCommandLine
    Requires -RemediationMode Plan or Apply. If omitted, all three are used by
    default.

.PARAMETER RemediationTargets
    Optional subset of target scopes to include in the remediation plan/apply
    set.
    Supported values:
      - RelevantDCs
      - RelevantSources
      - AllRelevantHosts
    Requires -RemediationMode Plan or Apply. If omitted, the default scope is
    AllRelevantHosts.

.PARAMETER DisplayTimezone
    TimeZoneInfo ID string to convert all displayed timestamps into.
    Examples: 'Eastern Standard Time', 'UTC', 'Pacific Standard Time'.
    Run [System.TimeZoneInfo]::GetSystemTimeZones() to list available IDs.
    If omitted, timestamps display in the local timezone of the machine
    running the script.

.PARAMETER VerboseTimestamps
    When set, all timeline event lines show full yyyy-MM-dd HH:mm:ss timestamps
    instead of compact HH:mm:ss. Useful when the search window spans midnight
    or multiple days. Default (off) shows dates on lockout headers, time span
    lines, and group headers only.

.PARAMETER ProbeAllSources
    When set, the script attempts all remote queries against every discovered
    source machine regardless of port availability (original behavior). Without
    this switch, the script pre-probes TCP 5985 (WinRM) and TCP 135 (RPC) for
    each source at discovery time and only attempts operations that match
    available protocols. This significantly reduces runtime when sources are
    unreachable or only partially reachable.

.PARAMETER MaxEvents
    Maximum number of events to retrieve per event log query. Default is 50000.

.PARAMETER ShowFullProcessPath
    Show the full executable path instead of just the filename in process output.

.EXAMPLE
    .\Invoke-LockoutInvestigation.ps1 -AccountName "SVC_WMI_Monitor"

    Basic investigation using sAMAccountName (24 hours, PDC only, console output).

.EXAMPLE
    .\Invoke-LockoutInvestigation.ps1 -AccountName "tswisdom@wisdomlabdom.local"

    Investigate using UPN format -- the script extracts the username and targets
    the wisdomlabdom.local domain.

.EXAMPLE
    .\Invoke-LockoutInvestigation.ps1 -AccountName "WISDOMLABDOM\tswisdom" -HoursBack 72 -SearchAllDCs

    Investigate using DOMAIN\user format with a 72-hour search across all DCs.

.EXAMPLE
    .\Invoke-LockoutInvestigation.ps1 -AccountName "SVC_WMI_Monitor" -HoursBack 72 -SearchAllDCs -OutputHTML

    Deep investigation across all DCs for the past 3 days with an HTML report.

.EXAMPLE
    .\Invoke-LockoutInvestigation.ps1 -AccountName "jsmith" -UnlockAccount -OutputHTML -OutputPath "C:\Reports"

    Investigate, generate a report, and unlock the account when done.

.EXAMPLE
    .\Invoke-LockoutInvestigation.ps1 -AccountName "SVC_WMI_Monitor" -DisplayTimezone "Eastern Standard Time"

    Display all timestamps converted to US Eastern time, regardless of the
    timezone of the machine running the script or the DCs being queried.

.EXAMPLE
    .\Invoke-LockoutInvestigation.ps1 -AccountName "tswisdom@wisdomlabdom.local" -HoursBack 24 -EndTime "2026-04-02 08:00:00" -SearchAllDCs

    Search a historical 24-hour window ending at the specified timestamp
    instead of ending at the current time.

.EXAMPLE
    .\Invoke-LockoutInvestigation.ps1 -AccountName "tswisdom@wisdomlabdom.local" -StartTime "2026-04-01 06:00:00" -EndTime "2026-04-01 12:00:00"

    Search an explicit fixed time range.

.EXAMPLE
    .\Invoke-LockoutInvestigation.ps1 -AccountName "tswisdom@wisdomlabdom.local" -SearchAllDCs -RemediationMode Plan

    Investigate normally, then emit a non-mutating remediation plan for the
    currently observed prerequisite gaps on relevant DCs and source hosts.

.NOTES
    Author  : AD Lockout Investigation Script
    Version : 3.0
    Requires: PowerShell 5.1+
              ActiveDirectory PowerShell module (RSAT)
              Administrative access to domain controllers and source machines
              Appropriate audit policies enabled (see Phase 7 / DIAG output)

    Tested on: Windows Server 2016, 2019, 2022 (single and multi-DC environments)
    
    For best results, ensure these audit policies are enabled on all DCs:
      - Account Logon > Credential Validation: Success and Failure
      - Account Logon > Kerberos Authentication Service: Success and Failure
      - Account Management > User Account Management: Success and Failure
      - Logon/Logoff > Logon: Success and Failure
      - Logon/Logoff > Account Lockout: Success and Failure
#>

#Requires -Version 5.1

[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory, Position = 0,
        HelpMessage = "Account name -- accepts: sAMAccountName, UPN (user@domain), or DOMAIN\user")]
    [ValidateNotNullOrEmpty()]
    [string]$AccountName,

    [Parameter()]
    [ValidateRange(1, 720)]
    [int]$HoursBack = 24,

    [Parameter(HelpMessage = "Explicit search window start time. Requires -EndTime and cannot be combined with an explicit -HoursBack value.")]
    [datetime]$StartTime,

    [Parameter(HelpMessage = "Search window end time. With -HoursBack, anchors the relative window to a historical end time; with -StartTime, defines an explicit time range.")]
    [datetime]$EndTime,

    [switch]$SearchAllDCs,
    [switch]$IncludeSuccessEvents,
    [switch]$OutputHTML,

    [Parameter()]
    [ValidateScript({ Test-Path $_ -PathType Container })]
    [string]$OutputPath = (Get-Location).Path,

    [switch]$UnlockAccount,
    [switch]$Diagnostic,
    [PSCredential]$Credential,
    [PSCredential]$SourceCredential,
    [hashtable]$SourceCredentialMap,

    [Parameter(HelpMessage = "Optional remediation mode. 'Plan' derives prerequisite-fix rows without applying changes. 'Apply' executes the same findings-driven rows using local or WinRM mutation only.")]
    [ValidateSet('Off', 'Plan', 'Apply')]
    [string]$RemediationMode = 'Off',

    [Parameter(HelpMessage = "Subset of remediation actions to include in remediation mode.")]
    [ValidateSet('DcAuditPolicy', 'SourceAuditPolicy', 'ProcessCommandLine')]
    [string[]]$RemediationActions,

    [Parameter(HelpMessage = "Subset of relevant target scopes to include in the remediation plan/apply set.")]
    [ValidateSet('RelevantDCs', 'RelevantSources', 'AllRelevantHosts')]
    [string[]]$RemediationTargets,

    [Parameter(HelpMessage = "TimeZoneInfo ID to convert all displayed timestamps into (e.g. 'Eastern Standard Time', 'UTC', 'Pacific Standard Time'). Use [System.TimeZoneInfo]::GetSystemTimeZones() to list available IDs.")]
    [string]$DisplayTimezone,

    [Parameter(HelpMessage = "Show full date (yyyy-MM-dd HH:mm:ss) on all timeline event lines. Default shows dates on group headers and time spans only.")]
    [switch]$VerboseTimestamps,

    [Parameter(HelpMessage = "Attempt all remote queries against every source machine regardless of port availability. Default behavior pre-probes TCP 5985 (WinRM) and TCP 135 (RPC) and skips operations that require closed ports.")]
    [switch]$ProbeAllSources,

    [Parameter(HelpMessage = "Maximum number of events to retrieve per event log query. Default is 50000.")]
    [ValidateRange(1, 1000000)]
    [int]$MaxEvents = 50000,

    [Parameter(HelpMessage = "Show the full executable path instead of just the filename in process output.")]
    [switch]$ShowFullProcessPath,

    [Parameter(HelpMessage = "Opt-in DC-only Netlogon debug-log corroboration for host/time evidence. Corroboration only; does not affect causal counts or process attribution.")]
    [switch]$CollectNetlogon,

    [Parameter(HelpMessage = "Opt-in deep process lineage for failure-correlated explicit-credential (4648) source-process analysis.")]
    [switch]$DeepProcessLineage,

    [Parameter(HelpMessage = "Maximum parent-process hops to include when -DeepProcessLineage is enabled. Counts parent hops beyond the child process.")]
    [ValidateRange(1, 6)]
    [int]$LineageMaxDepth = 4
)


# ============================================================================
#  INITIALISATION
# ============================================================================

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$InformationPreference = 'Continue'

# --- Operation timing infrastructure ---
# Records elapsed time for major operations to identify performance bottlenecks.
$Script:Timings = [System.Collections.Generic.List[PSCustomObject]]::new()
$Script:PhaseTimer = $null

function Start-OpTimer {
    param([string]$Operation)
    $Script:PhaseTimer = [PSCustomObject]@{
        Operation = $Operation
        Start     = [System.Diagnostics.Stopwatch]::StartNew()
    }
}

function Stop-OpTimer {
    if ($Script:PhaseTimer -and $Script:PhaseTimer.Start) {
        $Script:PhaseTimer.Start.Stop()
        $elapsed = $Script:PhaseTimer.Start.Elapsed.TotalSeconds
        [void]$Script:Timings.Add([PSCustomObject]@{
            Operation = $Script:PhaseTimer.Operation
            Seconds   = [math]::Round($elapsed, 1)
        })
        Write-Verbose "TIMER: $($Script:PhaseTimer.Operation) = $([math]::Round($elapsed, 1))s"
        $Script:PhaseTimer = $null
    }
}

# --- Source access cache ---
# Pre-probed connectivity results per source machine.
# Keys: hostname -> PSCustomObject with WinRM, RPC, DNS, Reachable, Method
$Script:SourceAccessCache = @{}
$Script:SourceEvidence    = @{}
$Script:SourceAliasMap    = @{}
$Script:CanonicalSourceAliases = @{}
$Script:SourceCredentialOverrides = @{}
$Script:LocalhostAliases  = @()
$Script:CanonicalLocalSource = $null

# Timestamp for file names and report header
$ScriptStart   = Get-Date
$TimestampStr  = $ScriptStart.ToString('yyyy-MM-dd_HH-mm-ss')

$explicitHoursBack = $PSBoundParameters.ContainsKey('HoursBack')
$hasStartTime = $PSBoundParameters.ContainsKey('StartTime')
$hasEndTime = $PSBoundParameters.ContainsKey('EndTime')

if ($hasStartTime -and $explicitHoursBack) {
    throw "Use either -HoursBack or -StartTime/-EndTime for the search window, not both."
}
if ($hasStartTime -and -not $hasEndTime) {
    throw "-StartTime requires -EndTime."
}

$SearchEnd = if ($hasEndTime) { [datetime]$EndTime } else { $ScriptStart }
$SearchStart = if ($hasStartTime) { [datetime]$StartTime } else { $SearchEnd.AddHours(-$HoursBack) }

if ($SearchEnd -gt $ScriptStart) {
    throw "-EndTime cannot be later than the current time."
}
if ($SearchStart -ge $SearchEnd) {
    throw "Search window start time must be earlier than the end time."
}

$SearchWindowHours = [math]::Round(($SearchEnd - $SearchStart).TotalHours, 1)
if ($SearchWindowHours -le 0) {
    throw "Search window duration must be greater than zero."
}

$hasLineageMaxDepth = $PSBoundParameters.ContainsKey('LineageMaxDepth')
if ($hasLineageMaxDepth -and -not $DeepProcessLineage) {
    throw "-LineageMaxDepth requires -DeepProcessLineage."
}

$hasRemediationActions = $PSBoundParameters.ContainsKey('RemediationActions')
$hasRemediationTargets = $PSBoundParameters.ContainsKey('RemediationTargets')
if ($RemediationMode -eq 'Off' -and ($hasRemediationActions -or $hasRemediationTargets)) {
    throw "-RemediationActions and -RemediationTargets require -RemediationMode Plan or Apply."
}

$EffectiveRemediationActions = @()
$EffectiveRemediationTargets = @()
if ($RemediationMode -in @('Plan', 'Apply')) {
    $EffectiveRemediationActions = if ($hasRemediationActions -and $RemediationActions.Count -gt 0) {
        @($RemediationActions | Select-Object -Unique)
    } else {
        @('DcAuditPolicy', 'SourceAuditPolicy', 'ProcessCommandLine')
    }

    $EffectiveRemediationTargets = if ($hasRemediationTargets -and $RemediationTargets.Count -gt 0) {
        @($RemediationTargets | Select-Object -Unique)
    } else {
        @('AllRelevantHosts')
    }

    if ($EffectiveRemediationTargets -contains 'AllRelevantHosts') {
        $EffectiveRemediationTargets = @('AllRelevantHosts')
    }
}

$Script:SearchWindowHoursText = if ($SearchWindowHours -eq [math]::Round($SearchWindowHours)) {
    [string][int][math]::Round($SearchWindowHours)
} else {
    ([math]::Round($SearchWindowHours, 1)).ToString('0.0', [System.Globalization.CultureInfo]::InvariantCulture)
}

# Derive local timezone abbreviation (e.g. EST, PST, UTC) for display with timestamps.
# Uses the first letter of each word in the timezone name (e.g. "Eastern Standard Time" -> "EST").
# If -DisplayTimezone is specified, validate it and use that instead.
$Script:DisplayTzInfo = $null
$Script:TzAbbrev = 'Local'
try {
    if ($DisplayTimezone) {
        $Script:DisplayTzInfo = [System.TimeZoneInfo]::FindSystemTimeZoneById($DisplayTimezone)
    }
    $tz = if ($Script:DisplayTzInfo) { $Script:DisplayTzInfo } else { [System.TimeZoneInfo]::Local }
    $isUtc = ($tz.Id -eq 'UTC' -or $tz.Id -eq 'Etc/UTC' -or
              $tz.Id -eq 'Coordinated Universal Time' -or
              $tz.StandardName -eq 'Coordinated Universal Time' -or
              $tz.StandardName -eq 'UTC' -or
              ($tz.BaseUtcOffset.TotalMinutes -eq 0 -and -not $tz.SupportsDaylightSavingTime))
    if ($isUtc) {
        $Script:TzAbbrev = 'UTC'
    } else {
        $name = if ($tz.IsDaylightSavingTime($ScriptStart)) { $tz.DaylightName } else { $tz.StandardName }
        $Script:TzAbbrev = ($name -split '\s+' | ForEach-Object { $_[0] }) -join ''
    }
} catch {
    if ($DisplayTimezone) {
        Write-Warning "Invalid timezone ID '$DisplayTimezone'. Use [System.TimeZoneInfo]::GetSystemTimeZones() to list valid IDs."
        Write-Warning "Falling back to local timezone."
    }
    $Script:TzAbbrev = try {
        $tz = [System.TimeZoneInfo]::Local
        if ($tz.Id -eq 'UTC' -or $tz.StandardName -eq 'Coordinated Universal Time' -or
            ($tz.BaseUtcOffset.TotalMinutes -eq 0 -and -not $tz.SupportsDaylightSavingTime)) {
            'UTC'
        } else {
            $name = if ($tz.IsDaylightSavingTime($ScriptStart)) { $tz.DaylightName } else { $tz.StandardName }
            ($name -split '\s+' | ForEach-Object { $_[0] }) -join ''
        }
    } catch { 'Local' }
}

# Central timestamp conversion function.
# All display timestamps flow through this to ensure consistent timezone handling.
# - When -DisplayTimezone is set, converts from the script-runner's local time
#   to the requested timezone.
# - When not set, returns the DateTime unchanged (already in local time).
function Convert-TzTime {
    param([datetime]$Time)
    if (-not $Script:DisplayTzInfo) { return $Time }
    # Get-WinEvent returns DateTime with Kind=Local (script-runner's timezone).
    # Convert: Local -> UTC -> target timezone.
    $utc = $Time.ToUniversalTime()
    [System.TimeZoneInfo]::ConvertTimeFromUtc($utc, $Script:DisplayTzInfo)
}

# Compact timestamp formatter for timeline event lines.
# - Default: HH:mm:ss (compact, context provided by lockout header)
# - With -VerboseTimestamps: yyyy-MM-dd HH:mm:ss (full, unambiguous)
function Format-EventTime {
    param([datetime]$Time)
    $converted = Convert-TzTime $Time
    if ($VerboseTimestamps) {
        $converted.ToString('yyyy-MM-dd HH:mm:ss')
    } else {
        $converted.ToString('HH:mm:ss')
    }
}

# Master collection of all findings -- used for console output and HTML report.
# Using Generic Lists instead of arrays to avoid O(n^2) cost of array += copies.
$Script:Findings = [ordered]@{
    AccountStatus       = [System.Collections.Generic.List[PSCustomObject]]::new()
    LockoutEvents       = [System.Collections.Generic.List[PSCustomObject]]::new()
    NTLMFailures        = [System.Collections.Generic.List[PSCustomObject]]::new()
    KerberosFailures    = [System.Collections.Generic.List[PSCustomObject]]::new()
    DCFailedLogons      = [System.Collections.Generic.List[PSCustomObject]]::new()
    SourceMachines      = [System.Collections.Generic.List[string]]::new()
    SourceFailedLogons  = [System.Collections.Generic.List[PSCustomObject]]::new()
    SourceSuccessLogons = [System.Collections.Generic.List[PSCustomObject]]::new()
    ExplicitCredLogons  = [System.Collections.Generic.List[PSCustomObject]]::new()
    ScheduledTasks      = [System.Collections.Generic.List[PSCustomObject]]::new()
    Services            = [System.Collections.Generic.List[PSCustomObject]]::new()
    IISAppPools         = [System.Collections.Generic.List[PSCustomObject]]::new()
    CredentialEntries    = [System.Collections.Generic.List[PSCustomObject]]::new()
    AuditPolicyStatus   = [System.Collections.Generic.List[PSCustomObject]]::new()
    EventCoverageStatus = [System.Collections.Generic.List[PSCustomObject]]::new()
    HostAuditCoverageStatus = [System.Collections.Generic.List[PSCustomObject]]::new()
    DataGaps           = [System.Collections.Generic.List[PSCustomObject]]::new()
    RootCauseHints      = [System.Collections.Generic.List[PSCustomObject]]::new()
    LockoutTimeline     = [System.Collections.Generic.List[PSCustomObject]]::new()
    NetlogonEvidence    = [System.Collections.Generic.List[PSCustomObject]]::new()
    RemediationPlan     = [System.Collections.Generic.List[PSCustomObject]]::new()
    RemediationResults  = [System.Collections.Generic.List[PSCustomObject]]::new()
    DiagnosticResults   = [System.Collections.Generic.List[PSCustomObject]]::new()
}

# Sub-status code lookup table
$SubStatusLookup = @{
    '0xC000006A' = 'Bad password'
    '0xC0000064' = 'Account does not exist'
    '0xC0000234' = 'Account locked out'
    '0xC0000072' = 'Account disabled'
    '0xC0000071' = 'Password expired'
    '0xC000006D' = 'Bad username or password'
    '0xC0000224' = 'Must change password at next logon'
    '0xC0000413' = 'Logon restriction / auth firewall'
    '0xC000015B' = 'Logon type not granted'
    '0xC000018A' = 'Sub-authentication failed'
    '0xC0000070' = 'Workstation restriction'
    '0xC000006F' = 'Logon outside authorized hours'
    '0xC0000193' = 'Account expired'
    '0xC0000133' = 'Clock skew too great (Kerberos)'
    '0xC000005E' = 'No logon servers available'
    '0xC0000192' = 'Netlogon service not started'
}

# Windows failure reason lookup (%%NNNN codes from 4625 events)
$FailureReasonLookup = @{
    '%%2304' = 'An Error occurred during Logon'
    '%%2305' = 'The specified user account has expired'
    '%%2306' = 'The NetLogon component is not active'
    '%%2307' = 'Account locked out'
    '%%2308' = 'The user has not been granted the requested logon type at this machine'
    '%%2309' = 'The specified account''s password has expired'
    '%%2310' = 'Account currently disabled'
    '%%2311' = 'Account logon time restriction violation'
    '%%2312' = 'User not allowed to logon at this computer'
    '%%2313' = 'Unknown user name or bad password'
}

# Kerberos failure code lookup (used in Event 4771)
$KerberosFailureLookup = @{
    '0x6'  = 'Client not found in Kerberos database'
    '0x7'  = 'Server not found in Kerberos database'
    '0x9'  = 'Null -- no pre-auth data'
    '0xC'  = 'Policy rejects request'
    '0x12' = 'Account disabled, expired, locked out, or logon hours restriction'
    '0x17' = 'Password has expired'
    '0x18' = 'Bad password (pre-authentication failed)'
    '0x25' = 'Clock skew too great'
}

# Logon type lookup table
$LogonTypeLookup = @{
    '2'  = 'Interactive (console)'
    '3'  = 'Network (WMI/SMB/PS Remoting)'
    '4'  = 'Batch (scheduled task)'
    '5'  = 'Service'
    '7'  = 'Unlock (workstation)'
    '8'  = 'Network Cleartext (IIS Basic)'
    '9'  = 'New Credentials (RunAs /netonly)'
    '10' = 'Remote Interactive (RDP)'
    '11' = 'Cached Interactive'
}


# ============================================================================
#  HELPER FUNCTIONS
# ============================================================================

# Load System.Web assembly for HTML encoding (used in report generation).
# Loaded early so ConvertTo-HtmlTable is available regardless of call order.
try { Add-Type -AssemblyName System.Web -ErrorAction SilentlyContinue } catch {}

function Test-IsLocalComputer {
    <#
    .SYNOPSIS
        Returns $true if the given name refers to the local machine.
        Consolidates localhost/loopback/hostname detection in one place.
    #>
    param([string]$ComputerName)
    if ([string]::IsNullOrWhiteSpace($ComputerName)) { return $false }
    $localNames = @('::1', '127.0.0.1', 'localhost', $env:COMPUTERNAME)
    if ($env:USERDNSDOMAIN) {
        $localNames += "$env:COMPUTERNAME.$env:USERDNSDOMAIN"
    }
    return ($localNames -contains $ComputerName)
}

function Get-ReadableNetlogonLogPaths {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$CurrentPath,

        [Parameter(Mandatory)]
        [string]$BackupPath
    )

    $paths = [System.Collections.Generic.List[string]]::new()
    foreach ($path in @($CurrentPath, $BackupPath)) {
        if ([string]::IsNullOrWhiteSpace($path)) { continue }
        try {
            if (Test-Path -LiteralPath $path -PathType Leaf -ErrorAction Stop) {
                [void]$paths.Add($path)
            }
        } catch {}
    }

    return @($paths.ToArray())
}

function Test-NetlogonLocalComputer {
    [CmdletBinding()]
    param([string]$Name)

    if ([string]::IsNullOrWhiteSpace($Name)) { return $true }

    $candidates = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($candidate in @(
            '.',
            'localhost',
            $env:COMPUTERNAME,
            [System.Net.Dns]::GetHostName()
        )) {
        if (-not [string]::IsNullOrWhiteSpace($candidate)) {
            [void]$candidates.Add($candidate)
        }
    }

    try {
        $fqdn = [System.Net.Dns]::GetHostEntry([System.Net.Dns]::GetHostName()).HostName
        if (-not [string]::IsNullOrWhiteSpace($fqdn)) {
            [void]$candidates.Add($fqdn)
        }
    } catch {}

    return $candidates.Contains($Name)
}

function Get-NetlogonSearchNames {
    [CmdletBinding()]
    param([string]$AccountName)

    $names = [System.Collections.Generic.List[string]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($candidate in @(
            $AccountName,
            $(if ($AccountName -match '\\') { ($AccountName -split '\\')[-1] } else { $null }),
            $(if ($AccountName -match '@') { ($AccountName -split '@')[0] } else { $null })
        )) {
        if ([string]::IsNullOrWhiteSpace($candidate)) { continue }
        if ($seen.Add($candidate)) {
            [void]$names.Add($candidate)
        }
    }

    return @($names)
}

function Test-NetlogonAccountMatch {
    [CmdletBinding()]
    param(
        [AllowNull()]
        [string]$ObservedAccount,

        [Parameter(Mandatory)]
        [string]$ExpectedAccount
    )

    if ([string]::IsNullOrWhiteSpace($ObservedAccount)) { return $false }

    $observed = $ObservedAccount.Trim()
    $expectedNames = Get-NetlogonSearchNames -AccountName $ExpectedAccount
    foreach ($expected in @($expectedNames)) {
        if ($observed -ieq $expected) { return $true }
        if ($observed -like "$expected@*") { return $true }
    }

    if ($observed -match '@') {
        $observedShort = ($observed -split '@')[0]
        foreach ($expected in @($expectedNames)) {
            if ($observedShort -ieq $expected) { return $true }
        }
    }

    return $false
}

function Convert-NetlogonTimestamp {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Stamp,

        [Parameter(Mandatory)]
        [datetime]$ReferenceTime
    )

    $match = [regex]::Match($Stamp, '^(?<month>\d{2})/(?<day>\d{2})\s+(?<time>\d{2}:\d{2}:\d{2})$')
    if (-not $match.Success) { return $null }

    $candidate = [datetime]::ParseExact(
        ("{0}/{1}/{2} {3}" -f
            $ReferenceTime.Year,
            $match.Groups['month'].Value,
            $match.Groups['day'].Value,
            $match.Groups['time'].Value),
        'yyyy/MM/dd HH:mm:ss',
        [System.Globalization.CultureInfo]::InvariantCulture
    )

    if ($candidate -gt $ReferenceTime.AddDays(2)) {
        return $candidate.AddYears(-1)
    }

    if ($candidate -lt $ReferenceTime.AddDays(-366)) {
        return $candidate.AddYears(1)
    }

    return $candidate
}

function ConvertFrom-NetlogonLine {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Line,

        [Parameter(Mandatory)]
        [datetime]$ReferenceTime,

        [string]$SourcePath = '',

        [int]$LineNumber = 0
    )

    $baseMatch = [regex]::Match(
        $Line,
        '^(?<stamp>\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})\s+\[(?<channel>[^\]]+)\]\s+\[(?<pid>\d+)\]\s+(?<domain>[^:]+):\s+(?<message>.+)$'
    )
    if (-not $baseMatch.Success) { return $null }

    $timeCreated = Convert-NetlogonTimestamp -Stamp $baseMatch.Groups['stamp'].Value -ReferenceTime $ReferenceTime
    if ($null -eq $timeCreated) { return $null }

    $message = $baseMatch.Groups['message'].Value
    $samMatch = [regex]::Match(
        $message,
        'SamLogon:\s+(?<transitive>Transitive\s+)?(?<logonType>.+?)\s+logon of\s+(?<accountRef>.+?)\s+from\s+(?<source>\S+)(?:\s+\(via\s+(?<via>[^)]+)\))?\s+(?<action>Entered|Returns\s+(?<returnCode>\S+))$'
    )

    $accountAuthority = $null
    $account = $null
    $sourceHost = $null
    $viaHost = $null
    $logonType = $null
    $returnCode = $null
    $resultType = $null
    $isTransitive = $false

    if ($samMatch.Success) {
        $accountRef = $samMatch.Groups['accountRef'].Value
        if ($accountRef -match '^(?<authority>[^\\]+)\\(?<account>.+)$') {
            $accountAuthority = $Matches['authority']
            $account = $Matches['account']
        } else {
            $account = $accountRef
        }

        $sourceHost = $samMatch.Groups['source'].Value
        $viaHost = if ($samMatch.Groups['via'].Success) { $samMatch.Groups['via'].Value } else { $null }
        $logonType = $samMatch.Groups['logonType'].Value.Trim()
        $returnCode = if ($samMatch.Groups['returnCode'].Success) { $samMatch.Groups['returnCode'].Value } else { $null }
        $resultType = if ($returnCode) { 'Returns' } else { $samMatch.Groups['action'].Value }
        $isTransitive = [bool]$samMatch.Groups['transitive'].Success
    }

    return [PSCustomObject]@{
        TimeCreated      = $timeCreated
        Channel          = $baseMatch.Groups['channel'].Value
        Pid              = [int]$baseMatch.Groups['pid'].Value
        Domain           = $baseMatch.Groups['domain'].Value
        Message          = $message
        SourcePath       = $SourcePath
        LineNumber       = $LineNumber
        AccountAuthority = $accountAuthority
        Account          = $account
        SourceHost       = $sourceHost
        ViaHost          = $viaHost
        LogonType        = $logonType
        ReturnCode       = $returnCode
        ResultType       = $resultType
        IsTransitive     = $isTransitive
        IsSamLogon       = [bool]$samMatch.Success
        RawLine          = $Line
    }
}

function Get-NetlogonWindowAnalysis {
    [CmdletBinding()]
    param(
        [AllowNull()]
        [object[]]$LineRecords,

        [AllowNull()]
        [object[]]$ParsedAccountRecords,

        [string]$AccountName,

        [int]$RawAccountHitCount = 0,

        [int]$ParsedAccountHitCount = 0,

        [Parameter(Mandatory)]
        [datetime]$WindowStart,

        [Parameter(Mandatory)]
        [datetime]$WindowEnd,

        [datetime]$ReferenceTime
    )

    $matched = [System.Collections.Generic.List[object]]::new()

    if ($PSBoundParameters.ContainsKey('ParsedAccountRecords')) {
        foreach ($parsedRecord in @($ParsedAccountRecords)) {
            if ($null -eq $parsedRecord) { continue }
            if ($parsedRecord.TimeCreated -lt $WindowStart -or $parsedRecord.TimeCreated -gt $WindowEnd) { continue }
            [void]$matched.Add($parsedRecord)
        }

        return [PSCustomObject]@{
            RawAccountHitCount    = $RawAccountHitCount
            ParsedAccountHitCount = $ParsedAccountHitCount
            MatchedRecords        = @($matched | Sort-Object TimeCreated, SourcePath, LineNumber)
        }
    }

    if (-not $PSBoundParameters.ContainsKey('ReferenceTime')) {
        throw "ReferenceTime is required when ParsedAccountRecords is not supplied."
    }

    if ([string]::IsNullOrWhiteSpace($AccountName)) {
        throw "AccountName is required when ParsedAccountRecords is not supplied."
    }

    $parsedAccountData = Get-NetlogonParsedAccountData `
        -LineRecords $LineRecords `
        -AccountName $AccountName `
        -ReferenceTime $ReferenceTime

    foreach ($parsedRecord in @($parsedAccountData.ParsedAccountRecords)) {
        if ($null -eq $parsedRecord) { continue }
        if ($parsedRecord.TimeCreated -lt $WindowStart -or $parsedRecord.TimeCreated -gt $WindowEnd) { continue }
        [void]$matched.Add($parsedRecord)
    }

    return [PSCustomObject]@{
        RawAccountHitCount    = $parsedAccountData.RawAccountHitCount
        ParsedAccountHitCount = $parsedAccountData.ParsedAccountHitCount
        MatchedRecords        = @($matched | Sort-Object TimeCreated, SourcePath, LineNumber)
    }
}

function Get-NetlogonParsedAccountData {
    [CmdletBinding()]
    param(
        [AllowNull()]
        [object[]]$LineRecords,

        [Parameter(Mandatory)]
        [string]$AccountName,

        [Parameter(Mandatory)]
        [datetime]$ReferenceTime
    )

    $parsedRecords = [System.Collections.Generic.List[object]]::new()
    $parsedAccountHitCount = 0
    $rawAccountHitCount = 0
    $searchNames = Get-NetlogonSearchNames -AccountName $AccountName

    foreach ($lineRecord in @($LineRecords)) {
        if ($null -eq $lineRecord) { continue }

        $lineText = if ($lineRecord.PSObject.Properties['Line']) { [string]$lineRecord.Line } else { [string]$lineRecord }
        $sourcePath = if ($lineRecord.PSObject.Properties['SourcePath']) { [string]$lineRecord.SourcePath } else { '' }
        $lineNumber = if ($lineRecord.PSObject.Properties['LineNumber']) { [int]$lineRecord.LineNumber } else { 0 }

        $rawHit = $false
        foreach ($searchName in @($searchNames)) {
            if ($lineText -match [regex]::Escape($searchName)) {
                $rawHit = $true
                break
            }
        }
        if ($rawHit) {
            $rawAccountHitCount++
        }

        $parsed = ConvertFrom-NetlogonLine -Line $lineText -ReferenceTime $ReferenceTime -SourcePath $sourcePath -LineNumber $lineNumber
        if ($null -eq $parsed) { continue }
        if (-not $parsed.IsSamLogon) { continue }
        if (-not (Test-NetlogonAccountMatch -ObservedAccount $parsed.Account -ExpectedAccount $AccountName)) { continue }

        $parsedAccountHitCount++
        [void]$parsedRecords.Add($parsed)
    }

    return [PSCustomObject]@{
        RawAccountHitCount    = $rawAccountHitCount
        ParsedAccountHitCount = $parsedAccountHitCount
        ParsedAccountRecords  = @($parsedRecords | Sort-Object TimeCreated, SourcePath, LineNumber)
    }
}

function Get-NetlogonEvidenceCorrelationSummary {
    [CmdletBinding()]
    param(
        [AllowNull()]
        [object[]]$MatchedRecords,

        [string]$CallerComputer,

        [string[]]$ObservedSourceNames = @()
    )

    $sources = @($MatchedRecords |
        Where-Object { $_.PSObject.Properties['SourceHost'] -and $_.SourceHost } |
        Select-Object -ExpandProperty SourceHost -Unique |
        Sort-Object)
    $viaHosts = @($MatchedRecords |
        Where-Object { $_.PSObject.Properties['ViaHost'] -and $_.ViaHost } |
        Select-Object -ExpandProperty ViaHost -Unique |
        Sort-Object)

    $observedCanonicals = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($candidate in @($CallerComputer) + @($ObservedSourceNames)) {
        if ([string]::IsNullOrWhiteSpace([string]$candidate)) { continue }
        $canonical = Resolve-CanonicalSourceName $candidate
        if ([string]::IsNullOrWhiteSpace([string]$canonical)) { continue }
        [void]$observedCanonicals.Add($canonical)
    }

    $overlapCanonicals = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($candidate in @($sources) + @($viaHosts)) {
        if ([string]::IsNullOrWhiteSpace([string]$candidate)) { continue }
        $canonical = Resolve-CanonicalSourceName $candidate
        if ([string]::IsNullOrWhiteSpace([string]$canonical)) { continue }
        if ($observedCanonicals.Contains($canonical)) {
            [void]$overlapCanonicals.Add($canonical)
        }
    }

    $failureReturnLines = @($MatchedRecords | Where-Object {
            $_.PSObject.Properties['ReturnCode'] -and
            $_.ReturnCode -and
            $_.ReturnCode -notin @('0x0', '0x00000000', '0')
        })
    $successReturnLines = @($MatchedRecords | Where-Object {
            $_.PSObject.Properties['ReturnCode'] -and
            $_.ReturnCode -in @('0x0', '0x00000000', '0')
        })
    $enteredLines = @($MatchedRecords | Where-Object {
            $_.PSObject.Properties['ResultType'] -and $_.ResultType -eq 'Entered'
        })

    return [PSCustomObject]@{
        MatchedCount        = @($MatchedRecords).Count
        FailureReturnCount  = $failureReturnLines.Count
        SuccessReturnCount  = $successReturnLines.Count
        EnteredCount        = $enteredLines.Count
        UniqueSources       = @($sources)
        UniqueViaHosts      = @($viaHosts)
        EvidenceHostOverlap = @($overlapCanonicals | ForEach-Object { Resolve-DisplaySourceName $_ } | Sort-Object -Unique)
        CorroboratesTiming  = (@($MatchedRecords).Count -gt 0)
        CorroboratesHost    = (@($sources).Count -gt 0 -or @($viaHosts).Count -gt 0)
    }
}

function Get-NetlogonHostCorrelationStrength {
    [CmdletBinding()]
    param(
        [string[]]$EvidenceHostOverlap = @(),

        [string[]]$UniqueSources = @(),

        [string[]]$UniqueViaHosts = @(),

        [AllowNull()]
        [object[]]$MatchedRecords
    )

    $evidenceHostOverlapItems = @()
    if ($null -ne $EvidenceHostOverlap) {
        $evidenceHostOverlapItems = @($EvidenceHostOverlap)
    }

    $uniqueSourceItems = @()
    if ($null -ne $UniqueSources) {
        $uniqueSourceItems = @($UniqueSources)
    }

    $uniqueViaHostItems = @()
    if ($null -ne $UniqueViaHosts) {
        $uniqueViaHostItems = @($UniqueViaHosts)
    }

    $matchedRecordItems = @()
    if ($null -ne $MatchedRecords) {
        $matchedRecordItems = @($MatchedRecords)
    }

    if ($evidenceHostOverlapItems.Count -gt 0) {
        return 'HOST_OVERLAP'
    }

    if ($uniqueSourceItems.Count -gt 0 -or $uniqueViaHostItems.Count -gt 0) {
        return 'HOST_PRESENT_NO_OVERLAP'
    }

    if ($matchedRecordItems.Count -gt 0) {
        return 'TIMING_ONLY'
    }

    return 'NO_CORROBORATION'
}

function Get-NetlogonDisplayRecords {
    [CmdletBinding()]
    param(
        [AllowNull()]
        [object[]]$MatchedRecords,

        [switch]$IncludeSuccessReturns
    )

    $successCodes = @('0x0', '0x00000000', '0')

    return @(
        @($MatchedRecords | Where-Object {
                if (-not (
                        ($_.PSObject.Properties['ResultType'] -and $_.ResultType -eq 'Returns') -or
                        ($_.PSObject.Properties['ReturnCode'] -and -not [string]::IsNullOrWhiteSpace([string]$_.ReturnCode))
                    )) {
                    return $false
                }

                if ($IncludeSuccessReturns) {
                    return $true
                }

                if (-not ($_.PSObject.Properties['ReturnCode']) -or [string]::IsNullOrWhiteSpace([string]$_.ReturnCode)) {
                    return $true
                }

                (([string]$_.ReturnCode).Trim().ToLowerInvariant() -notin $successCodes)
            }) |
        Sort-Object TimeCreated, SourcePath, LineNumber
    )
}

function Get-NetlogonPatternSummary {
    [CmdletBinding()]
    param(
        [AllowNull()]
        [object[]]$MatchedRecords,

        [Parameter(Mandatory)]
        [datetime]$LockoutTime,

        [string[]]$EvidenceHostOverlap = @(),

        [string[]]$UniqueSources = @(),

        [string[]]$UniqueViaHosts = @()
    )

    $displayRecords = @(Get-NetlogonDisplayRecords -MatchedRecords $MatchedRecords -IncludeSuccessReturns)
    $enteredRecords = @($MatchedRecords | Where-Object {
            $_.PSObject.Properties['ResultType'] -and $_.ResultType -eq 'Entered'
        })

    $successCodes = @('0x0', '0x00000000', '0')
    $badPasswordCodes = @('0xc000006a')
    $lockedOutCodes = @('0xc0000234')

    $badPasswordReturns = [System.Collections.Generic.List[object]]::new()
    $successReturns = [System.Collections.Generic.List[object]]::new()
    $lockedOutReturns = [System.Collections.Generic.List[object]]::new()
    $otherFailureReturns = [System.Collections.Generic.List[object]]::new()

    foreach ($record in @($displayRecords)) {
        $normalizedCode = if ($record.PSObject.Properties['ReturnCode'] -and $record.ReturnCode) {
            ([string]$record.ReturnCode).Trim().ToLowerInvariant()
        } else {
            ''
        }

        if ($normalizedCode -in $badPasswordCodes) {
            [void]$badPasswordReturns.Add($record)
        } elseif ($normalizedCode -in $successCodes) {
            [void]$successReturns.Add($record)
        } elseif ($normalizedCode -in $lockedOutCodes) {
            [void]$lockedOutReturns.Add($record)
        } elseif (-not [string]::IsNullOrWhiteSpace($normalizedCode)) {
            [void]$otherFailureReturns.Add($record)
        }
    }

    $firstBadPasswordReturnTime = if ($badPasswordReturns.Count -gt 0) { [datetime]$badPasswordReturns[0].TimeCreated } else { $null }
    $lastBadPasswordReturnTime = if ($badPasswordReturns.Count -gt 0) { [datetime]$badPasswordReturns[$badPasswordReturns.Count - 1].TimeCreated } else { $null }
    $secondsFromLastBadPasswordReturnToLockout = if ($null -ne $lastBadPasswordReturnTime) {
        [math]::Round(($LockoutTime - $lastBadPasswordReturnTime).TotalSeconds, 1)
    } else {
        $null
    }

    $badPasswordViaHosts = @($badPasswordReturns | Where-Object {
            $_.PSObject.Properties['ViaHost'] -and -not [string]::IsNullOrWhiteSpace([string]$_.ViaHost)
        } | Select-Object -ExpandProperty ViaHost -Unique | Sort-Object)
    $allBadPasswordReturnsHaveViaHost = ($badPasswordReturns.Count -gt 0) -and ($badPasswordViaHosts.Count -gt 0) -and (
        @($badPasswordReturns | Where-Object {
                $_.PSObject.Properties['ViaHost'] -and -not [string]::IsNullOrWhiteSpace([string]$_.ViaHost)
            }).Count -eq $badPasswordReturns.Count
    )
    $badPasswordViaMode = if ($badPasswordReturns.Count -eq 0) {
        'NO_BAD_PASSWORD_RETURNS'
    } elseif ($allBadPasswordReturnsHaveViaHost -and $badPasswordViaHosts.Count -eq 1) {
        'CONSISTENT_VIA_HOST'
    } elseif ($allBadPasswordReturnsHaveViaHost) {
        'MULTIPLE_VIA_HOSTS'
    } elseif ($badPasswordViaHosts.Count -gt 0) {
        'MIXED_DIRECT_AND_VIA'
    } else {
        'DIRECT_ONLY'
    }

    $successBetweenBadPasswords = $false
    if ($badPasswordReturns.Count -ge 2 -and $successReturns.Count -gt 0) {
        $firstBad = [datetime]$badPasswordReturns[0].TimeCreated
        $lastBad = [datetime]$badPasswordReturns[$badPasswordReturns.Count - 1].TimeCreated
        foreach ($successRecord in @($successReturns)) {
            $successTime = [datetime]$successRecord.TimeCreated
            if ($successTime -gt $firstBad -and $successTime -lt $lastBad) {
                $successBetweenBadPasswords = $true
                break
            }
        }
    }

    return [PSCustomObject]@{
        DisplayedReturnRecordCount             = $displayRecords.Count
        EnteredRecordCount                     = $enteredRecords.Count
        BadPasswordReturnCount                 = $badPasswordReturns.Count
        SuccessReturnCount                     = $successReturns.Count
        LockedOutReturnCount                   = $lockedOutReturns.Count
        OtherFailureReturnCount                = $otherFailureReturns.Count
        FirstBadPasswordReturnTime             = $firstBadPasswordReturnTime
        LastBadPasswordReturnTime              = $lastBadPasswordReturnTime
        SecondsFromLastBadPasswordReturnToLockout = $secondsFromLastBadPasswordReturnToLockout
        SuccessBetweenBadPasswords             = $successBetweenBadPasswords
        AllBadPasswordReturnsHaveViaHost       = $allBadPasswordReturnsHaveViaHost
        BadPasswordViaHosts                    = @($badPasswordViaHosts)
        BadPasswordViaMode                     = $badPasswordViaMode
        HostCorrelationStrength                = Get-NetlogonHostCorrelationStrength `
            -EvidenceHostOverlap $EvidenceHostOverlap `
            -UniqueSources $UniqueSources `
            -UniqueViaHosts $UniqueViaHosts `
            -MatchedRecords $MatchedRecords
    }
}

function Get-NetlogonVerdict {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [int]$ReadableLogCount,

        [Parameter(Mandatory)]
        [int]$RawAccountHitCount,

        [Parameter(Mandatory)]
        [int]$ParsedAccountHitCount,

        [AllowNull()]
        [object[]]$MatchedRecords
    )

    if ($ReadableLogCount -eq 0) {
        return 'LOG_UNAVAILABLE'
    }

    if ($RawAccountHitCount -gt 0 -and $ParsedAccountHitCount -eq 0) {
        return 'FORMAT_UNCLEAR'
    }

    if (@($MatchedRecords).Count -eq 0) {
        return 'NO_MATCH'
    }

    return 'USEFUL_CORROBORATION'
}

function Get-NetlogonLogPaths {
    [CmdletBinding()]
    param([string]$ComputerName)

    if (Test-NetlogonLocalComputer -Name $ComputerName) {
        return [PSCustomObject]@{
            CurrentPath = "$env:windir\debug\netlogon.log"
            BackupPath  = "$env:windir\debug\netlogon.bak"
        }
    }

    return [PSCustomObject]@{
        CurrentPath = "\\$ComputerName\admin$\debug\netlogon.log"
        BackupPath  = "\\$ComputerName\admin$\debug\netlogon.bak"
    }
}

function Get-NetlogonEvidenceData {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$AccountName,

        [AllowNull()]
        [object[]]$TimelineEntries,

        [string]$DefaultDomainController,

        [ValidateRange(0, 30)]
        [int]$MinutesAfter = 2
    )

    $lineRecordCache = @{}
    $entries = [System.Collections.Generic.List[object]]::new()
    $latestLockoutTime = @(
        @($TimelineEntries | Where-Object { $null -ne $_ -and $_.PSObject.Properties['LockoutTime'] }) |
        ForEach-Object { [datetime]$_.LockoutTime } |
        Sort-Object -Descending
    ) | Select-Object -First 1

    foreach ($timelineEntry in @($TimelineEntries)) {
        if ($null -eq $timelineEntry) { continue }

        $lockoutTime = [datetime]$timelineEntry.LockoutTime
        $observationWindow = if ($timelineEntry.PSObject.Properties['ObservationWindow']) { [int]$timelineEntry.ObservationWindow } else { 10 }
        $windowStart = $lockoutTime.AddMinutes(-$observationWindow)
        $windowEnd = $lockoutTime.AddMinutes($MinutesAfter)
        $dcName = if ($timelineEntry.PSObject.Properties['DomainController'] -and $timelineEntry.DomainController) {
            [string]$timelineEntry.DomainController
        } elseif (-not [string]::IsNullOrWhiteSpace($DefaultDomainController)) {
            [string]$DefaultDomainController
        } else {
            ''
        }

        [string[]]$readablePaths = @()
        [object[]]$lineRecords = @()
        [string[]]$readErrors = @()

        if ([string]::IsNullOrWhiteSpace($dcName)) {
            $readErrors = @('No domain controller could be resolved for DC-only Netlogon corroboration on this lockout.')
        } else {
            $cacheKey = $dcName.Trim().ToLowerInvariant()
            if ($lineRecordCache.ContainsKey($cacheKey)) {
                $cached = $lineRecordCache[$cacheKey]
                $readablePaths = @($cached.ReadablePaths)
                $lineRecords = @($cached.LineRecords)
                $readErrors = @($cached.ReadErrors)
            } else {
                $logPaths = Get-NetlogonLogPaths -ComputerName $dcName
                $readablePaths = @(Get-ReadableNetlogonLogPaths -CurrentPath $logPaths.CurrentPath -BackupPath $logPaths.BackupPath)
                $lineRecordList = [System.Collections.Generic.List[object]]::new()
                $readErrorList = [System.Collections.Generic.List[string]]::new()

                foreach ($path in @($readablePaths)) {
                    try {
                        $lineNumber = 0
                        foreach ($line in @(Get-Content -LiteralPath $path -ErrorAction Stop)) {
                            $lineNumber++
                            [void]$lineRecordList.Add([PSCustomObject]@{
                                    SourcePath = $path
                                    LineNumber = $lineNumber
                                    Line       = [string]$line
                                })
                        }
                    } catch {
                        [void]$readErrorList.Add("Failed to read '$path': $($_.Exception.Message)")
                    }
                }

                $lineRecords = @($lineRecordList)
                $readErrors = @($readErrorList)
                $parsedAccountData = Get-NetlogonParsedAccountData `
                    -LineRecords $lineRecords `
                    -AccountName $AccountName `
                    -ReferenceTime $(if ($latestLockoutTime) { [datetime]$latestLockoutTime } else { $lockoutTime })
                $lineRecordCache[$cacheKey] = [PSCustomObject]@{
                    ReadablePaths        = @($readablePaths)
                    LineRecords          = @($lineRecords)
                    ReadErrors           = @($readErrors)
                    RawAccountHitCount   = $parsedAccountData.RawAccountHitCount
                    ParsedAccountHitCount = $parsedAccountData.ParsedAccountHitCount
                    ParsedAccountRecords = @($parsedAccountData.ParsedAccountRecords)
                }
            }
        }

        $cachedAccountData = if (-not [string]::IsNullOrWhiteSpace($dcName)) { $lineRecordCache[$cacheKey] } else { $null }
        $windowAnalysis = Get-NetlogonWindowAnalysis `
            -ParsedAccountRecords $(if ($cachedAccountData) { @($cachedAccountData.ParsedAccountRecords) } else { @() }) `
            -RawAccountHitCount $(if ($cachedAccountData) { [int]$cachedAccountData.RawAccountHitCount } else { 0 }) `
            -ParsedAccountHitCount $(if ($cachedAccountData) { [int]$cachedAccountData.ParsedAccountHitCount } else { 0 }) `
            -WindowStart $windowStart `
            -WindowEnd $windowEnd

        $observedSourceNames = @(
            @($timelineEntry.CausalEvents | Where-Object {
                    $_.PSObject.Properties['Source'] -and
                    -not [string]::IsNullOrWhiteSpace([string]$_.Source)
                } | Select-Object -ExpandProperty Source -Unique)
        )
        $correlation = Get-NetlogonEvidenceCorrelationSummary `
            -MatchedRecords $windowAnalysis.MatchedRecords `
            -CallerComputer $timelineEntry.CallerComputer `
            -ObservedSourceNames $observedSourceNames
        $patternSummary = Get-NetlogonPatternSummary `
            -MatchedRecords $windowAnalysis.MatchedRecords `
            -LockoutTime $lockoutTime `
            -EvidenceHostOverlap $correlation.EvidenceHostOverlap `
            -UniqueSources $correlation.UniqueSources `
            -UniqueViaHosts $correlation.UniqueViaHosts
        $verdict = Get-NetlogonVerdict `
            -ReadableLogCount $readablePaths.Count `
            -RawAccountHitCount $windowAnalysis.RawAccountHitCount `
            -ParsedAccountHitCount $windowAnalysis.ParsedAccountHitCount `
            -MatchedRecords $windowAnalysis.MatchedRecords

        [void]$entries.Add([PSCustomObject]@{
            LockoutTime            = $lockoutTime
            DomainController       = $dcName
            CallerComputer         = if ($timelineEntry.PSObject.Properties['CallerComputer']) { $timelineEntry.CallerComputer } else { '' }
            ObservationWindow      = $observationWindow
            WindowStart            = $windowStart
            WindowEnd              = $windowEnd
            CollectionScope        = 'DCOnly'
            ReadableLogs           = @($readablePaths)
            ReadErrors             = @($readErrors)
            RawAccountHitCount     = $windowAnalysis.RawAccountHitCount
            ParsedAccountHitCount  = $windowAnalysis.ParsedAccountHitCount
            MatchedLineCount       = $correlation.MatchedCount
            FailureReturnCount     = $correlation.FailureReturnCount
            SuccessReturnCount     = $correlation.SuccessReturnCount
            EnteredCount           = $correlation.EnteredCount
            UniqueSources          = @($correlation.UniqueSources)
            UniqueViaHosts         = @($correlation.UniqueViaHosts)
            EvidenceHostOverlap    = @($correlation.EvidenceHostOverlap)
            HostCorrelationStrength = $patternSummary.HostCorrelationStrength
            DisplayedReturnRecordCount = $patternSummary.DisplayedReturnRecordCount
            BadPasswordReturnCount = $patternSummary.BadPasswordReturnCount
            LockedOutReturnCount   = $patternSummary.LockedOutReturnCount
            OtherFailureReturnCount = $patternSummary.OtherFailureReturnCount
            FirstBadPasswordReturnTime = $patternSummary.FirstBadPasswordReturnTime
            LastBadPasswordReturnTime = $patternSummary.LastBadPasswordReturnTime
            SecondsFromLastBadPasswordReturnToLockout = $patternSummary.SecondsFromLastBadPasswordReturnToLockout
            SuccessBetweenBadPasswords = $patternSummary.SuccessBetweenBadPasswords
            AllBadPasswordReturnsHaveViaHost = $patternSummary.AllBadPasswordReturnsHaveViaHost
            BadPasswordViaHosts    = @($patternSummary.BadPasswordViaHosts)
            BadPasswordViaMode     = $patternSummary.BadPasswordViaMode
            CorroboratesTiming     = $correlation.CorroboratesTiming
            CorroboratesHost       = $correlation.CorroboratesHost
            Verdict                = $verdict
            MatchedRecords         = @($windowAnalysis.MatchedRecords)
            Interpretation         = 'Netlogon corroborates host/time activity on the DC. It does not prove the exact threshold-crossing subset and does not identify the originating process on its own.'
        })
    }

    return @($entries)
}

function Test-IsIPAddress {
    param([string]$Value)

    if ([string]::IsNullOrWhiteSpace($Value)) { return $false }

    $parsedAddress = $null
    return [System.Net.IPAddress]::TryParse($Value.Trim(), [ref]$parsedAddress)
}

function Register-SourceAlias {
    param(
        [string]$Alias,
        [string]$CanonicalName
    )

    if ([string]::IsNullOrWhiteSpace($Alias) -or
        [string]::IsNullOrWhiteSpace($CanonicalName)) {
        return
    }

    $normalizedCanonical = $CanonicalName.Trim()
    if ($Script:CanonicalLocalSource) {
        $canonicalLower = $normalizedCanonical.ToLowerInvariant()
        if (($Script:LocalhostAliases -contains $canonicalLower) -or
            (Test-IsLocalComputer $normalizedCanonical)) {
            $normalizedCanonical = $Script:CanonicalLocalSource
        }
    }

    $trimmedAlias = $Alias.Trim()
    $Script:SourceAliasMap[$trimmedAlias.ToLowerInvariant()] = $normalizedCanonical

    if (-not $Script:CanonicalSourceAliases.ContainsKey($normalizedCanonical)) {
        $Script:CanonicalSourceAliases[$normalizedCanonical] = [System.Collections.Generic.List[string]]::new()
    }

    $aliasList = $Script:CanonicalSourceAliases[$normalizedCanonical]
    if (-not ($aliasList -contains $trimmedAlias)) {
        [void]$aliasList.Add($trimmedAlias)
    }
}

function Resolve-CanonicalSourceName {
    param([string]$SourceName)

    if ([string]::IsNullOrWhiteSpace($SourceName)) { return $null }

    $trimmed = $SourceName.Trim()
    $lowered = $trimmed.ToLowerInvariant()

    if ($Script:LocalhostAliases.Count -gt 0 -and
        ($Script:LocalhostAliases -contains $lowered) -and
        $Script:CanonicalLocalSource) {
        return $Script:CanonicalLocalSource
    }

    if ($Script:SourceAliasMap.ContainsKey($lowered)) {
        $mappedCanonical = $Script:SourceAliasMap[$lowered]
        if ($Script:CanonicalLocalSource -and $mappedCanonical) {
            $mappedLower = $mappedCanonical.Trim().ToLowerInvariant()
            if (($Script:LocalhostAliases -contains $mappedLower) -or
                (Test-IsLocalComputer $mappedCanonical)) {
                return $Script:CanonicalLocalSource
            }
        }
        return $mappedCanonical
    }

    if ($Script:CanonicalLocalSource) {
        $trimmedShort = ($trimmed -split '\.')[0]
        $localShort = ($Script:CanonicalLocalSource -split '\.')[0]
        if ($trimmedShort -ieq $localShort) {
            return $Script:CanonicalLocalSource
        }
    }

    return $trimmed
}

function Resolve-DisplaySourceName {
    param([string]$SourceName)

    $canonicalName = Resolve-CanonicalSourceName $SourceName
    if ([string]::IsNullOrWhiteSpace($canonicalName)) { return $SourceName }

    if (Test-IsLocalComputer $canonicalName) {
        return "$canonicalName (this DC)"
    }

    return $canonicalName
}

function ConvertTo-SourceCredentialOverrideMap {
    <#
    .SYNOPSIS
        Normalizes a per-source PSCredential override hashtable against the
        current canonical source alias map.
    #>
    param([hashtable]$InputMap)

    $normalized = @{}
    if (-not $InputMap) { return $normalized }

    foreach ($rawKey in @($InputMap.Keys | Sort-Object)) {
        if ([string]::IsNullOrWhiteSpace([string]$rawKey)) {
            throw "SourceCredentialMap keys must be non-empty source names."
        }

        $credentialValue = $InputMap[$rawKey]
        if ($null -eq $credentialValue -or -not ($credentialValue -is [System.Management.Automation.PSCredential])) {
            throw "SourceCredentialMap['$rawKey'] must be a PSCredential."
        }

        $canonicalKey = Resolve-CanonicalSourceName ([string]$rawKey)
        if ([string]::IsNullOrWhiteSpace($canonicalKey)) {
            $canonicalKey = ([string]$rawKey).Trim()
        }

        $normalized[$canonicalKey] = $credentialValue
        Write-Verbose "Source credential override mapped '$rawKey' -> '$canonicalKey' as $($credentialValue.UserName)"
    }

    return $normalized
}

function Get-SourceCredentialRoute {
    <#
    .SYNOPSIS
        Resolves which credential, if any, should be used for a specific
        source-host operation.
    #>
    param(
        [string]$SourceName,

        [PSCredential]$GlobalCredential,

        [PSCredential]$DefaultSourceCredential,

        [hashtable]$SourceCredentialOverrides
    )

    $canonicalSource = if ([string]::IsNullOrWhiteSpace($SourceName)) {
        $null
    } else {
        Resolve-CanonicalSourceName $SourceName
    }

    $isLocalSource = $false
    if ($canonicalSource) {
        $canonicalLower = $canonicalSource.ToLowerInvariant()
        $canonicalShort = ($canonicalSource -split '\.')[0]
        $localCanonicalShort = if ($Script:CanonicalLocalSource) { ($Script:CanonicalLocalSource -split '\.')[0] } else { $null }
        $isLocalSource = ((Test-IsLocalComputer $canonicalSource) -or
            ($Script:LocalhostAliases -contains $canonicalLower) -or
            ($localCanonicalShort -and $canonicalShort -ieq $localCanonicalShort))
    }

    if ($isLocalSource) {
        return [PSCustomObject]@{
            SourceName               = $SourceName
            CanonicalSource          = $canonicalSource
            Credential               = $null
            CredentialUserName       = $null
            Route                    = 'local'
            RouteLabel               = 'local execution context'
            UsesExplicitCredential   = $false
            AllowsSchtasksRpcFallback = $true
        }
    }

    if ($SourceCredentialOverrides) {
        if ($canonicalSource -and $SourceCredentialOverrides.ContainsKey($canonicalSource)) {
            $overrideCredential = $SourceCredentialOverrides[$canonicalSource]
            return [PSCustomObject]@{
                SourceName               = $SourceName
                CanonicalSource          = $canonicalSource
                Credential               = $overrideCredential
                CredentialUserName       = $overrideCredential.UserName
                Route                    = 'per_source_override'
                RouteLabel               = 'per-source override'
                UsesExplicitCredential   = $true
                AllowsSchtasksRpcFallback = $false
            }
        }

        foreach ($overrideKey in @($SourceCredentialOverrides.Keys)) {
            if ($canonicalSource -and (Test-SourceNameMatch $overrideKey $canonicalSource)) {
                $overrideCredential = $SourceCredentialOverrides[$overrideKey]
                return [PSCustomObject]@{
                    SourceName               = $SourceName
                    CanonicalSource          = $canonicalSource
                    Credential               = $overrideCredential
                    CredentialUserName       = $overrideCredential.UserName
                    Route                    = 'per_source_override'
                    RouteLabel               = 'per-source override'
                    UsesExplicitCredential   = $true
                    AllowsSchtasksRpcFallback = $false
                }
            }
        }
    }

    if ($DefaultSourceCredential) {
        return [PSCustomObject]@{
            SourceName               = $SourceName
            CanonicalSource          = $canonicalSource
            Credential               = $DefaultSourceCredential
            CredentialUserName       = $DefaultSourceCredential.UserName
            Route                    = 'source_default'
            RouteLabel               = 'source default'
            UsesExplicitCredential   = $true
            AllowsSchtasksRpcFallback = $false
        }
    }

    if ($GlobalCredential) {
        return [PSCustomObject]@{
            SourceName               = $SourceName
            CanonicalSource          = $canonicalSource
            Credential               = $GlobalCredential
            CredentialUserName       = $GlobalCredential.UserName
            Route                    = 'global_fallback'
            RouteLabel               = 'global fallback'
            UsesExplicitCredential   = $true
            AllowsSchtasksRpcFallback = $false
        }
    }

    return [PSCustomObject]@{
        SourceName               = $SourceName
        CanonicalSource          = $canonicalSource
        Credential               = $null
        CredentialUserName       = $null
        Route                    = 'current_session'
        RouteLabel               = 'current session'
        UsesExplicitCredential   = $false
        AllowsSchtasksRpcFallback = $true
    }
}

function Get-TestWsManParameters {
    <#
    .SYNOPSIS
        Builds a Test-WSMan splat that stays compatible with alternate
        credentials.
    #>
    param(
        [Parameter(Mandatory)]
        [string]$ComputerName,

        [PSCredential]$Credential
    )

    $wsManParams = @{
        ComputerName = $ComputerName
        ErrorAction  = 'Stop'
    }

    if ($Credential) {
        $wsManParams['Credential'] = $Credential
        $wsManParams['Authentication'] = 'Default'
    }

    return $wsManParams
}

function New-SourceAccessCacheEntry {
    [PSCustomObject]@{
        DNS       = $false
        WinRM     = $false
        RPC       = $false
        Reachable = $false
        Method    = $null
    }
}

function Get-SourceAccessCacheEntry {
    param(
        [string]$SourceName,
        [switch]$Create
    )

    if ([string]::IsNullOrWhiteSpace($SourceName)) { return $null }

    $resolvedKey = Resolve-CanonicalSourceName $SourceName
    if ([string]::IsNullOrWhiteSpace($resolvedKey)) {
        $resolvedKey = $SourceName.Trim()
    }

    if ($Script:SourceAccessCache.ContainsKey($resolvedKey)) {
        return $Script:SourceAccessCache[$resolvedKey]
    }

    foreach ($existingKey in @($Script:SourceAccessCache.Keys)) {
        if (Test-SourceNameMatch $resolvedKey $existingKey) {
            return $Script:SourceAccessCache[$existingKey]
        }
    }

    if ($Create) {
        $entry = New-SourceAccessCacheEntry
        $Script:SourceAccessCache[$resolvedKey] = $entry
        return $entry
    }

    return $null
}

function Get-SourceAccessCapabilityState {
    param(
        [string]$SourceName,
        [string]$Capability
    )

    $entry = Get-SourceAccessCacheEntry -SourceName $SourceName
    $usableProperty = "${Capability}Usable"
    $reasonProperty = "${Capability}FailureReason"

    if ($null -eq $entry -or -not $entry.PSObject.Properties[$usableProperty]) {
        return [PSCustomObject]@{
            Known         = $false
            Usable        = $null
            FailureReason = $null
        }
    }

    $failureReason = $null
    if ($entry.PSObject.Properties[$reasonProperty]) {
        $failureReason = $entry.$reasonProperty
    }

    return [PSCustomObject]@{
        Known         = $true
        Usable        = $entry.$usableProperty
        FailureReason = $failureReason
    }
}

function Set-SourceAccessCapabilityState {
    param(
        [string]$SourceName,
        [string]$Capability,
        [AllowNull()]$Usable,
        [string]$FailureReason
    )

    $entry = Get-SourceAccessCacheEntry -SourceName $SourceName -Create
    if ($null -eq $entry) { return }

    $usableProperty = "${Capability}Usable"
    $reasonProperty = "${Capability}FailureReason"

    if (-not $entry.PSObject.Properties[$usableProperty]) {
        Add-Member -InputObject $entry -NotePropertyName $usableProperty -NotePropertyValue $null -Force
    }
    if (-not $entry.PSObject.Properties[$reasonProperty]) {
        Add-Member -InputObject $entry -NotePropertyName $reasonProperty -NotePropertyValue $null -Force
    }

    $entry.$usableProperty = $Usable
    if ($Usable -eq $false) {
        $entry.$reasonProperty = $FailureReason
    } else {
        $entry.$reasonProperty = $null
    }
}

function Test-IsTransportBlockingErrorMessage {
    param([string]$Message)

    if ([string]::IsNullOrWhiteSpace($Message)) { return $false }

    return ($Message -match '(?i)Access is denied|Attempted to perform an unauthorized operation|Connecting to remote server .* failed|The RPC server is unavailable|The network path was not found|WinRM cannot complete the operation|The client cannot connect|The WS-Management service cannot process the request|The server name cannot be resolved')
}

function Select-CanonicalSourceName {
    param([string[]]$CandidateNames)

    $uniqueCandidates = @($CandidateNames |
        Where-Object { $_ -and $_.Trim() -ne '' } |
        ForEach-Object { $_.Trim() } |
        Sort-Object -Unique)

    if ($uniqueCandidates.Count -eq 0) { return $null }

    $fqdnCandidates = @($uniqueCandidates | Where-Object {
        -not (Test-IsIPAddress $_) -and $_ -match '\.'
    })
    if ($fqdnCandidates.Count -gt 0) {
        return ($fqdnCandidates | Sort-Object Length -Descending | Select-Object -First 1)
    }

    $hostCandidates = @($uniqueCandidates | Where-Object { -not (Test-IsIPAddress $_) })
    if ($hostCandidates.Count -gt 0) {
        return ($hostCandidates | Sort-Object Length -Descending | Select-Object -First 1)
    }

    return $uniqueCandidates[0]
}

function Get-SourceIdentityRecord {
    param([string]$SourceName)

    $trimmed = $SourceName.Trim()
    $isIpAddress = Test-IsIPAddress $trimmed
    $resolvedHost = $null
    $ipAddresses = [System.Collections.Generic.List[string]]::new()

    try {
        $dnsResult = [System.Net.Dns]::GetHostEntry($trimmed)
        if ($dnsResult.HostName) {
            $resolvedHost = $dnsResult.HostName
        }

        foreach ($addr in $dnsResult.AddressList) {
            if ($addr) {
                $addrText = $addr.IPAddressToString
                if ($addrText -and -not ($ipAddresses -contains $addrText)) {
                    [void]$ipAddresses.Add($addrText)
                }
            }
        }

        if ($isIpAddress -and $resolvedHost) {
            Write-Info "Resolved IP $trimmed -> $resolvedHost"
        } elseif ($resolvedHost) {
            Write-Verbose "Resolved hostname $trimmed -> $resolvedHost ($(@($ipAddresses) -join ', '))"
        }
    } catch {
        Write-Verbose "Source identity lookup failed for '$trimmed': $($_.Exception.Message)"
    }

    if ($isIpAddress -and -not ($ipAddresses -contains $trimmed)) {
        [void]$ipAddresses.Add($trimmed)
    }

    [PSCustomObject]@{
        RawSource   = $trimmed
        IsIPAddress = $isIpAddress
        DnsHostName = $resolvedHost
        IPAddresses = @($ipAddresses | Sort-Object -Unique)
    }
}

function Initialize-SourceAliasMap {
    param([string[]]$SourceNames)

    $Script:SourceAliasMap = @{}
    $Script:CanonicalSourceAliases = @{}

    $cleanSources = @($SourceNames |
        Where-Object { $_ -and $_.Trim() -ne '' -and $_ -ne '-' } |
        ForEach-Object { $_.Trim() } |
        Sort-Object -Unique)

    if ($cleanSources.Count -eq 0) { return }

    $identityRecords = [System.Collections.Generic.List[object]]::new()
    foreach ($src in $cleanSources) {
        if ($Script:LocalhostAliases.Count -gt 0 -and
            ($Script:LocalhostAliases -contains $src.ToLowerInvariant())) {
            continue
        }
        [void]$identityRecords.Add((Get-SourceIdentityRecord -SourceName $src))
    }

    $groups = [System.Collections.Generic.List[object]]::new()
    foreach ($record in $identityRecords) {
        $matchingIndexes = [System.Collections.Generic.List[int]]::new()

        for ($idx = 0; $idx -lt $groups.Count; $idx++) {
            $group = $groups[$idx]

            $sharedIp = @($record.IPAddresses | Where-Object { $group.IPAddresses -contains $_ }).Count -gt 0
            $sameDnsHost = $false
            if ($record.DnsHostName) {
                $sameDnsHost = $group.DnsHosts -contains $record.DnsHostName.ToLowerInvariant()
            }

            if ($sharedIp -or $sameDnsHost) {
                [void]$matchingIndexes.Add($idx)
            }
        }

        if ($matchingIndexes.Count -eq 0) {
            $newGroup = [PSCustomObject]@{
                Records    = [System.Collections.Generic.List[object]]::new()
                IPAddresses = [System.Collections.Generic.List[string]]::new()
                DnsHosts   = [System.Collections.Generic.List[string]]::new()
            }
            [void]$newGroup.Records.Add($record)
            foreach ($ip in $record.IPAddresses) {
                if (-not ($newGroup.IPAddresses -contains $ip)) {
                    [void]$newGroup.IPAddresses.Add($ip)
                }
            }
            if ($record.DnsHostName) {
                [void]$newGroup.DnsHosts.Add($record.DnsHostName.ToLowerInvariant())
            }
            [void]$groups.Add($newGroup)
            continue
        }

        $primaryIndex = $matchingIndexes[0]
        $primaryGroup = $groups[$primaryIndex]
        [void]$primaryGroup.Records.Add($record)
        foreach ($ip in $record.IPAddresses) {
            if (-not ($primaryGroup.IPAddresses -contains $ip)) {
                [void]$primaryGroup.IPAddresses.Add($ip)
            }
        }
        if ($record.DnsHostName) {
            $dnsLower = $record.DnsHostName.ToLowerInvariant()
            if (-not ($primaryGroup.DnsHosts -contains $dnsLower)) {
                [void]$primaryGroup.DnsHosts.Add($dnsLower)
            }
        }

        if ($matchingIndexes.Count -gt 1) {
            for ($mergePos = $matchingIndexes.Count - 1; $mergePos -ge 1; $mergePos--) {
                $mergeIndex = $matchingIndexes[$mergePos]
                $mergeGroup = $groups[$mergeIndex]

                foreach ($mergeRecord in $mergeGroup.Records) {
                    if (-not ($primaryGroup.Records.RawSource -contains $mergeRecord.RawSource)) {
                        [void]$primaryGroup.Records.Add($mergeRecord)
                    }
                }
                foreach ($mergeIp in $mergeGroup.IPAddresses) {
                    if (-not ($primaryGroup.IPAddresses -contains $mergeIp)) {
                        [void]$primaryGroup.IPAddresses.Add($mergeIp)
                    }
                }
                foreach ($mergeDns in $mergeGroup.DnsHosts) {
                    if (-not ($primaryGroup.DnsHosts -contains $mergeDns)) {
                        [void]$primaryGroup.DnsHosts.Add($mergeDns)
                    }
                }

                $groups.RemoveAt($mergeIndex)
            }
        }
    }

    foreach ($group in $groups) {
        $canonicalName = Select-CanonicalSourceName -CandidateNames @(
            @($group.Records | ForEach-Object { $_.RawSource }) +
            @($group.Records | ForEach-Object { $_.DnsHostName })
        )
        if ([string]::IsNullOrWhiteSpace($canonicalName)) { continue }

        $aliasNames = [System.Collections.Generic.List[string]]::new()
        foreach ($groupRecord in $group.Records) {
            Register-SourceAlias -Alias $groupRecord.RawSource -CanonicalName $canonicalName
            if (-not ($aliasNames -contains $groupRecord.RawSource)) {
                [void]$aliasNames.Add($groupRecord.RawSource)
            }

            if ($groupRecord.DnsHostName) {
                Register-SourceAlias -Alias $groupRecord.DnsHostName -CanonicalName $canonicalName
                if (-not ($aliasNames -contains $groupRecord.DnsHostName)) {
                    [void]$aliasNames.Add($groupRecord.DnsHostName)
                }
            }

            foreach ($ipAddr in $groupRecord.IPAddresses) {
                Register-SourceAlias -Alias $ipAddr -CanonicalName $canonicalName
                if (-not ($aliasNames -contains $ipAddr)) {
                    [void]$aliasNames.Add($ipAddr)
                }
            }
        }

        $pairedAliases = @($aliasNames | Where-Object { $_ -and $_ -ine $canonicalName } | Sort-Object -Unique)
        if ($pairedAliases.Count -gt 0) {
            Write-Verbose "Canonical source '$canonicalName' merges aliases: $($pairedAliases -join ', ')"
        }
    }

    $pairCounts = @{}
    foreach ($ntlmEvt in $Script:Findings.NTLMFailures) {
        if (-not $ntlmEvt.SourceWorkstation -or $ntlmEvt.SourceWorkstation -eq '-' -or
            -not $ntlmEvt.TimeCreated) {
            continue
        }

        $paired4625 = @($Script:Findings.DCFailedLogons | Where-Object {
            $_.SourceIP -and $_.SourceIP -ne '-' -and $_.TimeCreated -and
            [math]::Abs(($_.TimeCreated - $ntlmEvt.TimeCreated).TotalSeconds) -lt 1
        })

        foreach ($matchEvt in $paired4625) {
            $pairKey = "$($ntlmEvt.SourceWorkstation)`n$($matchEvt.SourceIP)"
            if (-not $pairCounts.ContainsKey($pairKey)) {
                $pairCounts[$pairKey] = 0
            }
            $pairCounts[$pairKey]++
        }
    }

    foreach ($pairEntry in @($pairCounts.GetEnumerator() |
            Sort-Object -Property @{ Expression = { $_.Value }; Descending = $true }, Key)) {
        if ($pairEntry.Value -lt 2) { continue }

        $pairKey = [string]$pairEntry.Key

        $pairParts = $pairKey -split "`n", 2
        if ($pairParts.Count -ne 2) { continue }

        $hostSource = $pairParts[0]
        $ipSource = $pairParts[1]

        $hostAliasKnown = $Script:SourceAliasMap.ContainsKey($hostSource.Trim().ToLowerInvariant())
        $ipAliasKnown = $Script:SourceAliasMap.ContainsKey($ipSource.Trim().ToLowerInvariant())

        $hostCanonical = if ($hostAliasKnown) { Resolve-CanonicalSourceName $hostSource } else { $null }
        $ipCanonical = if ($ipAliasKnown) { Resolve-CanonicalSourceName $ipSource } else { $null }

        if ($hostAliasKnown -and
            $hostCanonical -and
            $hostCanonical -ieq $hostSource -and
            -not (Test-IsIPAddress $hostCanonical) -and
            $hostCanonical -notmatch '\.') {
            $hostAliasKnown = $false
            $hostCanonical = $null
        }

        if ($ipAliasKnown -and
            $ipCanonical -and
            $ipCanonical -ieq $ipSource -and
            -not (Test-IsIPAddress $ipCanonical) -and
            $ipCanonical -notmatch '\.') {
            $ipAliasKnown = $false
            $ipCanonical = $null
        }

        if ($hostCanonical -and $ipCanonical -and $hostCanonical -ieq $ipCanonical) {
            continue
        }
        if ($hostAliasKnown -and $ipAliasKnown -and
            $hostCanonical -and $ipCanonical -and
            $hostCanonical -ine $ipCanonical) {
            Write-Verbose "Skipping timestamp-paired source correlation for '$hostSource' and '$ipSource' because they already resolve to different canonical sources ('$hostCanonical' vs '$ipCanonical')."
            continue
        }

        $canonicalName = Select-CanonicalSourceName -CandidateNames @($hostCanonical, $ipCanonical, $hostSource, $ipSource)
        if ([string]::IsNullOrWhiteSpace($canonicalName)) { continue }

        Register-SourceAlias -Alias $hostSource -CanonicalName $canonicalName
        Register-SourceAlias -Alias $ipSource -CanonicalName $canonicalName
        if ($hostCanonical) { Register-SourceAlias -Alias $hostCanonical -CanonicalName $canonicalName }
        if ($ipCanonical)   { Register-SourceAlias -Alias $ipCanonical -CanonicalName $canonicalName }

        Write-Verbose "Timestamp-paired source correlation linked '$hostSource' and '$ipSource' -> '$canonicalName' ($($pairEntry.Value) pair(s))"
    }
}

function Test-SourceNameMatch {
    <#
    .SYNOPSIS
        Returns $true when two source identifiers refer to the same machine
        using only safe equivalence rules (exact match, FQDN/short-name match,
        or known localhost/DC aliases).
    #>
    param(
        [string]$Left,
        [string]$Right
    )

    if ([string]::IsNullOrWhiteSpace($Left) -or [string]::IsNullOrWhiteSpace($Right)) {
        return $false
    }

    $leftTrim  = $Left.Trim()
    $rightTrim = $Right.Trim()

    $leftCanonical  = Resolve-CanonicalSourceName $leftTrim
    $rightCanonical = Resolve-CanonicalSourceName $rightTrim

    if ($leftCanonical -and $rightCanonical -and $leftCanonical -ieq $rightCanonical) {
        return $true
    }

    if ($Script:LocalhostAliases.Count -gt 0) {
        $leftLower  = $leftCanonical.ToLowerInvariant()
        $rightLower = $rightCanonical.ToLowerInvariant()
        if (($Script:LocalhostAliases -contains $leftLower) -and
            ($Script:LocalhostAliases -contains $rightLower)) {
            return $true
        }
    }

    $leftShort  = ($leftCanonical -split '\.')[0]
    $rightShort = ($rightCanonical -split '\.')[0]
    return ($leftShort -ieq $rightShort)
}

function Get-SourceEvidenceEntry {
    param(
        [string]$SourceName,
        [switch]$Create
    )

    if ([string]::IsNullOrWhiteSpace($SourceName)) { return $null }

    $resolvedKey = Resolve-CanonicalSourceName $SourceName
    if (-not $resolvedKey) { return $null }

    if (-not $Script:SourceEvidence.ContainsKey($resolvedKey)) {
        foreach ($existingKey in $Script:SourceEvidence.Keys) {
            if (Test-SourceNameMatch $resolvedKey $existingKey) {
                $resolvedKey = $existingKey
                break
            }
        }
    }

    if (-not $resolvedKey) { return $null }

    if (-not $Script:SourceEvidence.ContainsKey($resolvedKey) -and $Create) {
        $Script:SourceEvidence[$resolvedKey] = [PSCustomObject]@{
            SourceName               = $resolvedKey
            Primary4740Hits          = 0
            WinRmAvailable           = $false
            RpcAvailable             = $false
            Reachable                = $false
            SourceEventsCollected    = $false
            Phase4QuerySucceeded     = $false
            Phase5ArtifactsCollected = $false
            Phase5QuerySucceeded     = $false
            SourceProcessIdentified  = $false
            SourceDataObtained       = $false
            EvidenceMode             = 'none'
            LastAccessMethod         = $null
        }
    }

    if ($Script:SourceEvidence.ContainsKey($resolvedKey)) {
        return $Script:SourceEvidence[$resolvedKey]
    }

    return $null
}

function Update-SourceEvidenceMode {
    param([string]$SourceName)

    $entry = Get-SourceEvidenceEntry -SourceName $SourceName -Create
    if (-not $entry) { return }

    $entry.SourceDataObtained = [bool]($entry.SourceEventsCollected -or
        $entry.Phase5QuerySucceeded -or
        $entry.Phase5ArtifactsCollected)

    if ($entry.SourceProcessIdentified) {
        $entry.EvidenceMode = 'source_process'
    } elseif ($entry.SourceDataObtained -and $entry.Phase5ArtifactsCollected) {
        $entry.EvidenceMode = 'source_data+artifacts'
    } elseif ($entry.SourceDataObtained) {
        $entry.EvidenceMode = 'source_data'
    } elseif ($entry.Reachable -and $entry.WinRmAvailable -and -not $entry.RpcAvailable) {
        $entry.EvidenceMode = 'winrm_only_no_data'
    } elseif ($entry.Reachable) {
        $entry.EvidenceMode = 'reachable_no_data'
    } else {
        $entry.EvidenceMode = 'unreachable'
    }
}

function Update-SourceEvidenceAccess {
    param(
        [string]$SourceName,
        [bool]$WinRmAvailable,
        [bool]$RpcAvailable,
        [bool]$Reachable,
        [string]$Method
    )

    $entry = Get-SourceEvidenceEntry -SourceName $SourceName -Create
    if (-not $entry) { return }

    $entry.WinRmAvailable = $WinRmAvailable
    $entry.RpcAvailable   = $RpcAvailable
    $entry.Reachable      = $Reachable
    $entry.LastAccessMethod = $Method
    Update-SourceEvidenceMode -SourceName $entry.SourceName
}

function Write-Banner {
    param([string]$Text, [string]$Color = 'Cyan')
    $divider = '=' * 80
    Write-Host ""
    Write-Host $divider -ForegroundColor $Color
    Write-Host "  $Text" -ForegroundColor $Color
    Write-Host $divider -ForegroundColor $Color
}

function Write-Phase {
    param([string]$Phase, [string]$Description)
    Write-Host ""
    Write-Host "  [$Phase] " -ForegroundColor Yellow -NoNewline
    Write-Host $Description -ForegroundColor White
    Write-Host "  $('-' * 70)" -ForegroundColor DarkGray
}

function Write-Detail {
    param([string]$Label, [string]$Value, [string]$ValueColor = 'White')
    Write-Host "    $($Label): " -ForegroundColor Gray -NoNewline
    Write-Host $Value -ForegroundColor $ValueColor
}

function Write-Success { param([string]$Msg) Write-Host "    [OK] $Msg" -ForegroundColor Green }
function Write-Warn    { param([string]$Msg) Write-Host "    [!]  $Msg" -ForegroundColor Yellow }
function Write-Fail    { param([string]$Msg) Write-Host "    [X]  $Msg" -ForegroundColor Red }
function Write-Info    { param([string]$Msg) Write-Host "    [-]  $Msg" -ForegroundColor DarkGray }

# Cache for parsed event XML data -- avoids calling ToXml() repeatedly
# for the same event when extracting multiple properties.
# Key = "MachineName|RecordId", Value = hashtable of field name -> value
$Script:EventPropCache = @{}
$Script:EventPropSchemaNoticeCache = @{}
$Script:EventPropAugmentationNoticeCache = @{}
$Script:EventPropRuntimeStats = @{}
$Script:CurrentEventPropPhase = 'Unscoped'

function Get-EventPropertyMap {
    param([object]$Event)

    if (-not $Event) { return @{} }

    $eid = $Event.Id
    switch ($eid) {
        4740 {
            return @{ 'TargetUserName'=0; 'TargetDomainName'=1; 'TargetSid'=2;
                      'SubjectUserSid'=3; 'SubjectUserName'=4; 'SubjectDomainName'=5;
                      'SubjectLogonId'=6 }
        }
        4771 {
            return @{ 'TargetUserName'=0; 'TargetSid'=1; 'ServiceName'=2;
                      'TicketOptions'=3; 'Status'=4; 'PreAuthType'=5;
                      'IpAddress'=6; 'IpPort'=7; 'CertIssuerName'=8;
                      'CertSerialNumber'=9; 'CertThumbprint'=10 }
        }
        4776 {
            return @{ 'PackageName'=0; 'TargetUserName'=1; 'Workstation'=2; 'Status'=3 }
        }
        4625 {
            return @{ 'SubjectUserSid'=0; 'SubjectUserName'=1; 'SubjectDomainName'=2;
                      'SubjectLogonId'=3; 'TargetUserSid'=4; 'TargetUserName'=5;
                      'TargetDomainName'=6; 'Status'=7; 'FailureReason'=8;
                      'SubStatus'=9; 'LogonType'=10; 'LogonProcessName'=11;
                      'AuthenticationPackageName'=12; 'WorkstationName'=13;
                      'TransmittedServices'=14; 'LmPackageName'=15; 'KeyLength'=16;
                      'ProcessId'=17; 'ProcessName'=18; 'IpAddress'=19; 'IpPort'=20 }
        }
        4648 {
            return @{ 'SubjectUserSid'=0; 'SubjectUserName'=1; 'SubjectDomainName'=2;
                      'SubjectLogonId'=3; 'LogonGuid'=4; 'TargetUserName'=5;
                      'TargetDomainName'=6; 'TargetLogonGuid'=7; 'TargetServerName'=8;
                      'TargetInfo'=9; 'ProcessId'=10; 'ProcessName'=11;
                      'IpAddress'=12; 'IpPort'=13 }
        }
        4624 {
            return @{ 'SubjectUserSid'=0; 'SubjectUserName'=1; 'SubjectDomainName'=2;
                      'SubjectLogonId'=3; 'TargetUserSid'=4; 'TargetUserName'=5;
                      'TargetDomainName'=6; 'TargetLogonId'=7; 'LogonType'=8;
                      'LogonProcessName'=9; 'AuthenticationPackageName'=10;
                      'WorkstationName'=11; 'LogonGuid'=12; 'TransmittedServices'=13;
                      'LmPackageName'=14; 'KeyLength'=15; 'ProcessId'=16;
                      'ProcessName'=17; 'IpAddress'=18; 'IpPort'=19 }
        }
        4688 {
            $version = $null
            if ($Event.PSObject.Properties['Version']) {
                $version = $Event.Version
            }

            $propertyCount = 0
            if ($Event.PSObject.Properties['Properties'] -and $null -ne $Event.Properties) {
                $propertyCount = $Event.Properties.Count
            }

            if ($version -eq 0 -or $propertyCount -eq 8) {
                return @{ 'SubjectUserSid'=0; 'SubjectUserName'=1; 'SubjectDomainName'=2;
                          'SubjectLogonId'=3; 'NewProcessId'=4; 'NewProcessName'=5;
                          'TokenElevationType'=6; 'ProcessId'=7 }
            }
            if ($version -eq 1 -or $propertyCount -eq 9) {
                return @{ 'SubjectUserSid'=0; 'SubjectUserName'=1; 'SubjectDomainName'=2;
                          'SubjectLogonId'=3; 'NewProcessId'=4; 'NewProcessName'=5;
                          'TokenElevationType'=6; 'ProcessId'=7; 'CommandLine'=8 }
            }

            return @{ 'SubjectUserSid'=0; 'SubjectUserName'=1; 'SubjectDomainName'=2;
                      'SubjectLogonId'=3; 'NewProcessId'=4; 'NewProcessName'=5;
                      'TokenElevationType'=6; 'ProcessId'=7; 'CommandLine'=8;
                      'TargetUserSid'=9; 'TargetUserName'=10; 'TargetDomainName'=11;
                      'TargetLogonId'=12; 'ParentProcessName'=13; 'MandatoryLabel'=14 }
        }
        default {
            return @{}
        }
    }
}

function Write-EventSchemaCompatibilityNotice {
    param([object]$Event)

    if (-not $Event -or -not $Event.PSObject.Properties['Properties'] -or $null -eq $Event.Properties) {
        return
    }

    $eid = $Event.Id
    $propertyCount = $Event.Properties.Count

    switch ($eid) {
        4771 {
            if ($propertyCount -ge 11) {
                $noticeKey = "4771|$propertyCount"
                if (-not $Script:EventPropSchemaNoticeCache.ContainsKey($noticeKey)) {
                    Write-Verbose "Get-EventProp: Event 4771 exposes $propertyCount Properties[] entries; certificate fields (CertIssuerName / CertSerialNumber / CertThumbprint) are available when present."
                    $Script:EventPropSchemaNoticeCache[$noticeKey] = $true
                }
            }
        }
        4688 {
            $version = $null
            if ($Event.PSObject.Properties['Version']) {
                $version = $Event.Version
            }

            $noticeKey = "4688|$version|$propertyCount"
            if ($Script:EventPropSchemaNoticeCache.ContainsKey($noticeKey)) {
                return
            }

            if ($version -eq 0 -or $propertyCount -eq 8) {
                Write-Verbose "Get-EventProp: Event 4688 schema version 0 / 8-field layout detected; CommandLine, TargetUser*, ParentProcessName, and MandatoryLabel are unavailable in Properties[] fallback on this host."
                $Script:EventPropSchemaNoticeCache[$noticeKey] = $true
                return
            }

            if ($version -eq 1 -or $propertyCount -eq 9) {
                Write-Verbose "Get-EventProp: Event 4688 schema version 1 / 9-field layout detected; TargetUser*, ParentProcessName, and MandatoryLabel are unavailable in Properties[] fallback on this host."
                $Script:EventPropSchemaNoticeCache[$noticeKey] = $true
                return
            }

            if (($null -ne $version -and $version -eq 2 -and $propertyCount -lt 15) -or
                ($null -eq $version -and $propertyCount -notin @(8, 9, 15))) {
                Write-Verbose "Get-EventProp: Event 4688 reported version '$version' with $propertyCount Properties[] entries; using the closest known fallback map and leaving unavailable fields blank."
                $Script:EventPropSchemaNoticeCache[$noticeKey] = $true
            }
        }
    }
}

function Get-EventProp {
    <#
    .SYNOPSIS
        Safely reads a property value from an event's EventData by NAME.
        Uses a cache keyed by EventRecordID so that ToXml() is called only
        once per event, regardless of how many properties are extracted.
        This is resilient to field ordering changes across Windows versions.
    #>
    param(
        [object]$Event,
        [string]$Name
    )
    try {
        if (-not $Event -or -not $Name) { return $null }

        # Name-based lookup (preferred -- order-independent)
        if ($Name -notmatch '^\d+$') {
            $fields = Get-EventFieldBag -Event $Event
            if ($null -eq $fields) { return $null }
            if ($fields.ContainsKey($Name)) {
                return $fields[$Name]
            }
            return $null
        }

        # Legacy index-based fallback (for any remaining numeric calls)
        $Index = [int]$Name
        if ($null -ne $Event.Properties -and $Event.Properties.Count -gt $Index) {
            return $Event.Properties[$Index].Value
        }
        return $null
    } catch {
        return $null
    }
}

function Get-EventFieldBag {
    <#
    .SYNOPSIS
        Returns the cached EventData name/value bag for an event.
        Named fields are parsed once per event and reused across callers.
    #>
    param(
        [object]$Event
    )

    try {
        if (-not $Event) { return @{} }

        $eventPropPhase = if ([string]::IsNullOrWhiteSpace($Script:CurrentEventPropPhase)) {
            'Unscoped'
        } else {
            $Script:CurrentEventPropPhase
        }
        if (-not $Script:EventPropRuntimeStats.ContainsKey($eventPropPhase)) {
            $Script:EventPropRuntimeStats[$eventPropPhase] = [ordered]@{
                CacheHits            = 0L
                CacheMisses          = 0L
                UncacheableMisses    = 0L
                XmlParses            = 0L
                XmlParseMilliseconds = 0.0
            }
        }
        $statsBucket = $Script:EventPropRuntimeStats[$eventPropPhase]

        $cacheKey = $null
        if ($Event.RecordId) {
            $machine = if ($Event.MachineName) { $Event.MachineName } else { '_' }
            $cacheKey = "$machine|$($Event.RecordId)"
        }

        if ($cacheKey -and $Script:EventPropCache.ContainsKey($cacheKey)) {
            $statsBucket['CacheHits'] = [long]$statsBucket['CacheHits'] + 1
            return $Script:EventPropCache[$cacheKey]
        }

        $statsBucket['CacheMisses'] = [long]$statsBucket['CacheMisses'] + 1
        if (-not $cacheKey) {
            $statsBucket['UncacheableMisses'] = [long]$statsBucket['UncacheableMisses'] + 1
        }

        $xmlText = if ($Event.PSObject.Properties['RawXml'] -and $Event.RawXml) {
            $Event.RawXml
        } else {
            $Event.ToXml()
        }
        $xmlParseStopwatch = [System.Diagnostics.Stopwatch]::StartNew()
        [xml]$xml = $xmlText
        $xmlParseStopwatch.Stop()
        $statsBucket['XmlParses'] = [long]$statsBucket['XmlParses'] + 1
        $statsBucket['XmlParseMilliseconds'] = [math]::Round(([double]$statsBucket['XmlParseMilliseconds'] + $xmlParseStopwatch.Elapsed.TotalMilliseconds), 3)

        $dataNodes = $xml.Event.EventData.Data
        $fields = @{}
        if ($null -eq $dataNodes) {
            if ($cacheKey) {
                $Script:EventPropCache[$cacheKey] = $fields
            }
            return $fields
        }

        $hasNamedNodes = $false
        foreach ($node in $dataNodes) {
            if ($node.Name) {
                $hasNamedNodes = $true
                $fields[$node.Name] = $node.InnerText
            }
        }

        if ($hasNamedNodes -and $null -ne $Event.Properties -and $Event.Properties.Count -gt 0) {
            $eid = $Event.Id
            $propMap = Get-EventPropertyMap -Event $Event
            if ($propMap.Count -gt 0) {
                Write-EventSchemaCompatibilityNotice -Event $Event
                $augmented = $false
                foreach ($fieldName in $propMap.Keys) {
                    if (-not $fields.ContainsKey($fieldName) -or
                        $null -eq $fields[$fieldName] -or
                        $fields[$fieldName] -eq '') {
                        $idx = $propMap[$fieldName]
                        if ($idx -lt $Event.Properties.Count) {
                            $val = $Event.Properties[$idx].Value
                            if ($null -ne $val) {
                                $fields[$fieldName] = $val.ToString()
                                $augmented = $true
                            }
                        }
                    }
                }
                if ($augmented) {
                    $version = if ($Event.PSObject.Properties['Version']) { $Event.Version } else { $null }
                    $propertyCount = $Event.Properties.Count
                    $noticeKey = "$eid|$version|$propertyCount|augment"
                    if (-not $Script:EventPropAugmentationNoticeCache.ContainsKey($noticeKey)) {
                        Write-Verbose "Get-EventProp: Event $eid required XML augmentation from Properties[] on this host; suppressing further repeats for the same schema shape."
                        $Script:EventPropAugmentationNoticeCache[$noticeKey] = $true
                    }
                }
            }
        }

        if (-not $hasNamedNodes -and $null -ne $Event.Properties -and $Event.Properties.Count -gt 0) {
            $eid = $Event.Id
            $propMap = Get-EventPropertyMap -Event $Event
            if ($propMap.Count -gt 0) {
                Write-EventSchemaCompatibilityNotice -Event $Event
                Write-Verbose "Get-EventProp: Event $eid has unnamed XML Data nodes -- using Properties[] for all fields"
                foreach ($fieldName in $propMap.Keys) {
                    $idx = $propMap[$fieldName]
                    if ($idx -lt $Event.Properties.Count) {
                        $val = $Event.Properties[$idx].Value
                        $fields[$fieldName] = if ($null -ne $val) { $val.ToString() } else { $null }
                    }
                }
            }
        }

        if ($cacheKey) {
            $Script:EventPropCache[$cacheKey] = $fields
        }
        return $fields
    } catch {
        return @{}
    }
}

function Write-EventPropRuntimeSummary {
    if ($Script:EventPropRuntimeStats.Count -eq 0) {
        return
    }

    $preferredOrder = @('Phase 2', 'Phase 3', 'Phase 4', 'Unscoped')
    $orderedPhases = [System.Collections.Generic.List[string]]::new()
    foreach ($phaseName in $preferredOrder) {
        if ($Script:EventPropRuntimeStats.ContainsKey($phaseName)) {
            [void]$orderedPhases.Add($phaseName)
        }
    }
    foreach ($phaseName in @($Script:EventPropRuntimeStats.Keys | Sort-Object)) {
        if (-not $orderedPhases.Contains($phaseName)) {
            [void]$orderedPhases.Add($phaseName)
        }
    }

    Write-Verbose "=== GET-EVENTPROP CACHE / XML PARSE BREAKDOWN ==="
    Write-Verbose ("  {0,-14} {1,8} {2,8} {3,9} {4,10} {5,10} {6,8}" -f 'Phase', 'Hits', 'Misses', 'Uncache', 'XmlParses', 'XmlMs', 'HitRate')
    Write-Verbose ("  {0,-14} {1,8} {2,8} {3,9} {4,10} {5,10} {6,8}" -f ('-' * 14), ('-' * 4), ('-' * 6), ('-' * 7), ('-' * 8), ('-' * 5), ('-' * 7))

    $totalHits = 0L
    $totalMisses = 0L
    $totalUncacheable = 0L
    $totalXmlParses = 0L
    $totalXmlMs = 0.0

    foreach ($phaseName in $orderedPhases) {
        $bucket = $Script:EventPropRuntimeStats[$phaseName]
        $hits = [long]$bucket['CacheHits']
        $misses = [long]$bucket['CacheMisses']
        $uncacheable = [long]$bucket['UncacheableMisses']
        $xmlParses = [long]$bucket['XmlParses']
        $xmlMs = [double]$bucket['XmlParseMilliseconds']
        $hitRate = if (($hits + $misses) -gt 0) {
            [math]::Round(($hits / ($hits + $misses)) * 100, 1)
        } else {
            0
        }

        $totalHits += $hits
        $totalMisses += $misses
        $totalUncacheable += $uncacheable
        $totalXmlParses += $xmlParses
        $totalXmlMs += $xmlMs

        Write-Verbose ("  {0,-14} {1,8} {2,8} {3,9} {4,10} {5,9:F1} {6,7:F1}%" -f $phaseName, $hits, $misses, $uncacheable, $xmlParses, $xmlMs, $hitRate)
    }

    $totalHitRate = if (($totalHits + $totalMisses) -gt 0) {
        [math]::Round(($totalHits / ($totalHits + $totalMisses)) * 100, 1)
    } else {
        0
    }

    Write-Verbose ("  {0,-14} {1,8} {2,8} {3,9} {4,10} {5,9:F1} {6,7:F1}%" -f ('-' * 14), ('-' * 4), ('-' * 6), ('-' * 7), ('-' * 8), ('-' * 5), ('-' * 7))
    Write-Verbose ("  {0,-14} {1,8} {2,8} {3,9} {4,10} {5,9:F1} {6,7:F1}%" -f 'Total', $totalHits, $totalMisses, $totalUncacheable, $totalXmlParses, $totalXmlMs, $totalHitRate)
    Write-Verbose ""
}

function Test-ExplicitCredMatchesFailure {
    param(
        [object]$CredEntry,
        [object]$FailureEvent,
        [int]$WindowSeconds = 10
    )

    if (-not $CredEntry -or -not $FailureEvent) { return $false }
    if (-not $CredEntry.PSObject.Properties['TimeCreated'] -or -not $CredEntry.TimeCreated) { return $false }
    if (-not $FailureEvent.PSObject.Properties['TimeCreated'] -or -not $FailureEvent.TimeCreated) { return $false }

    if ([math]::Abs(($FailureEvent.TimeCreated - $CredEntry.TimeCreated).TotalSeconds) -gt $WindowSeconds) {
        return $false
    }

    $credSource = $null
    if ($CredEntry.PSObject.Properties['SourceMachine']) {
        $credSource = $CredEntry.SourceMachine
    }
    if ([string]::IsNullOrWhiteSpace($credSource)) { return $false }

    $isCredLocal = Test-IsLocalComputer $credSource
    foreach ($propName in @('Source', 'SourceMachine', 'WorkstationName', 'SourceIP', 'SourceWorkstation', 'ClientAddress')) {
        if (-not $FailureEvent.PSObject.Properties[$propName]) { continue }

        $failureSource = $FailureEvent.$propName
        if (-not $failureSource) { continue }

        if ((Test-SourceNameMatch $failureSource $credSource) -or
            ($isCredLocal -and (Test-IsLocalComputer $failureSource))) {
            return $true
        }
    }

    return $false
}

function Get-FailureCorrelatedExplicitCredLogons {
    param(
        [object]$Findings = $Script:Findings,
        [int]$WindowSeconds = 10
    )

    $getCollection = {
        param(
            [object]$InputObject,
            [string]$Name
        )

        if ($null -eq $InputObject) { return @() }

        if ($InputObject -is [System.Collections.IDictionary]) {
            if ($InputObject.Contains($Name)) {
                return @($InputObject[$Name])
            }
            return @()
        }

        $property = $InputObject.PSObject.Properties[$Name]
        if ($property) {
            return @($property.Value)
        }

        return @()
    }

    $explicitCredLogons = @(& $getCollection $Findings 'ExplicitCredLogons')
    if ($explicitCredLogons.Count -eq 0) { return @() }

    $allFlagged = $true
    foreach ($cred in $explicitCredLogons) {
        if (-not $cred.PSObject.Properties['FailureCorrelated']) {
            $allFlagged = $false
            break
        }
    }
    if ($allFlagged) {
        return @($explicitCredLogons | Where-Object { $_.FailureCorrelated })
    }

    $failureEvents = @(@(& $getCollection $Findings 'DCFailedLogons') +
        @(& $getCollection $Findings 'NTLMFailures') +
        @(& $getCollection $Findings 'KerberosFailures') +
        @(& $getCollection $Findings 'SourceFailedLogons'))

    if ($failureEvents.Count -eq 0) {
        return $explicitCredLogons
    }

    $correlatedCredLogons = [System.Collections.Generic.List[object]]::new()
    foreach ($cred in $explicitCredLogons) {
        foreach ($failure in $failureEvents) {
            if (Test-ExplicitCredMatchesFailure -CredEntry $cred -FailureEvent $failure -WindowSeconds $WindowSeconds) {
                [void]$correlatedCredLogons.Add($cred)
                break
            }
        }
    }

    return @($correlatedCredLogons)
}

function Get-ExplicitCredCorrelationCoverageWarnings {
    param(
        [object]$Findings = $Script:Findings,
        [int]$MinTotalEvents = 100,
        [double]$MaxCorrelatedRatio = 0.25
    )

    $getCollection = {
        param(
            [object]$InputObject,
            [string]$Name
        )

        if ($null -eq $InputObject) { return @() }

        if ($InputObject -is [System.Collections.IDictionary]) {
            if ($InputObject.Contains($Name)) {
                return @($InputObject[$Name])
            }
            return @()
        }

        $property = $InputObject.PSObject.Properties[$Name]
        if ($property) {
            return @($property.Value)
        }

        return @()
    }

    $explicitCredLogons = @(& $getCollection $Findings 'ExplicitCredLogons')
    if ($explicitCredLogons.Count -eq 0) { return @() }

    $warnings = foreach ($srcGroup in ($explicitCredLogons | Group-Object SourceMachine)) {
        $entries = @($srcGroup.Group)
        $totalCount = $entries.Count
        if ($totalCount -lt $MinTotalEvents) { continue }

        $correlatedCount = @($entries | Where-Object {
            $_.PSObject.Properties['FailureCorrelated'] -and $_.FailureCorrelated
        }).Count
        $correlatedRatio = if ($totalCount -gt 0) { $correlatedCount / $totalCount } else { 0 }

        if ($correlatedRatio -le $MaxCorrelatedRatio) {
            $excludedCount = $totalCount - $correlatedCount
            $correlatedPct = [math]::Round($correlatedRatio * 100, 1)
            [PSCustomObject]@{
                SourceMachine   = $srcGroup.Name
                TotalCount      = $totalCount
                CorrelatedCount = $correlatedCount
                ExcludedCount   = $excludedCount
                CorrelatedPct   = $correlatedPct
                Message         = "Explicit-credential attribution on $($srcGroup.Name) is based on $correlatedCount of $totalCount 4648 event(s) ($correlatedPct%). $excludedCount event(s) did not align with nearby failures and were excluded from root-cause attribution."
            }
        }
    }

    return @($warnings | Sort-Object CorrelatedPct, SourceMachine)
}

function Test-HasMatchingFailureForSource {
    param(
        [object]$Findings = $Script:Findings,
        [string]$SourceMachine,
        [string]$ExpectedLogonType
    )

    if ([string]::IsNullOrWhiteSpace($SourceMachine) -or
        [string]::IsNullOrWhiteSpace($ExpectedLogonType)) {
        return $false
    }

    $getCollection = {
        param(
            [object]$InputObject,
            [string]$Name
        )

        if ($null -eq $InputObject) { return @() }

        if ($InputObject -is [System.Collections.IDictionary]) {
            if ($InputObject.Contains($Name)) {
                return @($InputObject[$Name])
            }
            return @()
        }

        $property = $InputObject.PSObject.Properties[$Name]
        if ($property) {
            return @($property.Value)
        }

        return @()
    }

    $sourceFailures = @(@(& $getCollection $Findings 'SourceFailedLogons') | Where-Object {
        $_.LogonType -and
        $_.LogonType.ToString() -eq $ExpectedLogonType -and
        $_.PSObject.Properties['SourceMachine'] -and
        (Test-SourceNameMatch $_.SourceMachine $SourceMachine)
    })
    if ($sourceFailures.Count -gt 0) { return $true }

    $dcFailures = @(@(& $getCollection $Findings 'DCFailedLogons') | Where-Object {
        $_.LogonType -and
        $_.LogonType.ToString() -eq $ExpectedLogonType -and
        (
            ($_.PSObject.Properties['WorkstationName'] -and $_.WorkstationName -and (Test-SourceNameMatch $_.WorkstationName $SourceMachine)) -or
            ($_.PSObject.Properties['SourceIP'] -and $_.SourceIP -and (Test-SourceNameMatch $_.SourceIP $SourceMachine))
        )
    })
    return ($dcFailures.Count -gt 0)
}

function Get-NormalizedProcessDisplayName {
    param(
        [AllowNull()]
        [string]$ProcessName,

        [switch]$ShowFullProcessPath
    )

    if ($null -eq $ProcessName) { return $null }

    $processText = [string]$ProcessName
    if ($processText -eq '' -or $processText -eq '-') {
        return $processText
    }

    $processText = $processText.Trim()
    if ($ShowFullProcessPath) {
        return $processText
    }

    $exeLeafMatch = [regex]::Match($processText, '(?i)(?<leaf>[^\\/:*?""<>|\s]+\.exe)\b')
    if ($exeLeafMatch.Success) {
        return $exeLeafMatch.Groups['leaf'].Value
    }

    return $processText.Trim('"')
}

function Get-FriendlyProcessDisplayName {
    param(
        [AllowNull()]
        [string]$ProcessName,

        [switch]$ShowFullProcessPath,

        [string]$Fallback = 'Unknown'
    )

    if ($null -eq $ProcessName) { return $Fallback }

    $processText = [string]$ProcessName
    if ($processText.Trim() -eq '' -or $processText.Trim() -eq '-') {
        return $Fallback
    }

    return (Get-NormalizedProcessDisplayName -ProcessName $processText -ShowFullProcessPath:$ShowFullProcessPath)
}

function Get-FriendlyLogonProcessDisplayName {
    param(
        [AllowNull()]
        [string]$LogonProcessName
    )

    if ($null -eq $LogonProcessName) { return $null }

    $logonProcessText = ([string]$LogonProcessName).Trim()
    if ($logonProcessText -eq '' -or $logonProcessText -eq '-') {
        return $null
    }

    switch ($logonProcessText) {
        'NtLmSsp' { return 'NtLmSsp (NTLM SSP)' }
        default { return $logonProcessText }
    }
}

function Test-IsMachineAccountName {
    param(
        [AllowNull()]
        [string]$AccountName
    )

    if ($null -eq $AccountName) { return $false }

    $accountText = ([string]$AccountName).Trim()
    if ($accountText -eq '' -or $accountText -eq '-') {
        return $false
    }

    return ($accountText -match '^(?:[^\\]+\\)?[^\\]+\$$')
}

function Get-FriendlyRunAsAccountDisplayName {
    param(
        [AllowNull()]
        [string]$AccountName,

        [string]$Fallback = 'SYSTEM/Unknown'
    )

    if ($null -eq $AccountName) { return $Fallback }

    $accountText = ([string]$AccountName).Trim()
    if ($accountText -eq '' -or $accountText -eq '-') {
        return $Fallback
    }

    $machineMatch = [regex]::Match($accountText, '^(?<prefix>[^\\]+\\)?(?<name>[^\\]+)\$$')
    if ($machineMatch.Success) {
        return "$($machineMatch.Groups['prefix'].Value)$($machineMatch.Groups['name'].Value) (computer account)"
    }

    return $accountText
}

function Resolve-SubStatus {
    param([string]$Code)
    if (-not $Code) { return $Code }
    # Normalise to 32-bit hex for lookup using the same helper path that
    # already handles raw decimal, standard hex, and sign-extended NTSTATUS.
    $normalised = Format-NtStatus $Code
    if (-not $normalised) {
        $normalised = $Code
    }
    $text = $SubStatusLookup[$normalised]
    if ($text) { "$normalised ($text)" } else { $normalised }
}

function Resolve-FailureReason {
    param([string]$Code)
    if (-not $Code) { return $Code }
    $text = $FailureReasonLookup[$Code]
    if ($text) { "$Code ($text)" } else { $Code }
}

function Test-AccountMatch {
    <#
    .SYNOPSIS
        Tests whether a TargetUserName value from an event matches the
        account we are investigating. Handles multiple formats:
          - Exact sAMAccountName match: "tswisdom" == "tswisdom"
          - UPN match: "tswisdom@domain.local" starts with "tswisdom"
          - Case-insensitive comparison (PowerShell default)
    #>
    param(
        [string]$EventUserName,
        [string]$AccountName
    )
    if (-not $EventUserName -or -not $AccountName) { return $false }
    # Exact match (case-insensitive, PowerShell default)
    if ($EventUserName -eq $AccountName) { return $true }
    # UPN match: event has "user@domain", we have just "user"
    if ($EventUserName -like "$AccountName@*") { return $true }
    return $false
}

function Format-NtStatus {
    # Takes a raw value from an event property and returns a clean 32-bit hex
    # string suitable for lookup in $SubStatusLookup.
    # NTSTATUS codes like 0xC000006A are unsigned 32-bit, but PowerShell may
    # sign-extend them to 0xFFFFFFFFC000006A when cast to int64.
    param($RawValue)
    if ($null -eq $RawValue -or [string]::IsNullOrWhiteSpace([string]$RawValue)) { return $null }
    try {
        # Convert to uint32 to strip any sign extension, then format
        $asUint = [uint32]([int64]$RawValue -band [long]0xFFFFFFFF)
        return '0x{0:X}' -f $asUint
    } catch {
        # If it's already a hex string, try to parse and mask it
        if ($RawValue -is [string] -and $RawValue -match '^0x') {
            try {
                $parsed = [Convert]::ToUInt64($RawValue.Substring(2), 16)
                $mask = [Convert]::ToUInt64('FFFFFFFF', 16)
                $asUint = [uint32]($parsed -band $mask)
                return '0x{0:X}' -f $asUint
            } catch {}
        }
        return $null
    }
}

function Test-HasNonZeroNtStatus {
    param([string]$Code)
    return [bool]($Code -and $Code -ne '0x0' -and $Code -ne '0x00000000' -and $Code -ne '0')
}

function Resolve-LogonType {
    param($Type)
    $key = [string]$Type
    $text = $LogonTypeLookup[$key]
    if ($text) { "$key - $text" } else { $key }
}

function Get-LockoutCausalitySplit {
    [CmdletBinding()]
    param(
        [AllowNull()]
        [object[]]$CausalCandidateEvents,

        [AllowNull()]
        [object[]]$PostLockoutConsequenceEvents
    )

    $refinedCausal = [System.Collections.Generic.List[object]]::new()
    $reclassifiedConsequenceEvents = [System.Collections.Generic.List[object]]::new()
    $postLockoutEvents = [System.Collections.Generic.List[object]]::new()

    foreach ($evt in @($CausalCandidateEvents)) {
        $isLockedStatus = if ($evt.PSObject.Properties['IsLockedStatus']) {
            [bool]$evt.IsLockedStatus
        } else {
            $resolvedStatus = Resolve-SubStatus $evt.StatusCode
            ($resolvedStatus -match 'locked out')
        }
        $isKerbLocked = if ($evt.PSObject.Properties['IsKerberosLockedStatus']) {
            [bool]$evt.IsKerberosLockedStatus
        } else {
            ($evt.StatusCode -eq '0x12' -and $evt.EventSource -eq 'DC 4771')
        }
        if ($isLockedStatus -or $isKerbLocked) {
            [void]$reclassifiedConsequenceEvents.Add($evt)
        } else {
            [void]$refinedCausal.Add($evt)
        }
    }

    foreach ($evt in @($PostLockoutConsequenceEvents)) {
        [void]$postLockoutEvents.Add($evt)
    }

    $combinedConsequence = @(
        @($reclassifiedConsequenceEvents) +
        @($postLockoutEvents) |
        Sort-Object TimeCreated
    )

    [PSCustomObject]@{
        CausalEvents                  = @($refinedCausal)
        ReclassifiedConsequenceEvents = @($reclassifiedConsequenceEvents)
        PostLockoutConsequenceEvents  = @($postLockoutEvents)
        ConsequenceEvents             = $combinedConsequence
        ReclassifiedCount             = $reclassifiedConsequenceEvents.Count
    }
}

function Get-UniqueAttemptMetrics {
    [CmdletBinding()]
    param(
        [AllowNull()]
        [object[]]$CausalEvents
    )

    $orderedEvents = @($CausalEvents | Sort-Object TimeCreated)
    $rawCount = $orderedEvents.Count
    $pairedCount = 0
    $uniqueAttempts = $rawCount
    $firstEventTime = $null
    $lastEventTime = $null
    $spanSeconds = 0

    if ($rawCount -gt 0) {
        $firstEventTime = $orderedEvents[0].TimeCreated
        $lastEventTime = $orderedEvents[-1].TimeCreated
    }

    if ($rawCount -ge 2) {
        $spanSeconds = [math]::Round(($lastEventTime - $firstEventTime).TotalSeconds, 1)
        $has4776 = @($orderedEvents | Where-Object { $_.EventSource -eq 'DC 4776' })
        $has4625 = @($orderedEvents | Where-Object { $_.EventSource -eq 'DC 4625' })
        if ($has4776.Count -gt 0 -and $has4625.Count -gt 0) {
            foreach ($ntlmEvt in $has4776) {
                $matchAt = $ntlmEvt.TimeCreated
                $has4625Match = $has4625 | Where-Object {
                    [math]::Abs(($_.TimeCreated - $matchAt).TotalSeconds) -lt 1
                }
                if ($has4625Match) {
                    $pairedCount++
                }
            }
            if ($pairedCount -gt 0) {
                $uniqueAttempts = $rawCount - $pairedCount
            }
        }
    }

    [PSCustomObject]@{
        RawCount       = $rawCount
        PairedCount    = $pairedCount
        UniqueAttempts = $uniqueAttempts
        FirstEventTime = $firstEventTime
        LastEventTime  = $lastEventTime
        SpanSeconds    = $spanSeconds
    }
}

function Get-LockoutTimelineAnalysisData {
    <#
    .SYNOPSIS
        Rebuilds derived lockout-timeline entries from explicit findings input
        rather than from ambient phase-local state.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object]$Findings,

        [Parameter(Mandatory)]
        [datetime]$SearchStart,

        [Parameter(Mandatory)]
        [int]$LockoutObservationWindowMin,

        [Parameter(Mandatory)]
        [int]$LockoutThreshold
    )

    $getCollection = {
        param(
            [object]$InputObject,
            [string]$Name
        )

        if ($null -eq $InputObject) { return @() }

        if ($InputObject -is [System.Collections.IDictionary]) {
            if ($InputObject.Contains($Name)) {
                return @($InputObject[$Name])
            }
            return @()
        }

        $property = $InputObject.PSObject.Properties[$Name]
        if ($property) {
            return @($property.Value)
        }

        return @()
    }

    $findSourceCorrelationMatch = {
        param(
            [object[]]$Candidates,
            [ref]$StartIndex,
            [datetime]$WindowStart,
            [datetime]$WindowEnd,
            [string]$MatchSource,
            [bool]$MatchSourceIsLocal,
            [switch]$RequireProcessName
        )

        $normalizedCandidates = if ($null -eq $Candidates) { @() } else { @($Candidates) }
        $candidateCount = $normalizedCandidates.Count
        if ($candidateCount -eq 0) { return $null }
        $start = [Math]::Max(0, [int]$StartIndex.Value)

        while ($start -lt $candidateCount -and [datetime]$normalizedCandidates[$start].TimeCreated -lt $WindowStart) {
            $start++
        }
        $StartIndex.Value = $start

        for ($idx = $start; $idx -lt $candidateCount; $idx++) {
            $candidate = $normalizedCandidates[$idx]
            if ($null -eq $candidate) { continue }
            $candidateTime = [datetime]$candidate.TimeCreated
            if ($candidateTime -gt $WindowEnd) { break }

            if ($RequireProcessName -and (
                    -not $candidate.PSObject.Properties['ProcessName'] -or
                    [string]::IsNullOrWhiteSpace([string]$candidate.ProcessName) -or
                    [string]$candidate.ProcessName -eq '-'
                )) {
                continue
            }

            if ((Test-SourceNameMatch $candidate.SourceMachine $MatchSource) -or
                ($MatchSourceIsLocal -and $candidate.PSObject.Properties['IsLocal'] -and $candidate.IsLocal)) {
                return $candidate
            }
        }

        return $null
    }

    $kerberosFailureLookupVar = Get-Variable -Name KerberosFailureLookup -Scope Script -ErrorAction SilentlyContinue
    if (-not $kerberosFailureLookupVar) {
        $kerberosFailureLookupVar = Get-Variable -Name KerberosFailureLookup -Scope Global -ErrorAction SilentlyContinue
    }
    $kerberosFailureLookup = if ($kerberosFailureLookupVar) {
        $kerberosFailureLookupVar.Value
    } else {
        @{}
    }

    $dcFailedLogons = @(& $getCollection $Findings 'DCFailedLogons')
    $kerberosFailures = @(& $getCollection $Findings 'KerberosFailures')
    $ntlmFailures = @(& $getCollection $Findings 'NTLMFailures')
    $explicitCredLogons = @(& $getCollection $Findings 'ExplicitCredLogons')
    $sourceFailedLogons = @(& $getCollection $Findings 'SourceFailedLogons')
    $lockoutEvents = @(& $getCollection $Findings 'LockoutEvents')

    $allFailures = [System.Collections.Generic.List[object]]::new()

    foreach ($evt in $dcFailedLogons) {
        $bestStatus = if (Test-HasNonZeroNtStatus $evt.SubStatus) { $evt.SubStatus }
                      elseif (Test-HasNonZeroNtStatus $evt.Status) { $evt.Status }
                      else { $null }
        [void]$allFailures.Add([PSCustomObject]@{
            TimeCreated   = $evt.TimeCreated
            Source        = if ($evt.SourceIP -and $evt.SourceIP -ne '-' -and $evt.SourceIP -ne '') {
                                $evt.SourceIP
                            } elseif ($evt.WorkstationName -and $evt.WorkstationName -ne '-') {
                                $evt.WorkstationName
                            } else { '(local)' }
            LogonType     = $evt.LogonTypeName
            ProcessName   = $evt.ProcessName
            StatusCode    = $bestStatus
            StatusText    = Resolve-SubStatus $bestStatus
            FailureReason = if ($evt.FailureReasonText) { $evt.FailureReasonText } else { $evt.FailureReason }
            LogonProcessName = $evt.LogonProcessName
            TargetServer  = ''
            DomainController = if ($evt.PSObject.Properties['DomainController']) { $evt.DomainController } else { $null }
            EventSource   = 'DC 4625'
        })
    }

    foreach ($evt in $kerberosFailures) {
        $kerberosMeaning = $null
        if ($kerberosFailureLookup -is [System.Collections.IDictionary] -and
            $kerberosFailureLookup.Contains($evt.FailureCode)) {
            $kerberosMeaning = $kerberosFailureLookup[$evt.FailureCode]
        }

        [void]$allFailures.Add([PSCustomObject]@{
            TimeCreated   = $evt.TimeCreated
            Source        = if ($evt.ClientAddress) { $evt.ClientAddress } else { '(unknown)' }
            LogonType     = 'Kerberos pre-auth'
            ProcessName   = ''
            StatusCode    = $evt.FailureCode
            StatusText    = if ($kerberosMeaning) {
                                "$($evt.FailureCode) ($kerberosMeaning)"
                            } else { $evt.FailureCode }
            FailureReason = if ($evt.FailureCodeMeaning -and $evt.FailureCodeMeaning -ne 'Unknown') {
                                $evt.FailureCodeMeaning
                            } else { '' }
            TargetServer  = ''
            ServiceName   = $evt.ServiceName
            DomainController = if ($evt.PSObject.Properties['DomainController']) { $evt.DomainController } else { $null }
            EventSource   = 'DC 4771'
        })
    }

    foreach ($evt in $ntlmFailures) {
        [void]$allFailures.Add([PSCustomObject]@{
            TimeCreated   = $evt.TimeCreated
            Source        = if ($evt.SourceWorkstation) { $evt.SourceWorkstation } else { '(unknown)' }
            LogonType     = 'NTLM validation'
            ProcessName   = ''
            StatusCode    = $evt.ErrorCode
            StatusText    = Resolve-SubStatus $evt.ErrorCode
            FailureReason = $evt.ErrorMeaning
            TargetServer  = ''
            DomainController = if ($evt.PSObject.Properties['DomainController']) { $evt.DomainController } else { $null }
            EventSource   = 'DC 4776'
        })
    }

    $orderedFailures = @($allFailures | Sort-Object TimeCreated)
    foreach ($failure in @($orderedFailures)) {
        $resolvedStatusText = if ($failure.PSObject.Properties['StatusText'] -and $failure.StatusText) {
            [string]$failure.StatusText
        } else {
            [string](Resolve-SubStatus $failure.StatusCode)
        }
        $isKerberosLockedStatus = ($failure.StatusCode -eq '0x12' -and $failure.EventSource -eq 'DC 4771')

        $failure | Add-Member -NotePropertyName IsLockedStatus -NotePropertyValue ([bool]($resolvedStatusText -match 'locked out')) -Force
        $failure | Add-Member -NotePropertyName IsKerberosLockedStatus -NotePropertyValue ([bool]$isKerberosLockedStatus) -Force
        $failure | Add-Member -NotePropertyName IsFailureReason2307 -NotePropertyValue ([bool]($failure.FailureReason -and $failure.FailureReason -match '%%2307')) -Force
    }

    $credLogonsOptimized = @(
        foreach ($c in @($explicitCredLogons | Sort-Object TimeCreated)) {
            $c | Add-Member -NotePropertyName IsLocal -NotePropertyValue (Test-IsLocalComputer $c.SourceMachine) -Force
            $c
        }
    )
    $srcLogonsOptimized = @(
        foreach ($s in @($sourceFailedLogons | Sort-Object TimeCreated)) {
            $s | Add-Member -NotePropertyName IsLocal -NotePropertyValue (Test-IsLocalComputer $s.SourceMachine) -Force
            $s
        }
    )
    $credMatchStartIndex = 0
    $srcMatchStartIndex = 0

    foreach ($failure in $orderedFailures) {
        $failure | Add-Member -NotePropertyName SubjectUser -NotePropertyValue "" -Force
        if (-not $failure.ProcessName -or $failure.ProcessName -eq '-') {
            $matchTime = $failure.TimeCreated
            $matchSrc  = $failure.Source
            $isSrcLocal = Test-IsLocalComputer $matchSrc
            $matchWindowStart = $matchTime.AddSeconds(-10)
            $matchWindowEnd = $matchTime.AddSeconds(10)

            $credMatch = & $findSourceCorrelationMatch `
                -Candidates $credLogonsOptimized `
                -StartIndex ([ref]$credMatchStartIndex) `
                -WindowStart $matchWindowStart `
                -WindowEnd $matchWindowEnd `
                -MatchSource $matchSrc `
                -MatchSourceIsLocal:$isSrcLocal

            if ($credMatch) {
                $failure.ProcessName = $credMatch.ProcessName
                $subj = $credMatch.AccountRunningAs
                $failure.SubjectUser = if ($subj -and $subj -ne '-') {
                    Get-FriendlyRunAsAccountDisplayName -AccountName $subj -Fallback 'SYSTEM/Unknown'
                } else {
                    'SYSTEM/Unknown'
                }
                continue
            }

            $srcMatch = & $findSourceCorrelationMatch `
                -Candidates $srcLogonsOptimized `
                -StartIndex ([ref]$srcMatchStartIndex) `
                -WindowStart $matchWindowStart `
                -WindowEnd $matchWindowEnd `
                -MatchSource $matchSrc `
                -MatchSourceIsLocal:$isSrcLocal `
                -RequireProcessName

            if ($srcMatch) {
                $failure.ProcessName = $srcMatch.ProcessName
            }
        }
    }

    $timelineEntries = [System.Collections.Generic.List[object]]::new()
    $lockoutsSorted = @($lockoutEvents | Sort-Object TimeCreated -Descending)

    for ($li = 0; $li -lt $lockoutsSorted.Count; $li++) {
        $lockout = $lockoutsSorted[$li]
        $lockoutTime = $lockout.TimeCreated
        $lockoutSource = $lockout.CallerComputer
        $windowStart = $lockoutTime.AddMinutes(-$LockoutObservationWindowMin)

        $consequenceBoundary = $null
        if ($li -gt 0) {
            $nextLockout = $lockoutsSorted[$li - 1]
            $consequenceBoundary = $nextLockout.TimeCreated.AddMinutes(-$LockoutObservationWindowMin)
        }

        $causalEvents = @($orderedFailures | Where-Object {
            $_.TimeCreated -ge $windowStart -and
            $_.TimeCreated -le $lockoutTime
        })

        $consequenceEvents = @($orderedFailures | Where-Object {
            $_.TimeCreated -gt $lockoutTime -and
            (-not $consequenceBoundary -or $_.TimeCreated -lt $consequenceBoundary)
        })

        $causality = Get-LockoutCausalitySplit -CausalCandidateEvents $causalEvents -PostLockoutConsequenceEvents $consequenceEvents
        $refinedCausal = @($causality.CausalEvents)
        $reclassifiedConsequenceEvents = @($causality.ReclassifiedConsequenceEvents)
        $postLockoutConsequenceEvents = @($causality.PostLockoutConsequenceEvents)
        $refinedConsequence = @($causality.ConsequenceEvents)

        $priorBoundary = if ($li -lt ($lockoutsSorted.Count - 1)) {
            $lockoutsSorted[$li + 1].TimeCreated
        } else {
            $SearchStart
        }

        $priorAttempts = @($orderedFailures | Where-Object {
            $_.TimeCreated -gt $priorBoundary -and
            $_.TimeCreated -lt $windowStart
        } | Where-Object {
            -not ($_.IsLockedStatus -or $_.IsKerberosLockedStatus -or $_.IsFailureReason2307)
        })

        $attemptMetrics = Get-UniqueAttemptMetrics -CausalEvents $refinedCausal

        [void]$timelineEntries.Add([PSCustomObject]@{
            LockoutTime                   = $lockoutTime
            DomainController              = if ($lockout.PSObject.Properties['DomainController']) { $lockout.DomainController } else { $null }
            CallerComputer                = $lockoutSource
            CausalEventCount              = $refinedCausal.Count
            ConsequenceCount              = $refinedConsequence.Count
            ReclassifiedConsequenceCount  = $reclassifiedConsequenceEvents.Count
            PostLockoutConsequenceCount   = $postLockoutConsequenceEvents.Count
            CausalEvents                  = @($refinedCausal)
            ConsequenceEvents             = @($refinedConsequence)
            ReclassifiedConsequenceEvents = @($reclassifiedConsequenceEvents | Sort-Object TimeCreated)
            PostLockoutConsequenceEvents  = @($postLockoutConsequenceEvents | Sort-Object TimeCreated)
            PriorAttempts                 = @($priorAttempts | Sort-Object TimeCreated)
            ObservationWindow             = $LockoutObservationWindowMin
            Threshold                     = $LockoutThreshold
            AttemptMetrics                = $attemptMetrics
        })
    }

    return [PSCustomObject]@{
        AllFailureCount = $orderedFailures.Count
        TimelineEntries = @($timelineEntries)
    }
}

function Get-PrimaryLogonAnalysisData {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object]$Findings
    )

    $getCollection = {
        param(
            [object]$InputObject,
            [string]$Name
        )

        if ($null -eq $InputObject) { return @() }

        if ($InputObject -is [System.Collections.IDictionary]) {
            if ($InputObject.Contains($Name)) {
                return @($InputObject[$Name])
            }
            return @()
        }

        $property = $InputObject.PSObject.Properties[$Name]
        if ($property) {
            return @($property.Value)
        }

        return @()
    }

    $sourceFailedLogons = @(& $getCollection $Findings 'SourceFailedLogons')
    $dcFailedLogons = @(& $getCollection $Findings 'DCFailedLogons')

    $primaryLogons = $dcFailedLogons
    $usingFallback = $false

    if ($sourceFailedLogons.Count -gt 0 -and
        $sourceFailedLogons.Count -ge $dcFailedLogons.Count) {
        $primaryLogons = $sourceFailedLogons
    } elseif ($dcFailedLogons.Count -gt 0) {
        $usingFallback = $true
    }

    [PSCustomObject]@{
        PrimaryLogons          = @($primaryLogons)
        UsingFallback          = $usingFallback
        SourceFailedLogonCount = $sourceFailedLogons.Count
        DcFailedLogonCount     = $dcFailedLogons.Count
    }
}

function Get-RootCauseAnalysisData {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object]$Findings,

        [Parameter(Mandatory)]
        [string]$AccountName,

        [string]$PdcComputerName,

        [string]$DomainDistinguishedName,

        [Parameter(Mandatory)]
        [int]$MaxClockSkewMin,

        [object[]]$Rodcs = @(),

        [object[]]$RodcReplicationStatus = @(),

        [Parameter(Mandatory)]
        [string]$TimezoneAbbreviation,

        [switch]$ShowFullProcessPath
    )

    $getCollection = {
        param(
            [object]$InputObject,
            [string]$Name
        )

        if ($null -eq $InputObject) { return @() }

        if ($InputObject -is [System.Collections.IDictionary]) {
            if ($InputObject.Contains($Name)) {
                return @($InputObject[$Name])
            }
            return @()
        }

        $property = $InputObject.PSObject.Properties[$Name]
        if ($property) {
            return @($property.Value)
        }

        return @()
    }

    $analysisSelection = Get-PrimaryLogonAnalysisData -Findings $Findings
    $primaryLogons = @($analysisSelection.PrimaryLogons)
    $usingFallback = $analysisSelection.UsingFallback

    $rootCauseHints = [System.Collections.Generic.List[object]]::new()
    $explicitCredPatterns = [System.Collections.Generic.List[object]]::new()
    $failedLogonPatterns = [System.Collections.Generic.List[object]]::new()

    $correlatedCreds = @(Get-FailureCorrelatedExplicitCredLogons -Findings $Findings -WindowSeconds 10)
    $explicitCredCoverageWarnings = @(Get-ExplicitCredCorrelationCoverageWarnings -Findings $Findings -MinTotalEvents 100 -MaxCorrelatedRatio 0.25)
    $hasLogicMonitorCollectorPathEvidence = {
        param(
            [object[]]$Entries
        )

        foreach ($entry in @($Entries)) {
            foreach ($propertyName in @('ProcessName', 'ParentProcessName')) {
                $property = $entry.PSObject.Properties[$propertyName]
                if (-not $property -or -not $property.Value) { continue }

                $valueText = [string]$property.Value
                if ($valueText -match '(?i)[\\/]+LogicMonitor[\\/]+Agent[\\/]') {
                    return $true
                }
            }
        }

        return $false
    }

    if ($correlatedCreds.Count -gt 0) {
        $credSummary = $correlatedCreds |
            Group-Object -Property @{
                Expression = {
                    Get-NormalizedProcessDisplayName -ProcessName $_.ProcessName -ShowFullProcessPath:$ShowFullProcessPath
                }
            }, @{
                Expression = {
                    if ($_.PSObject.Properties['ParentProcessName'] -and $_.ParentProcessName -and $_.ParentProcessName -ne '-') {
                        Get-NormalizedProcessDisplayName -ProcessName $_.ParentProcessName -ShowFullProcessPath:$ShowFullProcessPath
                    } else {
                        $null
                    }
                }
            }, 'ParentEvidenceType', 'SourceMachine', 'TargetServer', @{
                Expression = {
                    Get-FriendlyRunAsAccountDisplayName -AccountName $_.AccountRunningAs -Fallback 'SYSTEM/Unknown'
                }
            }, 'LogonOrigin', @{
                Expression = {
                    if ($_.PSObject.Properties['ProcessLineageDisplay']) { $_.ProcessLineageDisplay } else { $null }
                }
            }, @{
                Expression = {
                    if ($_.PSObject.Properties['ProcessLineageEvidenceMode']) { $_.ProcessLineageEvidenceMode } else { $null }
                }
            } |
            Sort-Object Count -Descending

        foreach ($group in $credSummary) {
            $sample = $group.Group[0]
            $proc = if ($sample.ProcessName -and $sample.ProcessName -ne '-') {
                Get-NormalizedProcessDisplayName -ProcessName $sample.ProcessName -ShowFullProcessPath:$ShowFullProcessPath
            } else {
                'Unknown'
            }
            $parentProc = if ($sample.PSObject.Properties['ParentProcessName'] -and $sample.ParentProcessName -and $sample.ParentProcessName -ne '-') {
                Get-NormalizedProcessDisplayName -ProcessName $sample.ParentProcessName -ShowFullProcessPath:$ShowFullProcessPath
            } else {
                $null
            }
            $parentEvidenceType = if ($sample.PSObject.Properties['ParentEvidenceType']) { $sample.ParentEvidenceType } else { $null }
            $tgt  = if ($sample.TargetServer -and $sample.TargetServer -ne '-') { $sample.TargetServer } else { 'Unknown' }
            $runAsRaw = if ($sample.AccountRunningAs -and $sample.AccountRunningAs -ne '-') { $sample.AccountRunningAs } else { 'SYSTEM/Unknown' }
            $runAs = Get-FriendlyRunAsAccountDisplayName -AccountName $runAsRaw -Fallback 'SYSTEM/Unknown'
            $isMachineRunAs = Test-IsMachineAccountName -AccountName $runAsRaw
            $origin = if ($sample.LogonOrigin) { " (Origin: $($sample.LogonOrigin))" } else { "" }
            $procShort = $proc
            $parentProcShort = $parentProc
            $parentLabel = if ($parentEvidenceType -eq 'LiveProcessSnapshot') { 'Parent (live snapshot)' } else { 'Parent' }
            $processLineageDisplay = if ($sample.PSObject.Properties['ProcessLineageDisplay']) { $sample.ProcessLineageDisplay } else { $null }
            $processLineageEvidenceMode = if ($sample.PSObject.Properties['ProcessLineageEvidenceMode']) { $sample.ProcessLineageEvidenceMode } else { $null }
            $processLineageStopReason = if ($sample.PSObject.Properties['ProcessLineageStopReason']) { $sample.ProcessLineageStopReason } else { $null }
            $hasLogicMonitorCollectorEvidence = & $hasLogicMonitorCollectorPathEvidence @($group.Group)

            $parentClause = if ($parentProcShort) {
                if ($parentEvidenceType -eq 'LiveProcessSnapshot') {
                    " (current live snapshot shows this executable running under '$parentProcShort')"
                } else {
                    " (launched by '$parentProcShort')"
                }
            } else { '' }
            $runAsClause = if ($isMachineRunAs) {
                " (running under machine-account context '${runAs}'${origin})"
            } else {
                " (running as '${runAs}'${origin})"
            }
            $collectorClause = if ($hasLogicMonitorCollectorEvidence) {
                " LogicMonitor Collector path evidence is present for this causal event group; review the Collector's configured or stored credentials on $($sample.SourceMachine)."
            } else {
                ''
            }
            $hint = "EXPLICIT CREDENTIAL: The process '$procShort'$parentClause$runAsClause on $($sample.SourceMachine) actively launched network connections to '$tgt' using explicit credentials for $AccountName.$collectorClause"
            $hintEntry = [PSCustomObject]@{
                SourceMachine      = $sample.SourceMachine
                LogonType          = 'Explicit Credential (4648)'
                ProcessName        = $procShort
                ParentProcessName  = $parentProcShort
                ParentEvidenceType = $parentEvidenceType
                ProcessLineageDisplay = $processLineageDisplay
                ProcessLineageEvidenceMode = $processLineageEvidenceMode
                ProcessLineageStopReason = $processLineageStopReason
                ProductContext     = if ($hasLogicMonitorCollectorEvidence) { 'LogicMonitor Collector' } else { $null }
                AuthPackage        = 'N/A'
                TargetServer       = $tgt
                OccurrenceCount    = $group.Count
                Hint               = $hint
            }
            [void]$rootCauseHints.Add($hintEntry)
            [void]$explicitCredPatterns.Add([PSCustomObject]@{
                Count                  = $group.Count
                SourceMachine          = $sample.SourceMachine
                TargetServer           = $tgt
                AccountRunningAs       = $runAs
                LogonOrigin            = $sample.LogonOrigin
                ProcessName            = $procShort
                ParentProcessName      = $parentProcShort
                ParentEvidenceType     = $parentEvidenceType
                ParentLabel            = $parentLabel
                ProcessLineageDisplay  = $processLineageDisplay
                ProcessLineageEvidenceMode = $processLineageEvidenceMode
                ProcessLineageStopReason = $processLineageStopReason
                ProductContext         = if ($hasLogicMonitorCollectorEvidence) { 'LogicMonitor Collector' } else { $null }
                HintEntry              = $hintEntry
            })
        }
    }

    $failedLogonSummary = $primaryLogons |
        Group-Object -Property LogonTypeName, AuthPackage, @{
            Expression = {
                $ip = $_.SourceIP
                $wk = $_.WorkstationName
                if ($ip -and $ip -ne '-' -and $ip -ne '') {
                    Resolve-CanonicalSourceName $ip
                } elseif ($wk -and $wk -ne '-' -and $wk -ne '') {
                    Resolve-CanonicalSourceName $wk
                } else {
                    if ($usingFallback) {
                        Resolve-CanonicalSourceName (($PdcComputerName -split '\.')[0])
                    } else {
                        Resolve-CanonicalSourceName $_.SourceMachine
                    }
                }
            }
        } |
        Sort-Object -Property Count -Descending

    foreach ($group in @($failedLogonSummary)) {
        $sample = $group.Group[0]
        $count = $group.Count
        $sourceName = $group.Values[2]
        $firstSeen = ($group.Group | Sort-Object TimeCreated | Select-Object -First 1).TimeCreated
        $lastSeen = ($group.Group | Sort-Object TimeCreated | Select-Object -Last 1).TimeCreated
        $hint = $null
        $logonTypeStr = if ($null -ne $sample.LogonType) { $sample.LogonType.ToString() } else { '' }

        switch -Regex ($logonTypeStr) {
            '^3$' {
                if (-not $usingFallback -and $sample.ProcessName -match 'wmiprvse') {
                    $hint = "LIKELY CAUSE: WMI remote connection using stale password from $sourceName. Update the credentials used by the WMI script/tool on that machine."
                } elseif (-not $usingFallback -and $sample.ProcessName -match 'svchost') {
                    $hint = "LIKELY CAUSE: Network logon via svchost.exe -- could be a mapped drive, DCOM, or COM+ application using stale credentials on $sourceName."
                } elseif (-not $usingFallback -and $sample.ProcessName -match 'w3wp') {
                    $hint = "LIKELY CAUSE: IIS worker process on $sourceName is using the account with a stale password. Check IIS app pool identities."
                } else {
                    $hint = "Network logon (Type 3) from $sourceName. Could be SMB, WMI, PS Remoting, mapped drive, or other network authentication. Check EXPLICIT CREDENTIAL hints (if any) to pinpoint the exact process."
                }
            }
            '^4$' {
                $hint = "LIKELY CAUSE: A scheduled task on $sourceName is configured with a stale password for $AccountName. Update the task credential."
            }
            '^5$' {
                $hint = "LIKELY CAUSE: A Windows service on $sourceName is configured to start as $AccountName with a stale password. Update the service logon credentials in services.msc."
            }
            '^10$' {
                $hint = "LIKELY CAUSE: An RDP session or saved RDP credential on $sourceName is using a stale/incorrect password for $AccountName. Check for saved .rdp files or Credential Manager entries on $sourceName."
            }
            '^2$' {
                $hint = "Interactive console logon on $sourceName. Someone (or an auto-logon) is typing the wrong password at the logon screen."
            }
            '^7$' {
                $hint = "Workstation unlock attempt on $sourceName. Cached credentials may be stale after a password change."
            }
            '^8$' {
                $hint = "Cleartext network logon (Type 8). Typically IIS Basic Authentication. Check web applications on $sourceName."
            }
        }

        $hintEntry = $null
        if ($hint) {
            $displayProcessName = Get-FriendlyProcessDisplayName -ProcessName $sample.ProcessName -ShowFullProcessPath:$ShowFullProcessPath -Fallback '(not populated)'
            $hintEntry = [PSCustomObject]@{
                SourceMachine    = $sourceName
                LogonType        = $sample.LogonTypeName
                ProcessName      = $displayProcessName
                AuthPackage      = $sample.AuthPackage
                TargetServer     = if ($sample.LogonProcessName -and $sample.LogonProcessName -ne '-') { $sample.LogonProcessName } else { 'N/A' }
                OccurrenceCount  = $count
                Hint             = $hint
            }
            [void]$rootCauseHints.Add($hintEntry)
        }

        [void]$failedLogonPatterns.Add([PSCustomObject]@{
            Sample      = $sample
            Count       = $count
            SourceName  = $sourceName
            FirstSeen   = $firstSeen
            LastSeen    = $lastSeen
            HintEntry   = $hintEntry
        })
    }

    foreach ($task in @(& $getCollection $Findings 'ScheduledTasks')) {
        $hasMatchingFailures = Test-HasMatchingFailureForSource -Findings $Findings -SourceMachine $task.SourceMachine -ExpectedLogonType '4'
        if ($hasMatchingFailures) {
            $hint = "VERIFIED: Matching Type 4 authentication failures were observed for scheduled task '$($task.TaskPath)$($task.TaskName)' on $($task.SourceMachine). If the password was recently changed, update this task."
        } else {
            $hint = "UNVERIFIED: no matching authentication failures found. Scheduled task '$($task.TaskPath)$($task.TaskName)' on $($task.SourceMachine) runs as $($task.RunAs), but it may currently be succeeding with the correct password."
        }
        [void]$rootCauseHints.Add([PSCustomObject]@{
            SourceMachine   = $task.SourceMachine
            LogonType       = '4 - Batch (Scheduled Task)'
            ProcessName     = $task.TaskName
            AuthPackage     = 'N/A'
            TargetServer    = 'N/A'
            OccurrenceCount = 1
            Hint            = $hint
        })
    }

    foreach ($svc in @(& $getCollection $Findings 'Services')) {
        $hasMatchingFailures = Test-HasMatchingFailureForSource -Findings $Findings -SourceMachine $svc.SourceMachine -ExpectedLogonType '5'
        if ($hasMatchingFailures) {
            $hint = "VERIFIED: Matching Type 5 authentication failures were observed for service '$($svc.DisplayName)' on $($svc.SourceMachine). If the password was recently changed, update this service's credentials."
        } else {
            $hint = "UNVERIFIED: no matching authentication failures found. Service '$($svc.DisplayName)' on $($svc.SourceMachine) runs as $($svc.StartName), but it may currently be running successfully with the correct password."
        }
        [void]$rootCauseHints.Add([PSCustomObject]@{
            SourceMachine   = $svc.SourceMachine
            LogonType       = '5 - Service'
            ProcessName     = $svc.ServiceName
            AuthPackage     = 'N/A'
            TargetServer    = 'N/A'
            OccurrenceCount = 1
            Hint            = $hint
        })
    }

    foreach ($pool in @(& $getCollection $Findings 'IISAppPools')) {
        $hint = "IIS App Pool '$($pool.Name)' on $($pool.SourceMachine) runs as $($pool.Identity). Update the app pool identity password if it was recently changed."
        [void]$rootCauseHints.Add([PSCustomObject]@{
            SourceMachine   = $pool.SourceMachine
            LogonType       = 'IIS App Pool'
            ProcessName     = $pool.Name
            AuthPackage     = 'N/A'
            TargetServer    = 'N/A'
            OccurrenceCount = 1
            Hint            = $hint
        })
    }

    foreach ($cred in @(& $getCollection $Findings 'CredentialEntries')) {
        $hint = "Cached credential on $($cred.SourceMachine) targeting '$($cred.Target)'. Remove with: cmdkey /delete:$($cred.Target)"
        [void]$rootCauseHints.Add([PSCustomObject]@{
            SourceMachine   = $cred.SourceMachine
            LogonType       = 'Cached Credential'
            ProcessName     = 'Credential Manager'
            AuthPackage     = $cred.Type
            TargetServer    = $cred.Target
            OccurrenceCount = 1
            Hint            = $hint
        })
    }

    $kerberosFailures = @(& $getCollection $Findings 'KerberosFailures')
    $dcFailedLogons = @(& $getCollection $Findings 'DCFailedLogons')
    $lockoutEvents = @(& $getCollection $Findings 'LockoutEvents')

    $clockSkewKerb = @($kerberosFailures | Where-Object { $_.FailureCode -eq '0x25' })
    $clockSkew4625 = @($dcFailedLogons | Where-Object { $_.SubStatus -eq '0xC0000133' -or $_.Status -eq '0xC0000133' })
    $allClockSkewSources = @(
        @(
            @($clockSkewKerb | ForEach-Object { $_.ClientAddress }) +
            @($clockSkew4625 | ForEach-Object { if ($_.SourceIP -and $_.SourceIP -ne '-') { $_.SourceIP } else { $_.WorkstationName } })
        ) | Where-Object { $_ -and $_ -ne '-' -and $_ -ne '' } | Sort-Object -Unique
    )

    foreach ($skewSrc in $allClockSkewSources) {
        $skewCount = @($clockSkewKerb | Where-Object { $_.ClientAddress -eq $skewSrc }).Count +
                     @($clockSkew4625 | Where-Object { $_.SourceIP -eq $skewSrc -or $_.WorkstationName -eq $skewSrc }).Count
        $hint = "CLOCK SKEW: $skewSrc has $skewCount authentication failure(s) caused by clock drift exceeding the $MaxClockSkewMin-minute Kerberos tolerance. Fix NTP on this machine: w32tm /stripchart /computer:$PdcComputerName /samples:3"
        [void]$rootCauseHints.Add([PSCustomObject]@{
            SourceMachine   = $skewSrc
            LogonType       = 'Kerberos (clock skew)'
            ProcessName     = 'N/A'
            AuthPackage     = 'Kerberos'
            TargetServer    = 'N/A'
            OccurrenceCount = $skewCount
            Hint            = $hint
        })
    }

    if ($Rodcs.Count -gt 0 -and $RodcReplicationStatus.Count -gt 0) {
        $rodcHostnames = @($Rodcs | ForEach-Object {
            @(($_.HostName -split '\.')[0], $_.HostName)
        })

        foreach ($lockout in $lockoutEvents) {
            $caller = $lockout.CallerComputer
            if (-not $caller -or $caller -eq '') { continue }

            $matchingRodc = $rodcHostnames | Where-Object { $_ -eq $caller }
            if ($matchingRodc) {
                $rodcStatus = $RodcReplicationStatus |
                    Where-Object { $_.RODC -eq $caller -or $_.RODCFullName -eq $caller }

                $hint = "RODC INVOLVEMENT: Lockout at $((Convert-TzTime $lockout.TimeCreated).ToString('yyyy-MM-dd HH:mm:ss')) $TimezoneAbbreviation was processed by RODC '$caller'."
                if ($rodcStatus.PasswordCached) {
                    $hint += " The account's password IS cached on this RODC. If the password was recently changed, the RODC may have a stale cached copy. Force replication: repadmin /replsingle $caller $PdcComputerName $DomainDistinguishedName /force"
                } elseif ($rodcStatus.InAllowedList) {
                    $hint += " The account is in the Allowed List but the password is NOT cached yet. Authentication is being forwarded to a writable DC."
                } else {
                    $hint += " The account is NOT in the RODC's Allowed List -- all authentication is forwarded to a writable DC. The actual source machine is behind this RODC."
                }

                [void]$rootCauseHints.Add([PSCustomObject]@{
                    SourceMachine   = $caller
                    LogonType       = 'RODC forwarded'
                    ProcessName     = 'N/A'
                    AuthPackage     = 'N/A'
                    TargetServer    = 'N/A'
                    OccurrenceCount = 1
                    Hint            = $hint
                })
            }
        }

        foreach ($rodcEntry in $RodcReplicationStatus) {
            if ($rodcEntry.PasswordCached -and $lockoutEvents.Count -gt 0) {
                $existingHint = @($rootCauseHints | Where-Object {
                    $_.SourceMachine -eq $rodcEntry.RODC -and $_.LogonType -eq 'RODC forwarded'
                })
                if ($existingHint.Count -eq 0) {
                    $hint = "RODC STALE CACHE RISK: RODC '$($rodcEntry.RODC)' has the password for $AccountName cached. If the password was recently changed on a writable DC, the RODC cache may be stale. Clients authenticating against this RODC will fail until replication completes. Force with: repadmin /replsingle $($rodcEntry.RODCFullName) $PdcComputerName $DomainDistinguishedName /force"
                    [void]$rootCauseHints.Add([PSCustomObject]@{
                        SourceMachine   = $rodcEntry.RODC
                        LogonType       = 'RODC cached password'
                        ProcessName     = 'N/A'
                        AuthPackage     = 'N/A'
                        TargetServer    = 'N/A'
                        OccurrenceCount = 1
                        Hint            = $hint
                    })
                }
            }
        }
    }

    $hintedSources = @($rootCauseHints |
        ForEach-Object { Resolve-CanonicalSourceName $_.SourceMachine } |
        Where-Object { $_ } |
        Sort-Object -Unique)

    $lockoutOnlySources = @($lockoutEvents |
        Where-Object { $_.CallerComputer -and $_.CallerComputer -ne '' } |
        Select-Object -ExpandProperty CallerComputer -Unique |
        Where-Object { (Resolve-CanonicalSourceName $_) -notin $hintedSources })

    $sourceFailedLogons = @(& $getCollection $Findings 'SourceFailedLogons')
    foreach ($callerSrc in $lockoutOnlySources) {
        $has4625 = $dcFailedLogons | Where-Object {
            ($_.PSObject.Properties['WorkstationName'] -and $_.WorkstationName -and (Test-SourceNameMatch $_.WorkstationName $callerSrc)) -or
            ($_.PSObject.Properties['SourceIP'] -and $_.SourceIP -and (Test-SourceNameMatch $_.SourceIP $callerSrc))
        }
        $hasSource4625 = $sourceFailedLogons |
            Where-Object { $_.PSObject.Properties['SourceMachine'] -and $_.SourceMachine -and (Test-SourceNameMatch $_.SourceMachine $callerSrc) }
        if (-not $has4625 -and -not $hasSource4625) {
            $lockoutTimes = @($lockoutEvents |
                Where-Object { $_.CallerComputer -eq $callerSrc } |
                ForEach-Object { "$((Convert-TzTime $_.TimeCreated).ToString('yyyy-MM-dd HH:mm:ss')) $TimezoneAbbreviation" })
            $hint = "LOCKOUT SOURCE: $callerSrc triggered lockout(s) at $($lockoutTimes -join ', '). No 4625 events found on this DC for this source -- run with -SearchAllDCs or check the source machine directly."
            [void]$rootCauseHints.Add([PSCustomObject]@{
                SourceMachine   = $callerSrc
                LogonType       = '(from 4740 CallerComputer)'
                ProcessName     = '(unknown -- no 4625 events)'
                AuthPackage     = 'N/A'
                TargetServer    = 'N/A'
                OccurrenceCount = $lockoutTimes.Count
                Hint            = $hint
            })
        }
    }

    [PSCustomObject]@{
        UsingFallback                = $usingFallback
        SourceFailedLogonCount       = $analysisSelection.SourceFailedLogonCount
        DcFailedLogonCount           = $analysisSelection.DcFailedLogonCount
        PrimaryLogons                = @($primaryLogons)
        ExplicitCredCoverageWarnings = @($explicitCredCoverageWarnings)
        ExplicitCredPatterns         = @($explicitCredPatterns)
        FailedLogonPatterns          = @($failedLogonPatterns)
        RootCauseHints               = @($rootCauseHints)
    }
}

function Test-RemoteAccess {
    <#
    .SYNOPSIS
        Tests whether a remote machine is reachable for event log queries and
        remote management. Uses cached results from pre-probing when available.
        Sets $Script:RemoteAccessMethod to indicate which protocol succeeded:
        'WinRM', 'RPC', 'Ping', or 'Local'.
        Get-WinEvent uses RPC (TCP 135 + dynamic high port), not WinRM.
    #>
    param(
        [string]$ComputerName,
        [PSCredential]$RemoteCredential
    )
    # Localhost is always reachable
    if (Test-IsLocalComputer $ComputerName) {
        Write-Verbose "Test-RemoteAccess: '$ComputerName' is local machine -- returning true"
        $Script:RemoteAccessMethod = 'Local'
        Update-SourceEvidenceAccess -SourceName $ComputerName -WinRmAvailable $true -RpcAvailable $true -Reachable $true -Method 'Local'
        return $true
    }

    # Check cache first (populated by Invoke-SourcePreProbe)
    if ($Script:SourceAccessCache.ContainsKey($ComputerName)) {
        $cached = $Script:SourceAccessCache[$ComputerName]
        $Script:RemoteAccessMethod = $cached.Method
        if ($cached.Reachable) {
            Write-Verbose "Test-RemoteAccess: '$ComputerName' -> cached result: $($cached.Method)"
        } else {
            Write-Verbose "Test-RemoteAccess: '$ComputerName' -> cached result: unreachable"
        }
        Update-SourceEvidenceAccess -SourceName $ComputerName -WinRmAvailable $cached.WinRM -RpcAvailable $cached.RPC -Reachable $cached.Reachable -Method $cached.Method
        return $cached.Reachable
    }

    # No cache hit -- fall back to live probing (ProbeAllSources mode or uncached source)
    # Resolve DNS before attempting TCP probes -- BeginConnect with an
    # unresolvable hostname blocks on synchronous DNS resolution for 15-30s,
    # which makes the script appear to hang.
    $resolvedAddress = $null
    try {
        $dnsResult = [System.Net.Dns]::GetHostEntry($ComputerName)
        if ($dnsResult.AddressList.Count -gt 0) {
            $resolvedAddress = $dnsResult.AddressList[0]
        }
    } catch {
        Write-Verbose "Test-RemoteAccess: '$ComputerName' DNS resolution failed -- skipping TCP probes"
    }

    if ($resolvedAddress) {
        # Try WinRM port first. This avoids credentialed Test-WSMan probes that
        # can trigger interactive prompts in mixed-domain / local-account
        # source credential scenarios.
        try {
            $tcp = [System.Net.Sockets.TcpClient]::new()
            $result = $tcp.BeginConnect($resolvedAddress, 5985, $null, $null)
            $connected = $result.AsyncWaitHandle.WaitOne(2000, $false)
            if ($connected) { try { $tcp.EndConnect($result) } catch {} }
            $tcp.Close()
            if ($connected) {
                Write-Verbose "Test-RemoteAccess: '$ComputerName' reachable via WS-Man port probe (TCP 5985)"
                $Script:RemoteAccessMethod = 'WinRM'
                Update-SourceEvidenceAccess -SourceName $ComputerName -WinRmAvailable $true -RpcAvailable $false -Reachable $true -Method 'WinRM'
                return $true
            }
        } catch {
            Write-Verbose "Test-RemoteAccess: '$ComputerName' WinRM port probe failed -- $($_.Exception.Message)"
        }

        # Try RPC endpoint mapper (TCP 135) -- this is what Get-WinEvent uses
        try {
            $tcp = [System.Net.Sockets.TcpClient]::new()
            $result = $tcp.BeginConnect($resolvedAddress, 135, $null, $null)
            $connected = $result.AsyncWaitHandle.WaitOne(2000, $false)
            if ($connected) { try { $tcp.EndConnect($result) } catch {} }
            $tcp.Close()
            if ($connected) {
                Write-Verbose "Test-RemoteAccess: '$ComputerName' reachable via RPC (TCP 135) -- WinRM unavailable"
                $Script:RemoteAccessMethod = 'RPC'
                Update-SourceEvidenceAccess -SourceName $ComputerName -WinRmAvailable $false -RpcAvailable $true -Reachable $true -Method 'RPC'
                return $true
            }
        } catch {
            Write-Verbose "Test-RemoteAccess: '$ComputerName' RPC test failed -- $($_.Exception.Message)"
        }
    }
    # Fall back to ping
    try {
        $ping = Test-Connection -ComputerName $ComputerName -Count 1 -Quiet -ErrorAction Stop
        if ($ping) {
            Write-Verbose "Test-RemoteAccess: '$ComputerName' responds to ping but no management ports open"
            $Script:RemoteAccessMethod = 'Ping'
            Update-SourceEvidenceAccess -SourceName $ComputerName -WinRmAvailable $false -RpcAvailable $false -Reachable $true -Method 'Ping'
            return $true
        }
    } catch {}
    Write-Verbose "Test-RemoteAccess: '$ComputerName' unreachable"
    $Script:RemoteAccessMethod = $null
    Update-SourceEvidenceAccess -SourceName $ComputerName -WinRmAvailable $false -RpcAvailable $false -Reachable $false -Method $null
    return $false
}

function Invoke-SourcePreProbe {
    <#
    .SYNOPSIS
        Pre-probes all discovered source machines for TCP 5985 (WinRM) and
        TCP 135 (RPC) connectivity. Caches results in $Script:SourceAccessCache
        so that Phase 4 and Phase 5 can skip operations that require closed ports
        without re-probing each time.
    #>
    param([string[]]$Sources)

    foreach ($src in $Sources) {
        if (Test-IsLocalComputer $src) {
            $localEntry = New-SourceAccessCacheEntry
            $localEntry.WinRM = $true
            $localEntry.RPC = $true
            $localEntry.DNS = $true
            $localEntry.Reachable = $true
            $localEntry.Method = 'Local'
            $Script:SourceAccessCache[$src] = $localEntry
            continue
        }

        $entry = New-SourceAccessCacheEntry

        # DNS resolution first
        $resolvedAddress = $null
        try {
            $dnsResult = [System.Net.Dns]::GetHostEntry($src)
            if ($dnsResult.AddressList.Count -gt 0) {
                $resolvedAddress = $dnsResult.AddressList[0]
                $entry.DNS = $true
            }
        } catch {
            Write-Verbose "PreProbe: '$src' DNS resolution failed"
        }

        if ($resolvedAddress) {
            # TCP 5985 (WinRM) -- 2 second timeout
            try {
                $tcp = [System.Net.Sockets.TcpClient]::new()
                $ar = $tcp.BeginConnect($resolvedAddress, 5985, $null, $null)
                $ok = $ar.AsyncWaitHandle.WaitOne(2000, $false)
                if ($ok -and $tcp.Connected) {
                    try { $tcp.EndConnect($ar) } catch {}
                    $entry.WinRM = $true
                }
                $tcp.Close()
            } catch {}

            # TCP 135 (RPC) -- 2 second timeout
            try {
                $tcp = [System.Net.Sockets.TcpClient]::new()
                $ar = $tcp.BeginConnect($resolvedAddress, 135, $null, $null)
                $ok = $ar.AsyncWaitHandle.WaitOne(2000, $false)
                if ($ok -and $tcp.Connected) {
                    try { $tcp.EndConnect($ar) } catch {}
                    $entry.RPC = $true
                }
                $tcp.Close()
            } catch {}
        }

        # Determine best method and reachability
        if ($entry.WinRM) {
            $entry.Method = 'WinRM'
            $entry.Reachable = $true
        } elseif ($entry.RPC) {
            $entry.Method = 'RPC'
            $entry.Reachable = $true
        } elseif ($entry.DNS) {
            # DNS resolves but no management ports open -- try ping
            try {
                $ping = Test-Connection -ComputerName $src -Count 1 -Quiet -ErrorAction Stop
                if ($ping) {
                    $entry.Method = 'Ping'
                    $entry.Reachable = $true
                }
            } catch {}
        }

        $Script:SourceAccessCache[$src] = $entry
        Update-SourceEvidenceAccess -SourceName $src -WinRmAvailable $entry.WinRM -RpcAvailable $entry.RPC -Reachable $entry.Reachable -Method $entry.Method

        # Report results
        $portList = @()
        if ($entry.WinRM) { $portList += 'WinRM(5985)' }
        if ($entry.RPC)   { $portList += 'RPC(135)' }
        $portStr = if ($portList.Count -gt 0) { $portList -join ', ' } else { 'none' }

        if ($entry.Reachable) {
            Write-Verbose "PreProbe: '$src' -> $($entry.Method) | Ports: $portStr"
        } else {
            Write-Verbose "PreProbe: '$src' -> UNREACHABLE | DNS=$($entry.DNS) Ports: $portStr"
        }
    }
}

function ConvertTo-HtmlTable {
    <#
    .SYNOPSIS
        Converts an array of PSCustomObjects into an HTML table string.
        Used by the -OutputHTML report generator.
    #>
    param([array]$Data)
    if (-not $Data -or $Data.Count -eq 0) {
        return "<p><em>No data found.</em></p>"
    }
    $props = $Data[0].PSObject.Properties.Name
    $sb = [System.Text.StringBuilder]::new()
    [void]$sb.Append("<table><thead><tr>")
    foreach ($p in $props) { [void]$sb.Append("<th>$([System.Web.HttpUtility]::HtmlEncode($p))</th>") }
    [void]$sb.Append("</tr></thead><tbody>")
    foreach ($row in $Data) {
        [void]$sb.Append("<tr>")
        foreach ($p in $props) {
            $val = $row.$p
            $class = ''
            if ($val -eq $true -and $p -eq 'LockedOut') { $class = ' class="locked"'; $val = 'LOCKED' }
            elseif ($val -eq $false -and $p -eq 'LockedOut') { $class = ' class="ok"'; $val = 'No' }
            elseif ($p -eq 'Status' -and $val -eq 'MISCONFIGURED') { $class = ' class="locked"' }
            elseif ($p -eq 'Status' -and $val -eq 'OK') { $class = ' class="ok"' }
            elseif ($p -eq 'Status' -and $val -in @('WINDOW_TRUNCATED', 'NO_EVENTS', 'UNAVAILABLE', 'QUERY_FAILED')) { $class = ' class="locked"' }
            [void]$sb.Append("<td$class>$([System.Web.HttpUtility]::HtmlEncode($val))</td>")
        }
        [void]$sb.Append("</tr>")
    }
    [void]$sb.Append("</tbody></table>")
    return $sb.ToString()
}

function ConvertTo-LockoutTimelineHtmlTable {
    <#
    .SYNOPSIS
        Converts timeline event objects into the normalized HTML table used by
        the lockout timeline report sections.
    #>
    param([array]$Events)
    if (-not $Events -or $Events.Count -eq 0) {
        return ''
    }
    $timelineRows = @($Events | Sort-Object TimeCreated | ForEach-Object {
        [PSCustomObject]@{
            Time        = Format-EventTime $_.TimeCreated
            Source      = Resolve-DisplaySourceName $_.Source
            LogonType   = $_.LogonType
            Process     = if ($_.SubjectUser) { "$($_.ProcessName) [as $($_.SubjectUser)]" } else { $_.ProcessName }
            Status      = $_.StatusText
            DomainController = if ($_.PSObject.Properties['DomainController'] -and $_.DomainController) { $_.DomainController } else { '' }
            EventSource = $_.EventSource
        }
    })
    return (ConvertTo-HtmlTable $timelineRows)
}

function ConvertTo-NetlogonEvidenceHtmlTable {
    <#
    .SYNOPSIS
        Converts Netlogon corroboration rows into the normalized HTML table used
        by the optional DC-only evidence section.
    #>
    param([array]$Records)

    $displayRecords = @(Get-NetlogonDisplayRecords -MatchedRecords $Records)
    if (-not $displayRecords -or $displayRecords.Count -eq 0) {
        return ''
    }

    $rows = @($displayRecords | ForEach-Object {
        [PSCustomObject]@{
            Time    = Format-EventTime $_.TimeCreated
            Result  = if ($_.ReturnCode) { "Returns $($_.ReturnCode)" } else { $_.ResultType }
            Source  = $_.SourceHost
            Via     = if ($_.ViaHost) { $_.ViaHost } else { '' }
            Account = $_.Account
            LogFile = if ($_.LineNumber -gt 0) {
                "$(Split-Path -Leaf $_.SourcePath):$($_.LineNumber)"
            } else {
                Split-Path -Leaf $_.SourcePath
            }
        }
    })

    return (ConvertTo-HtmlTable $rows)
}

function Test-FindingsAuditPolicyOK {
    <#
    .SYNOPSIS
        Checks whether a specific audit subcategory is marked OK on an explicit
        findings object without relying on ambient script scope.
    #>
    param(
        [Parameter(Mandatory)]
        [object]$Findings,

        [Parameter(Mandatory)]
        [string]$Subcategory
    )

    $getCollection = {
        param(
            [object]$InputObject,
            [string]$Name
        )

        if ($null -eq $InputObject) { return @() }

        if ($InputObject -is [System.Collections.IDictionary]) {
            if ($InputObject.Contains($Name)) {
                return @($InputObject[$Name])
            }
            return @()
        }

        $property = $InputObject.PSObject.Properties[$Name]
        if ($property) {
            return @($property.Value)
        }

        return @()
    }

    $match = @(& $getCollection $Findings 'AuditPolicyStatus' |
        Where-Object {
            $_.PSObject.Properties['Subcategory'] -and
            $_.PSObject.Properties['Status'] -and
            $_.Subcategory -eq $Subcategory -and
            $_.Status -eq 'OK'
        })

    return ($match.Count -gt 0)
}

function Get-InvestigationConfidence {
    <#
    .SYNOPSIS
        Calculates the DIAG 6 investigation confidence score from already
        collected findings without writing to the console or script scope.
    #>
    param(
        [Parameter(Mandatory)]
        [object]$Findings,

        [object[]]$SourceEvidenceEntries = @(),

        [object[]]$CorrelatedExplicitCredLogons = @()
    )

    $getMemberValue = {
        param(
            [object]$InputObject,
            [string]$Name
        )

        if ($null -eq $InputObject) { return $null }

        if ($InputObject -is [System.Collections.IDictionary]) {
            if ($InputObject.Contains($Name)) {
                return $InputObject[$Name]
            }
            return $null
        }

        $property = $InputObject.PSObject.Properties[$Name]
        if ($property) {
            return $property.Value
        }

        return $null
    }

    $getCollection = {
        param(
            [object]$InputObject,
            [string]$Name
        )

        $value = & $getMemberValue $InputObject $Name
        if ($null -eq $value) { return @() }
        return @($value)
    }

    $getCount = {
        param([object]$Value)

        if ($null -eq $Value) { return 0 }

        $countProperty = $Value.PSObject.Properties['Count']
        if ($countProperty) {
            return [int]$countProperty.Value
        }

        return @($Value).Count
    }

    [object[]]$lockoutEvents = @(& $getCollection $Findings 'LockoutEvents')
    [object[]]$dcFailedLogons = @(& $getCollection $Findings 'DCFailedLogons')
    [object[]]$ntlmFailures = @(& $getCollection $Findings 'NTLMFailures')
    [object[]]$kerberosFailures = @(& $getCollection $Findings 'KerberosFailures')
    [object[]]$sourceFailedLogons = @(& $getCollection $Findings 'SourceFailedLogons')
    [object[]]$scheduledTasks = @(& $getCollection $Findings 'ScheduledTasks')
    [object[]]$services = @(& $getCollection $Findings 'Services')
    [object[]]$iisAppPools = @(& $getCollection $Findings 'IISAppPools')
    [object[]]$credentialEntries = @(& $getCollection $Findings 'CredentialEntries')
    [object[]]$auditPolicyStatus = @(& $getCollection $Findings 'AuditPolicyStatus')

    [object[]]$sourceEvidenceEntries = @($SourceEvidenceEntries)
    [object[]]$correlatedExplicitCredLogons = @($CorrelatedExplicitCredLogons)

    $confidenceScore = 0
    $confidenceMax = 100
    $confidenceNotes = [System.Collections.Generic.List[string]]::new()
    $confidenceFactors = [System.Collections.Generic.List[object]]::new()

    $addFactor = {
        param(
            [string]$Name,
            [int]$MaxPoints,
            [int]$Points,
            [string]$Note
        )

        [void]$confidenceFactors.Add([PSCustomObject]@{
            Name      = $Name
            MaxPoints = $MaxPoints
            Points    = $Points
            Note      = $Note
        })
        [void]$confidenceNotes.Add($Note)
    }

    $lockoutEventCount = & $getCount $lockoutEvents
    if ($lockoutEventCount -gt 0) {
        $confidenceScore += 15
        & $addFactor 'LockoutEvents4740' 15 15 "[+15] Lockout event(s) (4740) found on DC"
    } else {
        & $addFactor 'LockoutEvents4740' 15 0 "[ +0] No lockout events found -- cannot confirm lockout via event log"
    }

    $hasCallerComputer = @($lockoutEvents |
        Where-Object {
            $_.PSObject.Properties['CallerComputer'] -and
            $_.CallerComputer -and
            $_.CallerComputer -ne ''
        }).Count -gt 0
    if ($hasCallerComputer) {
        $confidenceScore += 20
        & $addFactor 'CallerComputer4740' 20 20 "[+20] CallerComputer populated in lockout event -- source directly identified"
    } else {
        & $addFactor 'CallerComputer4740' 20 0 "[ +0] CallerComputer is BLANK -- source not directly identified in 4740"
    }

    $dc4625WithIP = @($dcFailedLogons |
        Where-Object {
            $_.PSObject.Properties['SourceIP'] -and
            $_.SourceIP -and
            $_.SourceIP -ne '-' -and
            $_.SourceIP -ne ''
        })
    $dc4625WithIPCount = & $getCount $dc4625WithIP
    if ($dc4625WithIPCount -gt 0) {
        $confidenceScore += 15
        & $addFactor 'Dc4625SourceIp' 15 15 "[+15] DC 4625 events contain source IP addresses"
    } else {
        & $addFactor 'Dc4625SourceIp' 15 0 "[ +0] No source IP in DC 4625 events"
    }

    $credValOK = @($auditPolicyStatus |
        Where-Object { $_.PSObject.Properties['Subcategory'] -and $_.PSObject.Properties['Status'] -and $_.Subcategory -eq 'Credential Validation' -and $_.Status -eq 'OK' })
    $kerbOK = @($auditPolicyStatus |
        Where-Object { $_.PSObject.Properties['Subcategory'] -and $_.PSObject.Properties['Status'] -and $_.Subcategory -eq 'Kerberos Authentication Service' -and $_.Status -eq 'OK' })
    $ntlmFailureCount = & $getCount $ntlmFailures
    $kerberosFailureCount = & $getCount $kerberosFailures
    $credValOKCount = & $getCount $credValOK
    $kerbOKCount = & $getCount $kerbOK
    if ($ntlmFailureCount -gt 0 -or $kerberosFailureCount -gt 0) {
        $confidenceScore += 10
        & $addFactor 'AuthProtocolEvents' 10 10 "[+10] Authentication protocol events (4776/4771) captured"
    } elseif ($credValOKCount -gt 0 -and $kerbOKCount -gt 0) {
        & $addFactor 'AuthProtocolEvents' 10 0 "[ +0] No 4776/4771 events despite audit policies being configured -- lockout may predate the policy change, or the protocol in use does not generate these events. Trigger a new lockout to test."
    } else {
        & $addFactor 'AuthProtocolEvents' 10 0 "[ +0] No 4776/4771 events -- enable Failure auditing on Credential Validation and Kerberos Authentication"
    }

    $reachableSourceCount = & $getCount (@($sourceEvidenceEntries |
        Where-Object { $_.PSObject.Properties['Reachable'] -and $_.Reachable }))
    $sourceDataCount = & $getCount (@($sourceEvidenceEntries |
        Where-Object { $_.PSObject.Properties['SourceDataObtained'] -and $_.SourceDataObtained }))
    $sourceEvidenceCount = & $getCount $sourceEvidenceEntries
    if ($sourceEvidenceCount -gt 0) {
        $factor5Points = [math]::Round(15 * $sourceDataCount / $sourceEvidenceCount)
        if ($factor5Points -lt 0) { $factor5Points = 0 }
        if ($factor5Points -gt 15) { $factor5Points = 15 }
        if ($factor5Points -gt 0) {
            $confidenceScore += $factor5Points
            & $addFactor 'SourceSideData' 15 $factor5Points "[ +$factor5Points] Source-side data obtained from $sourceDataCount/$sourceEvidenceCount source machine(s)"
        } else {
            & $addFactor 'SourceSideData' 15 0 "[ +0] No direct source-side data obtained from identified source machines"
        }
    } else {
        $factor5Points = 0
        & $addFactor 'SourceSideData' 15 0 "[ +0] No source machines identified for direct investigation"
    }

    $sourceProcessNames = @(@($sourceFailedLogons) + @($correlatedExplicitCredLogons) |
        Where-Object {
            $_.PSObject.Properties['ProcessName'] -and
            $_.ProcessName -and
            $_.ProcessName -ne '-' -and
            $_.ProcessName -ne ''
        } |
        Select-Object -ExpandProperty ProcessName |
        ForEach-Object {
            Get-NormalizedProcessDisplayName -ProcessName $_
        } |
        Where-Object {
            $_ -and
            $_.Trim() -ne '' -and
            $_ -ne '-'
        } |
        Sort-Object -Unique)
    $dcProcessNames = @($dcFailedLogons |
        Where-Object {
            $_.PSObject.Properties['ProcessName'] -and
            $_.ProcessName -and
            $_.ProcessName -ne '-' -and
            $_.ProcessName -ne ''
        } |
        Select-Object -ExpandProperty ProcessName |
        ForEach-Object {
            Get-NormalizedProcessDisplayName -ProcessName $_
        } |
        Where-Object {
            $_ -and
            $_.Trim() -ne '' -and
            $_ -ne '-'
        } |
        Sort-Object -Unique)

    $sourceProcessNameCount = & $getCount $sourceProcessNames
    $dcProcessNameCount = & $getCount $dcProcessNames
    if ($sourceProcessNameCount -gt 0) {
        $confidenceScore += 10
        $procStr = $sourceProcessNames -join ', '
        & $addFactor 'OriginatingProcess' 10 10 "[+10] Source-machine process attribution identified ($procStr)"
    } elseif ($dcProcessNameCount -gt 0) {
        $confidenceScore += 5
        $procStr = $dcProcessNames -join ', '
        & $addFactor 'OriginatingProcess' 10 5 "[ +5] Only DC-side process attribution identified ($procStr)"
    } else {
        & $addFactor 'OriginatingProcess' 10 0 "[ +0] No process identified -- cannot pinpoint the exact component"
    }

    $storedCreds = (& $getCount $scheduledTasks) +
                   (& $getCount $services) +
                   (& $getCount $iisAppPools) +
                   (& $getCount $credentialEntries)
    if ($storedCreds -gt 0) {
        $confidenceScore += 5
        & $addFactor 'StoredCredentials' 5 5 "[ +5] Found $storedCreds stored credential location(s) on source machine(s)"
    } else {
        & $addFactor 'StoredCredentials' 5 0 "[ +0] No stored credentials found (tasks/services/IIS/CredMan)"
    }

    $auditOK = @($auditPolicyStatus | Where-Object { $_.PSObject.Properties['Status'] -and $_.Status -eq 'OK' })
    $auditOKCount = & $getCount $auditOK
    $auditTotal = & $getCount $auditPolicyStatus
    if ($auditTotal -gt 0 -and $auditOKCount -eq $auditTotal) {
        $confidenceScore += 10
        & $addFactor 'AuditPolicyCoverage' 10 10 "[+10] All audit policies correctly configured"
    } elseif ($auditOKCount -gt 0) {
        $partial = [math]::Round(10 * $auditOKCount / $auditTotal)
        $confidenceScore += $partial
        & $addFactor 'AuditPolicyCoverage' 10 $partial "[ +$partial] $auditOKCount/$auditTotal audit policies configured (partial)"
    } else {
        & $addFactor 'AuditPolicyCoverage' 10 0 "[ +0] Audit policies not configured -- event data will be incomplete"
    }

    $confidencePct = [math]::Round(($confidenceScore / $confidenceMax) * 100)
    $confidenceLevel = switch ($true) {
        ($confidencePct -ge 80) { 'HIGH'; break }
        ($confidencePct -ge 50) { 'MODERATE'; break }
        ($confidencePct -ge 25) { 'LOW'; break }
        default                 { 'VERY LOW' }
    }
    $confidenceColor = switch ($confidenceLevel) {
        'HIGH'     { 'Green' }
        'MODERATE' { 'Yellow' }
        'LOW'      { 'Red' }
        'VERY LOW' { 'Red' }
    }

    $primarySourceEntry = $sourceEvidenceEntries |
        Sort-Object -Property @{ Expression = 'Primary4740Hits'; Descending = $true }, @{ Expression = 'SourceName'; Descending = $false } |
        Select-Object -First 1
    $primarySourceDataMissing = $false
    if ($primarySourceEntry -and
        $primarySourceEntry.PSObject.Properties['Primary4740Hits'] -and
        $primarySourceEntry.Primary4740Hits -gt 0 -and
        $primarySourceEntry.PSObject.Properties['SourceDataObtained'] -and
        -not $primarySourceEntry.SourceDataObtained) {
        $primarySourceDataMissing = $true
        if ($confidenceLevel -eq 'HIGH') {
            $confidenceLevel = 'MODERATE'
            $confidenceColor = 'Yellow'
        }
        [void]$confidenceNotes.Add("[ +0] Primary 4740 source '$($primarySourceEntry.SourceName)' lacks direct source-side data; overall confidence cannot exceed MODERATE")
    }

    if ($sourceEvidenceCount -gt 0) {
        [void]$confidenceNotes.Add("[src] Source evidence summary:")
        foreach ($entry in ($sourceEvidenceEntries |
                Sort-Object -Property @{ Expression = 'Primary4740Hits'; Descending = $true }, @{ Expression = 'SourceName'; Descending = $false })) {
            $access = switch ($entry.LastAccessMethod) {
                'Local' { 'Local'; break }
                'WinRM' {
                    if ($entry.RpcAvailable) { 'WinRM+RPC' } else { 'WinRM' }
                    break
                }
                'RPC' { 'RPC'; break }
                'Ping' { 'Ping only'; break }
                default {
                    if ($entry.WinRmAvailable -and $entry.RpcAvailable) { 'WinRM+RPC' }
                    elseif ($entry.WinRmAvailable) { 'WinRM' }
                    elseif ($entry.RpcAvailable) { 'RPC' }
                    else { 'none' }
                }
            }
            [void]$confidenceNotes.Add("[src] $($entry.SourceName) | 4740Hits=$($entry.Primary4740Hits) | access=$access | sourceData=$(if ($entry.SourceDataObtained) { 'yes' } else { 'no' }) | events=$(if ($entry.SourceEventsCollected) { 'yes' } else { 'no' }) | phase5Artifacts=$(if ($entry.Phase5ArtifactsCollected) { 'yes' } else { 'no' }) | sourceProc=$(if ($entry.SourceProcessIdentified) { 'yes' } else { 'no' }) | mode=$($entry.EvidenceMode)")
        }
    }

    return [PSCustomObject]@{
        Score                    = $confidenceScore
        Max                      = $confidenceMax
        Pct                      = $confidencePct
        Level                    = $confidenceLevel
        Color                    = $confidenceColor
        Notes                    = @($confidenceNotes)
        Factors                  = @($confidenceFactors)
        HasCallerComputer        = $hasCallerComputer
        ReachableSourceCount     = $reachableSourceCount
        SourceDataCount          = $sourceDataCount
        PrimarySourceEntry       = $primarySourceEntry
        PrimarySourceDataMissing = $primarySourceDataMissing
    }
}

function Get-DiagnosticRecommendationData {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object]$Findings,

        [string[]]$ResolvedSources = @(),

        [double]$SearchWindowHours = 0,

        [bool]$HasCallerComputer = $false,

        [int]$ReachableSourceCount = 0,

        [int]$SourceDataCount = 0,

        [AllowNull()]
        [object]$PrimarySourceEntry,

        [bool]$PrimarySourceDataMissing = $false,

        [object[]]$CorrelatedExplicitCredLogons = @(),

        [bool]$AccountLockoutAuditOk = $false,

        [bool]$CredentialValidationAuditOk = $false,

        [bool]$KerberosAuthenticationServiceAuditOk = $false,

        [bool]$ProcessCreationAuditOk = $false
    )

    $getMemberValue = {
        param(
            [object]$InputObject,
            [string]$Name
        )

        if ($null -eq $InputObject) { return $null }

        if ($InputObject -is [System.Collections.IDictionary]) {
            if ($InputObject.Contains($Name)) {
                return $InputObject[$Name]
            }
            return $null
        }

        $property = $InputObject.PSObject.Properties[$Name]
        if ($property) {
            return $property.Value
        }

        return $null
    }

    $getCollection = {
        param(
            [object]$InputObject,
            [string]$Name
        )

        $value = & $getMemberValue $InputObject $Name
        if ($null -eq $value) { return @() }
        return @($value)
    }

    [object[]]$resolvedSources = @($ResolvedSources)
    [object[]]$correlatedExplicitCredLogons = @($CorrelatedExplicitCredLogons)
    [object[]]$ntlmFailures = @(& $getCollection $Findings 'NTLMFailures')
    [object[]]$kerberosFailures = @(& $getCollection $Findings 'KerberosFailures')
    [object[]]$eventCoverageStatus = @(& $getCollection $Findings 'EventCoverageStatus')
    [object[]]$hostAuditCoverageStatus = @(& $getCollection $Findings 'HostAuditCoverageStatus')
    $searchWindowHoursText = if ($SearchWindowHours -gt 0) {
        $roundedSearchWindowHours = [math]::Round([double]$SearchWindowHours, 1)
        if ($roundedSearchWindowHours -eq [math]::Round($roundedSearchWindowHours)) {
            [string][int][math]::Round($roundedSearchWindowHours)
        } else {
            $roundedSearchWindowHours.ToString('0.0', [System.Globalization.CultureInfo]::InvariantCulture)
        }
    } else {
        '0'
    }

    $diagRecommendations = [System.Collections.Generic.List[string]]::new()
    $auditpolCommands = [System.Collections.Generic.List[string]]::new()

    if (-not $HasCallerComputer) {
        if (-not $AccountLockoutAuditOk) {
            [void]$diagRecommendations.Add("Enable 'Account Lockout: Success and Failure' audit policy to populate CallerComputer in 4740 events.")
            [void]$auditpolCommands.Add('auditpol /set /subcategory:"Account Lockout" /success:enable /failure:enable')
        } else {
            [void]$diagRecommendations.Add("CallerComputer is blank despite audit policy being configured. This can occur when: (a) the lockout event predates the policy change -- trigger a new lockout to test; (b) the source machine cannot reach the DC over Netlogon (RPC); or (c) the source is a non-Windows device that does not populate the field.")
        }
    }

    if ($ntlmFailures.Count -eq 0) {
        if (-not $CredentialValidationAuditOk) {
            [void]$diagRecommendations.Add("Enable 'Credential Validation: Failure' audit policy to capture NTLM authentication failures (4776).")
            [void]$auditpolCommands.Add('auditpol /set /subcategory:"Credential Validation" /failure:enable')
        } else {
            [void]$diagRecommendations.Add("No NTLM failures (4776) found despite audit policy being configured. This may mean the authentication used Kerberos rather than NTLM, or the lockout events predate the policy change -- trigger a new lockout to test.")
        }
    }

    if ($kerberosFailures.Count -eq 0) {
        if (-not $KerberosAuthenticationServiceAuditOk) {
            [void]$diagRecommendations.Add("Enable 'Kerberos Authentication Service: Failure' audit policy to capture Kerberos pre-auth failures (4771).")
            [void]$auditpolCommands.Add('auditpol /set /subcategory:"Kerberos Authentication Service" /failure:enable')
        } else {
            [void]$diagRecommendations.Add("No Kerberos failures (4771) found despite audit policy being configured. This may mean the authentication used NTLM rather than Kerberos, or the lockout events predate the policy change -- trigger a new lockout to test.")
        }
    }

    $sourceCmdLineDisabledHosts = @($hostAuditCoverageStatus |
        Where-Object {
            $_.Role -eq 'Source' -and
            $_.CheckName -eq 'Include command line in process creation events' -and
            $_.Status -eq 'MISCONFIGURED'
        } |
        Select-Object -ExpandProperty ComputerName -Unique)
    $sourceProcessCreationAuditHosts = @($hostAuditCoverageStatus |
        Where-Object {
            $_.Role -eq 'Source' -and
            $_.CheckName -eq 'Process Creation' -and
            $_.Status -eq 'MISCONFIGURED'
        } |
        Select-Object -ExpandProperty ComputerName -Unique)

    if ($correlatedExplicitCredLogons.Count -gt 0) {
        $hasCmdLine = @($correlatedExplicitCredLogons | Where-Object {
            $_.PSObject.Properties['ProcessName'] -and
            $_.ProcessName -and
            ($_.ProcessName -match ' -' -or $_.ProcessName -match ' /')
        })
        if ($hasCmdLine.Count -eq 0) {
            if ($sourceProcessCreationAuditHosts.Count -gt 0) {
                [void]$diagRecommendations.Add("Explicit credentials (4648) were found without command line arguments, and source-host Process Creation auditing is not fully enabled on: $($sourceProcessCreationAuditHosts -join ', '). `4688` ancestry / command-line detail will stay incomplete until that policy is enabled and fresh launches occur.")
            } elseif ($sourceCmdLineDisabledHosts.Count -gt 0) {
                [void]$diagRecommendations.Add("Explicit credentials (4648) were found without command line arguments, and the 'Include command line in process creation events' setting is not enabled on: $($sourceCmdLineDisabledHosts -join ', '). Command-line detail will stay blank until that Administrative Template policy is enabled.")
            } elseif (-not $ProcessCreationAuditOk) {
                [void]$diagRecommendations.Add("Explicit credentials (4648) were found, but no command line arguments were attached. Enable the 'Process Creation: Success' audit policy and the 'Include command line in process creation events' GPO to capture exact script parameters.")
                [void]$auditpolCommands.Add('auditpol /set /subcategory:"Process Creation" /success:enable')
            } else {
                [void]$diagRecommendations.Add("Explicit credentials (4648) were found without command line arguments, even though Process Creation auditing is enabled. Ensure the 'Include command line in process creation events' Administrative Template GPO is enabled.")
            }
        }
    }

    if ($PrimarySourceDataMissing -and $PrimarySourceEntry) {
        $primarySourceName = & $getMemberValue $PrimarySourceEntry 'SourceName'
        if ($primarySourceName) {
            [void]$diagRecommendations.Add("Primary lockout source '$primarySourceName' lacks direct source-side data. Collect source-machine event logs or Phase 5 inventory from that host before treating this investigation as HIGH confidence.")
        }
    } elseif ($ReachableSourceCount -eq 0 -and $resolvedSources.Count -gt 0) {
        [void]$diagRecommendations.Add("Source machine(s) unreachable. To enable remote investigation, ensure WinRM (TCP 5985) and/or RPC (TCP 135) are open from this machine to: $($resolvedSources -join ', ')")
    } elseif ($SourceDataCount -eq 0 -and $resolvedSources.Count -gt 0) {
        [void]$diagRecommendations.Add("Source machine(s) were identified, but no direct source-side evidence was collected. Re-run against the source hosts with working RPC event access or validated WinRM event collection before treating the findings as conclusive.")
    }

    $truncatedCoverageRows = @($eventCoverageStatus | Where-Object { $_.Status -eq 'WINDOW_TRUNCATED' })
    $noEventCoverageRows = @($eventCoverageStatus | Where-Object { $_.Status -eq 'NO_EVENTS' })
    if ($truncatedCoverageRows.Count -gt 0) {
        $affectedCoverage = @($truncatedCoverageRows | ForEach-Object { "$($_.ComputerName) Event $($_.EventId)" })
        [void]$diagRecommendations.Add("Some relevant event types do not retain the full ${searchWindowHoursText}-hour window. Search sooner after the lockout, increase Security log size/retention, or wait for fresh post-policy events on: $($affectedCoverage -join '; ').")
    }
    if ($noEventCoverageRows.Count -gt 0) {
        $affectedCoverage = @($noEventCoverageRows | ForEach-Object { "$($_.ComputerName) Event $($_.EventId)" })
        [void]$diagRecommendations.Add("Some relevant event types have no retained events at all. Verify the corresponding audit policy / GPO is enabled and that fresh activity has occurred on: $($affectedCoverage -join '; ').")
    }

    $misconfiguredDcAuditHosts = @($hostAuditCoverageStatus |
        Where-Object { $_.Role -eq 'DC' -and $_.Status -eq 'MISCONFIGURED' } |
        Select-Object -ExpandProperty ComputerName -Unique)
    $misconfiguredSourcePolicyHosts = @($hostAuditCoverageStatus |
        Where-Object { $_.Role -eq 'Source' -and $_.Status -eq 'MISCONFIGURED' } |
        Select-Object -ExpandProperty ComputerName -Unique)
    $unavailableAuditCoverageHosts = @($hostAuditCoverageStatus |
        Where-Object { $_.Status -in @('UNAVAILABLE', 'QUERY_FAILED') } |
        Select-Object -ExpandProperty ComputerName -Unique)

    if ($misconfiguredDcAuditHosts.Count -gt 0) {
        [void]$diagRecommendations.Add("Relevant DC audit-policy gaps were detected on: $($misconfiguredDcAuditHosts -join ', '). DC-side `4740`/`4776`/`4771`/`4625` coverage may be incomplete until those audit settings are corrected.")
    }
    if ($sourceProcessCreationAuditHosts.Count -gt 0 -and $correlatedExplicitCredLogons.Count -eq 0) {
        [void]$diagRecommendations.Add("Source-host Process Creation auditing is not fully enabled on: $($sourceProcessCreationAuditHosts -join ', '). `4688` parent/command-line evidence will remain incomplete there until that policy is enabled and fresh launches occur.")
    }
    if ($sourceCmdLineDisabledHosts.Count -gt 0 -and $correlatedExplicitCredLogons.Count -eq 0) {
        [void]$diagRecommendations.Add("The 'Include command line in process creation events' setting is not enabled on: $($sourceCmdLineDisabledHosts -join ', '). Even with `4688` present, command-line detail will stay blank until that Administrative Template policy is enabled.")
    }
    if ($misconfiguredSourcePolicyHosts.Count -gt 0 -and $sourceProcessCreationAuditHosts.Count -eq 0 -and $sourceCmdLineDisabledHosts.Count -eq 0) {
        [void]$diagRecommendations.Add("Relevant source-host audit-policy gaps were detected on: $($misconfiguredSourcePolicyHosts -join ', '). Source-side event completeness may be reduced until those settings are corrected.")
    }
    if ($unavailableAuditCoverageHosts.Count -gt 0) {
        [void]$diagRecommendations.Add("Could not confirm audit/GPO coverage on: $($unavailableAuditCoverageHosts -join ', '). Policy-state visibility is incomplete for those hosts.")
    }

    return [PSCustomObject]@{
        Recommendations   = @($diagRecommendations)
        AuditPolicyCommands = @($auditpolCommands)
    }
}

function Get-RemediationPlanData {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object]$InvocationContext,

        [Parameter(Mandatory)]
        [object]$Findings,

        [string[]]$DomainControllers = @(),

        [string[]]$ResolvedSources = @()
    )

    $getMemberValue = {
        param(
            [object]$InputObject,
            [string]$Name
        )

        if ($null -eq $InputObject) { return $null }

        if ($InputObject -is [System.Collections.IDictionary]) {
            if ($InputObject.Contains($Name)) {
                return $InputObject[$Name]
            }
            return $null
        }

        $property = $InputObject.PSObject.Properties[$Name]
        if ($property) {
            return $property.Value
        }

        return $null
    }

    $getCollection = {
        param(
            [object]$InputObject,
            [string]$Name
        )

        $value = & $getMemberValue $InputObject $Name
        if ($null -eq $value) { return @() }
        return @($value)
    }

    [string]$mode = [string](& $getMemberValue $InvocationContext 'RemediationMode')
    [string[]]$selectedActions = @(& $getCollection $InvocationContext 'RemediationActions')
    [string[]]$selectedTargets = @(& $getCollection $InvocationContext 'RemediationTargets')

    if ($mode -notin @('Plan', 'Apply')) {
        return [PSCustomObject]@{
            Enabled                = $false
            Mode                   = $mode
            SelectedActions        = @($selectedActions)
            SelectedTargets        = @($selectedTargets)
            SelectedTargetsText    = 'Off'
            Rows                   = @()
            PlannedCount           = 0
            AlreadyCompliantCount  = 0
            StateUnavailableCount  = 0
        }
    }

    if ($selectedActions.Count -eq 0) {
        $selectedActions = @('DcAuditPolicy', 'SourceAuditPolicy', 'ProcessCommandLine')
    }
    if ($selectedTargets.Count -eq 0) {
        $selectedTargets = @('AllRelevantHosts')
    }
    if ($selectedTargets -contains 'AllRelevantHosts') {
        $selectedTargets = @('AllRelevantHosts')
    }

    $selectedTargetsText = if ($selectedTargets -contains 'AllRelevantHosts') {
        'All relevant DCs and sources'
    } else {
        ($selectedTargets -join ', ')
    }

    [object[]]$hostAuditCoverageRows = @(& $getCollection $Findings 'HostAuditCoverageStatus')
    $rows = [System.Collections.Generic.List[object]]::new()

    $targetRelevantDCs = ($selectedTargets -contains 'AllRelevantHosts' -or $selectedTargets -contains 'RelevantDCs')
    $targetRelevantSources = ($selectedTargets -contains 'AllRelevantHosts' -or $selectedTargets -contains 'RelevantSources')

    $addPlanRow = {
        param(
            [string]$Role,
            [string]$ComputerName,
            [string]$Action,
            [string]$CheckName,
            [string]$DesiredSetting,
            [string]$Method,
            [string]$CredentialScope
        )

        $matchingCoverageRows = @($hostAuditCoverageRows | Where-Object {
                $_.Role -eq $Role -and
                $_.CheckName -eq $CheckName -and
                (Test-SourceNameMatch $_.ComputerName $ComputerName)
            })
        $coverageRow = @($matchingCoverageRows | Select-Object -First 1)

        $matchingHostAccessRows = @($hostAuditCoverageRows | Where-Object {
                $_.Role -eq $Role -and
                $_.CheckType -eq 'HostAccess' -and
                (Test-SourceNameMatch $_.ComputerName $ComputerName)
            })
        $hostAccessRow = @($matchingHostAccessRows | Select-Object -First 1)

        $status = 'SKIPPED_STATE_UNAVAILABLE'
        $currentSetting = 'Unknown'
        $reason = 'Prerequisite coverage state was not collected for this target.'

        if ($coverageRow.Count -gt 0) {
            $currentSetting = [string]$coverageRow[0].CurrentSetting
            switch ([string]$coverageRow[0].Status) {
                'OK' {
                    $status = 'SKIPPED_ALREADY_COMPLIANT'
                    $reason = 'Current setting already satisfies the required state.'
                    break
                }
                'UNAVAILABLE' {
                    $status = 'SKIPPED_TRANSPORT_UNAVAILABLE'
                    $reason = if ($coverageRow[0].Note) { [string]$coverageRow[0].Note } else { 'Target host was unreachable for prerequisite-state collection.' }
                    break
                }
                'QUERY_FAILED' {
                    $status = 'SKIPPED_STATE_UNAVAILABLE'
                    $reason = if ($coverageRow[0].Note) { [string]$coverageRow[0].Note } else { 'Prerequisite-state collection failed for this target.' }
                    break
                }
                default {
                    $status = 'PLANNED'
                    $reason = if ($coverageRow[0].Note) {
                        [string]$coverageRow[0].Note
                    } else {
                        "Current: $($coverageRow[0].CurrentSetting) | Required: $DesiredSetting"
                    }
                    break
                }
            }
        } elseif ($hostAccessRow.Count -gt 0) {
            $currentSetting = [string]$hostAccessRow[0].CurrentSetting
            if ([string]$hostAccessRow[0].Status -eq 'UNAVAILABLE') {
                $status = 'SKIPPED_TRANSPORT_UNAVAILABLE'
            }
            $reason = if ($hostAccessRow[0].Note) { [string]$hostAccessRow[0].Note } else { 'Target host was unavailable for prerequisite-state collection.' }
        }

        [void]$rows.Add([PSCustomObject]@{
            Role            = $Role
            ComputerName    = $ComputerName
            Action          = $Action
            CheckName       = $CheckName
            CurrentSetting  = $currentSetting
            DesiredSetting  = $DesiredSetting
            Status          = $status
            Method          = $Method
            CredentialScope = $CredentialScope
            Reason          = $reason
        })
    }

    if ($targetRelevantDCs -and $selectedActions -contains 'DcAuditPolicy') {
        foreach ($dcHost in @($DomainControllers | Sort-Object -Unique)) {
            foreach ($policyCheck in @(
                    @{ CheckName = 'Credential Validation'; DesiredSetting = 'Success and Failure' },
                    @{ CheckName = 'Kerberos Authentication Service'; DesiredSetting = 'Success and Failure' },
                    @{ CheckName = 'User Account Management'; DesiredSetting = 'Success and Failure' },
                    @{ CheckName = 'Logon'; DesiredSetting = 'Success and Failure' },
                    @{ CheckName = 'Account Lockout'; DesiredSetting = 'Success and Failure' },
                    @{ CheckName = 'Process Creation'; DesiredSetting = 'Success' })) {
                & $addPlanRow `
                    -Role 'DC' `
                    -ComputerName $dcHost `
                    -Action 'DcAuditPolicy' `
                    -CheckName $policyCheck.CheckName `
                    -DesiredSetting $policyCheck.DesiredSetting `
                    -Method 'auditpol /set (local or WinRM)' `
                    -CredentialScope 'Credential'
            }
        }
    }

    if ($targetRelevantSources) {
        $sourceTargets = [System.Collections.Generic.List[string]]::new()
        foreach ($sourceHost in @($ResolvedSources | Sort-Object -Unique)) {
            $sourceIsDC = $false
            foreach ($dcHost in @($DomainControllers | Sort-Object -Unique)) {
                if (Test-SourceNameMatch $sourceHost $dcHost) {
                    $sourceIsDC = $true
                    break
                }
            }
            if (-not $sourceIsDC) {
                [void]$sourceTargets.Add($sourceHost)
            }
        }

        if ($selectedActions -contains 'SourceAuditPolicy') {
            foreach ($sourceHost in @($sourceTargets)) {
                foreach ($policyCheck in @(
                        @{ CheckName = 'Logon'; DesiredSetting = 'Success and Failure' },
                        @{ CheckName = 'Process Creation'; DesiredSetting = 'Success' })) {
                    & $addPlanRow `
                        -Role 'Source' `
                        -ComputerName $sourceHost `
                        -Action 'SourceAuditPolicy' `
                        -CheckName $policyCheck.CheckName `
                        -DesiredSetting $policyCheck.DesiredSetting `
                        -Method 'auditpol /set (local or WinRM)' `
                        -CredentialScope 'SourceCredential'
                }
            }
        }

        if ($selectedActions -contains 'ProcessCommandLine') {
            foreach ($sourceHost in @($sourceTargets)) {
                & $addPlanRow `
                    -Role 'Source' `
                    -ComputerName $sourceHost `
                    -Action 'ProcessCommandLine' `
                    -CheckName 'Include command line in process creation events' `
                    -DesiredSetting 'Enabled' `
                    -Method 'registry (local or WinRM)' `
                    -CredentialScope 'SourceCredential'
            }
        }
    }

    [object[]]$planRows = @($rows)
    return [PSCustomObject]@{
        Enabled                = $true
        Mode                   = $mode
        SelectedActions        = @($selectedActions)
        SelectedTargets        = @($selectedTargets)
        SelectedTargetsText    = $selectedTargetsText
        Rows                   = @($planRows)
        PlannedCount           = @($planRows | Where-Object { $_.Status -eq 'PLANNED' }).Count
        AlreadyCompliantCount  = @($planRows | Where-Object { $_.Status -eq 'SKIPPED_ALREADY_COMPLIANT' }).Count
        StateUnavailableCount  = @($planRows | Where-Object { $_.Status -in @('SKIPPED_TRANSPORT_UNAVAILABLE', 'SKIPPED_STATE_UNAVAILABLE') }).Count
    }
}

function Invoke-HostRemediationCommand {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$ComputerName,

        [scriptblock]$ScriptBlock,

        [object[]]$ArgumentList = @(),

        [PSCredential]$RemoteCredential
    )

    $isLocalTarget = Test-IsLocalComputer $ComputerName
    $queryTarget = if ($isLocalTarget) { $env:COMPUTERNAME } else { $ComputerName }
    $transport = if ($isLocalTarget) { 'Local' } else { 'WinRM' }

    try {
        if ($isLocalTarget) {
            $output = @(& $ScriptBlock @ArgumentList)
        } else {
            $invokeParams = @{
                ComputerName = $queryTarget
                ScriptBlock  = $ScriptBlock
                ArgumentList = $ArgumentList
                ErrorAction  = 'Stop'
            }
            if ($RemoteCredential) {
                $invokeParams['Credential'] = $RemoteCredential
            }
            $output = @(Invoke-Command @invokeParams)
        }

        return [PSCustomObject]@{
            Succeeded = $true
            Output    = @($output)
            Error     = $null
            Transport = $transport
        }
    } catch {
        return [PSCustomObject]@{
            Succeeded = $false
            Output    = @()
            Error     = $_.Exception.Message
            Transport = $transport
        }
    }
}

function Invoke-RemediationApplyData {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]
        [object]$InvocationContext,

        [Parameter(Mandatory)]
        [object]$Findings,

        [string[]]$DomainControllers = @(),

        [string[]]$ResolvedSources = @(),

        [PSCredential]$Credential,

        [PSCredential]$DefaultSourceCredential,

        [hashtable]$SourceCredentialOverrides
    )

    $getMemberValue = {
        param(
            [object]$InputObject,
            [string]$Name
        )

        if ($null -eq $InputObject) { return $null }

        if ($InputObject -is [System.Collections.IDictionary]) {
            if ($InputObject.Contains($Name)) {
                return $InputObject[$Name]
            }
            return $null
        }

        $property = $InputObject.PSObject.Properties[$Name]
        if ($property) {
            return $property.Value
        }

        return $null
    }

    $setCollection = {
        param(
            [object]$InputObject,
            [string]$Name,
            [object[]]$Values
        )

        if ($null -eq $InputObject) { return }

        if ($InputObject -is [System.Collections.IDictionary]) {
            $InputObject[$Name] = [System.Collections.Generic.List[PSCustomObject]]::new()
            foreach ($value in @($Values)) {
                [void]$InputObject[$Name].Add($value)
            }
            return
        }

        $property = $InputObject.PSObject.Properties[$Name]
        if ($property) {
            $property.Value = [System.Collections.Generic.List[PSCustomObject]]::new()
            foreach ($value in @($Values)) {
                [void]$property.Value.Add($value)
            }
            return
        }

        $list = [System.Collections.Generic.List[PSCustomObject]]::new()
        foreach ($value in @($Values)) {
            [void]$list.Add($value)
        }
        $InputObject | Add-Member -NotePropertyName $Name -NotePropertyValue $list -Force
    }

    [string]$mode = [string](& $getMemberValue $InvocationContext 'RemediationMode')
    $planData = Get-RemediationPlanData `
        -InvocationContext $InvocationContext `
        -Findings $Findings `
        -DomainControllers $DomainControllers `
        -ResolvedSources $ResolvedSources

    & $setCollection $Findings 'RemediationPlan' @($planData.Rows)

    if ($mode -ne 'Apply') {
        & $setCollection $Findings 'RemediationResults' @()
        return [PSCustomObject]@{
            Enabled              = $false
            Mode                 = $mode
            PlanData             = $planData
            Rows                 = @()
            AppliedCount         = 0
            FailedCount          = 0
            WhatIfCount          = 0
            SkippedCount         = 0
        }
    }

    $auditPolicyMutationScript = {
        param(
            [string]$CheckName,
            [string]$DesiredSetting
        )

        $commandOutput = if ($DesiredSetting -eq 'Success and Failure') {
            auditpol /set /subcategory:"$CheckName" /success:enable /failure:enable 2>&1
        } else {
            auditpol /set /subcategory:"$CheckName" /success:enable 2>&1
        }

        if ($LASTEXITCODE -ne 0) {
            throw (($commandOutput | ForEach-Object { [string]$_ }) -join [Environment]::NewLine)
        }

        $observedSettingAfter = 'Unknown'
        $raw = auditpol /get /subcategory:"$CheckName" /r 2>&1
        $csvLine = $raw | Where-Object { $_ -is [string] -and $_ -match ',' -and $_ -notmatch '^Machine Name' }
        if ($csvLine) {
            $firstLine = if ($csvLine -is [array]) { $csvLine[0] } else { $csvLine }
            $parts = $firstLine -split ','
            foreach ($part in $parts) {
                $trimmed = $part.Trim()
                if ($trimmed -match 'Success|Failure|No Auditing') {
                    $observedSettingAfter = $trimmed
                    break
                }
            }
        }

        if ($observedSettingAfter -eq 'Unknown') {
            $rawText = auditpol /get /subcategory:"$CheckName" 2>&1
            foreach ($line in $rawText) {
                if ($line -is [string] -and $line -match [regex]::Escape($CheckName)) {
                    if ($line -match '(Success and Failure|Success|Failure|No Auditing)\s*$') {
                        $observedSettingAfter = $Matches[1].Trim()
                        break
                    }
                }
            }
        }

        $satisfied = ($observedSettingAfter -match 'Success' -and ($observedSettingAfter -match 'Failure' -or $DesiredSetting -eq 'Success'))

        [PSCustomObject]@{
            ObservedSettingAfter = $observedSettingAfter
            Satisfied            = $satisfied
            Note                 = if ($satisfied) { 'Audit policy updated successfully.' } else { 'Post-change audit policy verification did not satisfy the desired state.' }
        }
    }

    $processCommandLineMutationScript = {
        param()

        $regPath = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
        $valueName = 'ProcessCreationIncludeCmdLine_Enabled'
        if (-not (Test-Path -Path $regPath)) {
            $null = New-Item -Path $regPath -Force
        }
        $existingItem = Get-ItemProperty -Path $regPath -ErrorAction SilentlyContinue
        if ($existingItem -and $existingItem.PSObject.Properties[$valueName]) {
            $null = Set-ItemProperty -Path $regPath -Name $valueName -Value 1 -Force
        } else {
            $null = New-ItemProperty -Path $regPath -Name $valueName -Value 1 -PropertyType DWord -Force
        }
        $regItem = Get-ItemProperty -Path $regPath -ErrorAction Stop
        $observedValue = if ($regItem.PSObject.Properties[$valueName]) { [int]$regItem.$valueName } else { $null }
        $observedSettingAfter = if ($observedValue -eq 1) { 'Enabled' } elseif ($null -eq $observedValue) { 'Not configured / missing' } else { "Disabled ($observedValue)" }

        [PSCustomObject]@{
            ObservedSettingAfter = $observedSettingAfter
            Satisfied            = ($observedValue -eq 1)
            Note                 = if ($observedValue -eq 1) { "Registry value set at $regPath." } else { 'Post-change registry verification did not satisfy the desired state.' }
        }
    }

    $resultRows = [System.Collections.Generic.List[object]]::new()
    foreach ($planRow in @($planData.Rows)) {
        $isLocalTarget = Test-IsLocalComputer $planRow.ComputerName
        $transport = if ($isLocalTarget) { 'Local' } else { 'WinRM' }
        $resolvedCredential = $null
        $credentialRoute = if ($isLocalTarget) { 'current user (local)' } else { 'current user' }

        if ($planRow.Role -eq 'Source') {
            $sourceCredentialRoute = Get-SourceCredentialRoute `
                -SourceName $planRow.ComputerName `
                -DefaultSourceCredential $DefaultSourceCredential `
                -SourceCredentialOverrides $SourceCredentialOverrides `
                -GlobalCredential $Credential
            if ($sourceCredentialRoute.PSObject.Properties['Credential']) {
                $resolvedCredential = $sourceCredentialRoute.Credential
            }
            if ($sourceCredentialRoute.PSObject.Properties['RouteLabel'] -and $sourceCredentialRoute.RouteLabel) {
                $credentialRoute = [string]$sourceCredentialRoute.RouteLabel
            } elseif ($sourceCredentialRoute.PSObject.Properties['Label'] -and $sourceCredentialRoute.Label) {
                $credentialRoute = [string]$sourceCredentialRoute.Label
            }
        } elseif (-not $isLocalTarget -and $Credential) {
            $resolvedCredential = $Credential
            $credentialRoute = 'credential'
        }

        if ($planRow.Status -ne 'PLANNED') {
            [void]$resultRows.Add([PSCustomObject]@{
                Role                 = $planRow.Role
                ComputerName         = $planRow.ComputerName
                Action               = $planRow.Action
                CheckName            = $planRow.CheckName
                CurrentSetting       = $planRow.CurrentSetting
                DesiredSetting       = $planRow.DesiredSetting
                ObservedSettingAfter = $null
                Status               = $planRow.Status
                Method               = $planRow.Method
                CredentialScope      = $planRow.CredentialScope
                CredentialRoute      = $credentialRoute
                Transport            = $transport
                Reason               = $planRow.Reason
            })
            continue
        }

        $shouldProcessTarget = "$($planRow.Role) | $($planRow.ComputerName)"
        $shouldProcessAction = "$($planRow.Action) | $($planRow.CheckName) -> $($planRow.DesiredSetting)"
        if (-not $PSCmdlet.ShouldProcess($shouldProcessTarget, $shouldProcessAction)) {
            [void]$resultRows.Add([PSCustomObject]@{
                Role                 = $planRow.Role
                ComputerName         = $planRow.ComputerName
                Action               = $planRow.Action
                CheckName            = $planRow.CheckName
                CurrentSetting       = $planRow.CurrentSetting
                DesiredSetting       = $planRow.DesiredSetting
                ObservedSettingAfter = $null
                Status               = 'WHATIF'
                Method               = $planRow.Method
                CredentialScope      = $planRow.CredentialScope
                CredentialRoute      = $credentialRoute
                Transport            = $transport
                Reason               = 'WhatIf prevented the change from being executed.'
            })
            continue
        }

        $commandResult = switch ($planRow.Action) {
            'DcAuditPolicy' {
                Invoke-HostRemediationCommand `
                    -ComputerName $planRow.ComputerName `
                    -RemoteCredential $resolvedCredential `
                    -ScriptBlock $auditPolicyMutationScript `
                    -ArgumentList @($planRow.CheckName, $planRow.DesiredSetting)
                break
            }
            'SourceAuditPolicy' {
                Invoke-HostRemediationCommand `
                    -ComputerName $planRow.ComputerName `
                    -RemoteCredential $resolvedCredential `
                    -ScriptBlock $auditPolicyMutationScript `
                    -ArgumentList @($planRow.CheckName, $planRow.DesiredSetting)
                break
            }
            'ProcessCommandLine' {
                Invoke-HostRemediationCommand `
                    -ComputerName $planRow.ComputerName `
                    -RemoteCredential $resolvedCredential `
                    -ScriptBlock $processCommandLineMutationScript
                break
            }
            default {
                [PSCustomObject]@{
                    Succeeded = $false
                    Output    = @()
                    Error     = "Unsupported remediation action '$($planRow.Action)'."
                    Transport = $transport
                }
                break
            }
        }

        if (-not $commandResult.Succeeded) {
            [void]$resultRows.Add([PSCustomObject]@{
                Role                 = $planRow.Role
                ComputerName         = $planRow.ComputerName
                Action               = $planRow.Action
                CheckName            = $planRow.CheckName
                CurrentSetting       = $planRow.CurrentSetting
                DesiredSetting       = $planRow.DesiredSetting
                ObservedSettingAfter = $null
                Status               = 'FAILED'
                Method               = $planRow.Method
                CredentialScope      = $planRow.CredentialScope
                CredentialRoute      = $credentialRoute
                Transport            = $commandResult.Transport
                Reason               = $commandResult.Error
            })
            continue
        }

        $verificationResult = @($commandResult.Output | Select-Object -First 1)
        $observedSettingAfter = if ($verificationResult.Count -gt 0 -and $verificationResult[0].PSObject.Properties['ObservedSettingAfter']) {
            [string]$verificationResult[0].ObservedSettingAfter
        } else {
            $null
        }
        $satisfied = ($verificationResult.Count -gt 0 -and $verificationResult[0].PSObject.Properties['Satisfied'] -and [bool]$verificationResult[0].Satisfied)
        $reason = if ($verificationResult.Count -gt 0 -and $verificationResult[0].PSObject.Properties['Note']) {
            [string]$verificationResult[0].Note
        } else {
            'Change command completed.'
        }

        [void]$resultRows.Add([PSCustomObject]@{
            Role                 = $planRow.Role
            ComputerName         = $planRow.ComputerName
            Action               = $planRow.Action
            CheckName            = $planRow.CheckName
            CurrentSetting       = $planRow.CurrentSetting
            DesiredSetting       = $planRow.DesiredSetting
            ObservedSettingAfter = $observedSettingAfter
            Status               = if ($satisfied) { 'APPLIED' } else { 'FAILED' }
            Method               = $planRow.Method
            CredentialScope      = $planRow.CredentialScope
            CredentialRoute      = $credentialRoute
            Transport            = $commandResult.Transport
            Reason               = $reason
        })
    }

    $resultRowArray = @($resultRows)
    & $setCollection $Findings 'RemediationResults' $resultRowArray

    return [PSCustomObject]@{
        Enabled      = $true
        Mode         = $mode
        PlanData     = $planData
        Rows         = $resultRowArray
        AppliedCount = @($resultRowArray | Where-Object { $_.Status -eq 'APPLIED' }).Count
        FailedCount  = @($resultRowArray | Where-Object { $_.Status -eq 'FAILED' }).Count
        WhatIfCount  = @($resultRowArray | Where-Object { $_.Status -eq 'WHATIF' }).Count
        SkippedCount = @($resultRowArray | Where-Object { $_.Status -like 'SKIPPED_*' }).Count
    }
}

function Sync-RemediationVerificationState {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object]$Findings
    )

    $getMemberValue = {
        param(
            [object]$InputObject,
            [string]$Name
        )

        if ($null -eq $InputObject) { return $null }

        if ($InputObject -is [System.Collections.IDictionary]) {
            if ($InputObject.Contains($Name)) {
                return $InputObject[$Name]
            }
            return $null
        }

        $property = $InputObject.PSObject.Properties[$Name]
        if ($property) {
            return $property.Value
        }

        return $null
    }

    $getCollection = {
        param(
            [object]$InputObject,
            [string]$Name
        )

        $value = & $getMemberValue $InputObject $Name
        if ($null -eq $value) { return @() }
        return @($value)
    }

    $setMemberValue = {
        param(
            [object]$InputObject,
            [string]$Name,
            [object]$Value
        )

        if ($null -eq $InputObject) { return }

        if ($InputObject -is [System.Collections.IDictionary]) {
            $InputObject[$Name] = $Value
            return
        }

        $property = $InputObject.PSObject.Properties[$Name]
        if ($property) {
            $property.Value = $Value
            return
        }

        $InputObject | Add-Member -NotePropertyName $Name -NotePropertyValue $Value -Force
    }

    [object[]]$remediationResults = @(& $getCollection $Findings 'RemediationResults')
    [object[]]$appliedResults = @($remediationResults | Where-Object {
            $_.PSObject.Properties['Status'] -and
            $_.Status -eq 'APPLIED'
        })

    $coverageUpdates = 0
    foreach ($coverageRow in @(& $getCollection $Findings 'HostAuditCoverageStatus')) {
        if (-not ($coverageRow.PSObject.Properties['Role'] -and
                $coverageRow.PSObject.Properties['ComputerName'] -and
                $coverageRow.PSObject.Properties['CheckName'])) {
            continue
        }

        $matchingResult = @($appliedResults | Where-Object {
                if (-not ($_.PSObject.Properties['Role'] -and
                        $_.PSObject.Properties['ComputerName'] -and
                        $_.PSObject.Properties['Action'] -and
                        $_.PSObject.Properties['CheckName'])) {
                    return $false
                }

                if ($_.Role -ne $coverageRow.Role) {
                    return $false
                }

                if (-not (Test-SourceNameMatch $_.ComputerName $coverageRow.ComputerName)) {
                    return $false
                }

                if ($_.CheckName -ne $coverageRow.CheckName) {
                    return $false
                }

                switch ($_.Action) {
                    'ProcessCommandLine' { return ($coverageRow.PSObject.Properties['CheckType'] -and $coverageRow.CheckType -eq 'Registry') }
                    'DcAuditPolicy'      { return ($coverageRow.PSObject.Properties['CheckType'] -and $coverageRow.CheckType -eq 'AuditPolicy' -and $coverageRow.Role -eq 'DC') }
                    'SourceAuditPolicy'  { return ($coverageRow.PSObject.Properties['CheckType'] -and $coverageRow.CheckType -eq 'AuditPolicy' -and $coverageRow.Role -eq 'Source') }
                    default              { return $false }
                }
            } | Select-Object -First 1)

        if ($matchingResult.Count -eq 0) {
            continue
        }

        $observedSettingAfter = if ($matchingResult[0].PSObject.Properties['ObservedSettingAfter'] -and $matchingResult[0].ObservedSettingAfter) {
            [string]$matchingResult[0].ObservedSettingAfter
        } elseif ($matchingResult[0].PSObject.Properties['DesiredSetting'] -and $matchingResult[0].DesiredSetting) {
            [string]$matchingResult[0].DesiredSetting
        } else {
            'Satisfied after remediation apply'
        }
        $coverageNote = if ($matchingResult[0].PSObject.Properties['Reason'] -and $matchingResult[0].Reason) {
            [string]$matchingResult[0].Reason
        } else {
            "Post-apply verification satisfied the desired state ($observedSettingAfter)."
        }

        & $setMemberValue $coverageRow 'CurrentSetting' $observedSettingAfter
        & $setMemberValue $coverageRow 'Status' 'OK'
        & $setMemberValue $coverageRow 'Note' $coverageNote
        if ($matchingResult[0].PSObject.Properties['Transport'] -and $matchingResult[0].Transport) {
            & $setMemberValue $coverageRow 'Transport' ([string]$matchingResult[0].Transport)
        }
        $coverageUpdates++
    }

    $auditUpdates = 0
    foreach ($auditRow in @(& $getCollection $Findings 'AuditPolicyStatus')) {
        if (-not ($auditRow.PSObject.Properties['DomainController'] -and
                $auditRow.PSObject.Properties['Subcategory'])) {
            continue
        }

        $matchingResult = @($appliedResults | Where-Object {
                $_.PSObject.Properties['Role'] -and
                $_.Role -eq 'DC' -and
                $_.PSObject.Properties['Action'] -and
                $_.Action -eq 'DcAuditPolicy' -and
                $_.PSObject.Properties['ComputerName'] -and
                (Test-SourceNameMatch $_.ComputerName $auditRow.DomainController) -and
                $_.PSObject.Properties['CheckName'] -and
                $_.CheckName -eq $auditRow.Subcategory
            } | Select-Object -First 1)

        if ($matchingResult.Count -eq 0) {
            continue
        }

        $observedSettingAfter = if ($matchingResult[0].PSObject.Properties['ObservedSettingAfter'] -and $matchingResult[0].ObservedSettingAfter) {
            [string]$matchingResult[0].ObservedSettingAfter
        } elseif ($matchingResult[0].PSObject.Properties['DesiredSetting'] -and $matchingResult[0].DesiredSetting) {
            [string]$matchingResult[0].DesiredSetting
        } else {
            'Satisfied after remediation apply'
        }

        & $setMemberValue $auditRow 'CurrentSetting' $observedSettingAfter
        & $setMemberValue $auditRow 'Status' 'OK'
        $auditUpdates++
    }

    $previousFindings = $Script:Findings
    try {
        $Script:Findings = $Findings
        Sync-DataGapsFromCurrentState
    } finally {
        $Script:Findings = $previousFindings
    }

    return [PSCustomObject]@{
        AppliedResultCount = $appliedResults.Count
        CoverageUpdates    = $coverageUpdates
        AuditUpdates       = $auditUpdates
    }
}

function Get-LockoutFinalSummaryData {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object]$InvocationContext,

        [Parameter(Mandatory)]
        [object]$AccountContext,

        [Parameter(Mandatory)]
        [object]$Findings,

        [string[]]$ResolvedSources = @(),

        [timespan]$Elapsed = ([timespan]::Zero),

        [string]$HtmlReportPath
    )

    $getMemberValue = {
        param(
            [object]$InputObject,
            [string]$Name
        )

        if ($null -eq $InputObject) { return $null }

        if ($InputObject -is [System.Collections.IDictionary]) {
            if ($InputObject.Contains($Name)) {
                return $InputObject[$Name]
            }
            return $null
        }

        $property = $InputObject.PSObject.Properties[$Name]
        if ($property) {
            return $property.Value
        }

        return $null
    }

    $getCollection = {
        param(
            [object]$InputObject,
            [string]$Name
        )

        $value = & $getMemberValue $InputObject $Name
        if ($null -eq $value) { return @() }
        return @($value)
    }

    [object[]]$rootCauseHints = @(& $getCollection $Findings 'RootCauseHints')
    [object[]]$netlogonEvidence = @(& $getCollection $Findings 'NetlogonEvidence')
    [object[]]$remediationPlanRows = @(& $getCollection $Findings 'RemediationPlan')
    [object[]]$remediationResultRows = @(& $getCollection $Findings 'RemediationResults')
    [string[]]$resolvedSources = @($ResolvedSources)
    [string]$remediationMode = [string](& $getMemberValue $InvocationContext 'RemediationMode')

    $details = [System.Collections.Generic.List[object]]::new()
    [void]$details.Add([PSCustomObject]@{
        Label = 'Account'
        Value = [string](& $getMemberValue $InvocationContext 'AccountName')
        Color = 'White'
    })

    $isLocked = [bool](& $getMemberValue $AccountContext 'LockedOut')
    [void]$details.Add([PSCustomObject]@{
        Label = 'Currently locked'
        Value = if ($isLocked) { 'YES' } else { 'No' }
        Color = if ($isLocked) { 'Red' } else { 'Green' }
    })

    [void]$details.Add([PSCustomObject]@{
        Label = 'Lockout events'
        Value = [string](@(& $getCollection $Findings 'LockoutEvents').Count)
        Color = 'White'
    })

    [void]$details.Add([PSCustomObject]@{
        Label = 'Source machines'
        Value = if ($resolvedSources.Count -gt 0) { $resolvedSources -join ', ' } else { '(none)' }
        Color = 'White'
    })

    [void]$details.Add([PSCustomObject]@{
        Label = 'Root-cause hints'
        Value = [string]$rootCauseHints.Count
        Color = 'White'
    })

    if ($netlogonEvidence.Count -gt 0) {
        $usefulCorroborationCount = @($netlogonEvidence | Where-Object {
                $_.PSObject.Properties['Verdict'] -and $_.Verdict -eq 'USEFUL_CORROBORATION'
            }).Count
        [void]$details.Add([PSCustomObject]@{
            Label = 'Netlogon corroboration'
            Value = "$usefulCorroborationCount / $($netlogonEvidence.Count) lockout(s) useful"
            Color = if ($usefulCorroborationCount -gt 0) { 'Green' } else { 'Yellow' }
        })
    }

    [void]$details.Add([PSCustomObject]@{
        Label = 'Time elapsed'
        Value = "$($Elapsed.TotalSeconds.ToString('F1')) seconds"
        Color = 'White'
    })

    if ($remediationMode -eq 'Plan') {
        [void]$details.Add([PSCustomObject]@{
            Label = 'Remediation mode'
            Value = 'PLAN (no changes applied)'
            Color = 'Yellow'
        })
        [void]$details.Add([PSCustomObject]@{
            Label = 'Remediation plan rows'
            Value = [string]$remediationPlanRows.Count
            Color = 'White'
        })
    } elseif ($remediationMode -eq 'Apply') {
        [void]$details.Add([PSCustomObject]@{
            Label = 'Remediation mode'
            Value = 'APPLY'
            Color = 'Yellow'
        })
        [void]$details.Add([PSCustomObject]@{
            Label = 'Remediation plan rows'
            Value = [string]$remediationPlanRows.Count
            Color = 'White'
        })
        [void]$details.Add([PSCustomObject]@{
            Label = 'Remediation result rows'
            Value = [string]$remediationResultRows.Count
            Color = 'White'
        })
        [void]$details.Add([PSCustomObject]@{
            Label = 'Applied changes'
            Value = [string](@($remediationResultRows | Where-Object { $_.Status -eq 'APPLIED' }).Count)
            Color = 'Green'
        })
        [void]$details.Add([PSCustomObject]@{
            Label = 'Failed changes'
            Value = [string](@($remediationResultRows | Where-Object { $_.Status -eq 'FAILED' }).Count)
            Color = if (@($remediationResultRows | Where-Object { $_.Status -eq 'FAILED' }).Count -gt 0) { 'Red' } else { 'White' }
        })
    }

    $recommendations = if ($rootCauseHints.Count -gt 0) {
        @($rootCauseHints | Select-Object -First 5 | ForEach-Object { $_.Hint })
    } else {
        @(
            'Increase the search window: -HoursBack 72',
            'Search all DCs: -SearchAllDCs',
            'Verify audit policies are enabled (see Phase 7 output)',
            'Wait for the next lockout and re-run immediately',
            "Enable 'Netlogon' debug logging on the PDC: nltest /dbflag:0x2080ffff"
        )
    }

    return [PSCustomObject]@{
        Details               = @($details)
        HasRootCauseHints     = ($rootCauseHints.Count -gt 0)
        RecommendationsTitle  = if ($rootCauseHints.Count -gt 0) { 'RECOMMENDED NEXT STEPS:' } else { 'No root-cause could be automatically determined. Suggested actions:' }
        Recommendations       = @($recommendations)
        HtmlReportPath        = $HtmlReportPath
    }
}

function Get-ReplaySafeDiagnosticDisplayData {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object]$Findings,

        [Parameter(Mandatory)]
        [object]$Confidence,

        [Parameter(Mandatory)]
        [object]$DiagnosticRecommendationData
    )

    $getMemberValue = {
        param(
            [object]$InputObject,
            [string]$Name
        )

        if ($null -eq $InputObject) { return $null }

        if ($InputObject -is [System.Collections.IDictionary]) {
            if ($InputObject.Contains($Name)) {
                return $InputObject[$Name]
            }
            return $null
        }

        $property = $InputObject.PSObject.Properties[$Name]
        if ($property) {
            return $property.Value
        }

        return $null
    }

    $getCollection = {
        param(
            [object]$InputObject,
            [string]$Name
        )

        $value = & $getMemberValue $InputObject $Name
        if ($null -eq $value) { return @() }
        return @($value)
    }

    [object[]]$dcFailedLogons = @(& $getCollection $Findings 'DCFailedLogons')
    [object[]]$confidenceNotes = @(& $getCollection $Confidence 'Notes')
    [object[]]$diagRecommendations = @(& $getCollection $DiagnosticRecommendationData 'Recommendations')
    [object[]]$auditPolicyCommands = @(& $getCollection $DiagnosticRecommendationData 'AuditPolicyCommands')

    $diag5Groups = [System.Collections.Generic.List[object]]::new()
    foreach ($typeGroup in @($dcFailedLogons | Group-Object -Property LogonType)) {
        $lt = [string]$typeGroup.Name
        $guidance = switch ($lt) {
            '3' {
                @(
                    'Type 3 (Network) on a DC can mean several things:',
                    '  - SMB file share access or admin share (\\server\c$)',
                    '  - WMI remote query',
                    '  - PowerShell Remoting (WinRM)',
                    '  - RDP with NLA enabled (pre-auth phase shows as Type 3 on the DC)',
                    '  - LDAP bind or Kerberos ticket request',
                    "To distinguish: check the source machine's own 4625 log for the real logon type.",
                    'If source is unreachable, check whether RDP NLA is enabled on the DC:',
                    "(Get-ItemProperty 'HKLM:\SYSTEM\...\Terminal Server\WinStations\RDP-Tcp').UserAuthentication"
                )
            }
            '10' {
                @(
                    'Type 10 (Remote Interactive) confirms RDP without NLA pre-auth.',
                    "The source IP in these events is the RDP client's address."
                )
            }
            '2' { @('Type 2 (Interactive) means console logon at the physical/virtual machine.') }
            '4' { @('Type 4 (Batch) indicates a scheduled task running with stored credentials.') }
            '5' { @('Type 5 (Service) indicates a Windows service starting with stored credentials.') }
            '8' { @('Type 8 (Network Cleartext) typically indicates IIS Basic Authentication.') }
            default { @() }
        }

        [void]$diag5Groups.Add([PSCustomObject]@{
            LogonType     = $lt
            LogonTypeName = Resolve-LogonType $lt
            Count         = $typeGroup.Count
            Guidance      = @($guidance)
        })
    }

    $confidenceNoteRows = [System.Collections.Generic.List[object]]::new()
    foreach ($note in $confidenceNotes) {
        $noteColor = if ($note -match '^\[src\]') {
            'DarkGray'
        } elseif ($note -match '^\[ \+0\]') {
            'DarkGray'
        } else {
            'Green'
        }

        [void]$confidenceNoteRows.Add([PSCustomObject]@{
            Text  = [string]$note
            Color = $noteColor
        })
    }

    return [PSCustomObject]@{
        Diag5Groups         = @($diag5Groups)
        ConfidenceScore     = & $getMemberValue $Confidence 'Score'
        ConfidenceMax       = & $getMemberValue $Confidence 'Max'
        ConfidencePct       = & $getMemberValue $Confidence 'Pct'
        ConfidenceLevel     = & $getMemberValue $Confidence 'Level'
        ConfidenceColor     = & $getMemberValue $Confidence 'Color'
        ConfidenceNoteRows  = @($confidenceNoteRows)
        Recommendations     = @($diagRecommendations)
        AuditPolicyCommands = @($auditPolicyCommands)
    }
}

function Get-DiagnosticRawDumpDisplayData {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object]$Findings,

        [string]$TimezoneAbbreviation = ''
    )

    $getMemberValue = {
        param(
            [object]$InputObject,
            [string]$Name
        )

        if ($null -eq $InputObject) { return $null }

        if ($InputObject -is [System.Collections.IDictionary]) {
            if ($InputObject.Contains($Name)) {
                return $InputObject[$Name]
            }
            return $null
        }

        $property = $InputObject.PSObject.Properties[$Name]
        if ($property) {
            return $property.Value
        }

        return $null
    }

    $getCollection = {
        param(
            [object]$InputObject,
            [string]$Name
        )

        $value = & $getMemberValue $InputObject $Name
        if ($null -eq $value) { return @() }
        return @($value)
    }

    $newMessage = {
        param(
            [string]$Level,
            [string]$Message
        )

        return [PSCustomObject]@{
            Level   = $Level
            Message = $Message
        }
    }

    $newPropertyRows = {
        param(
            [Parameter(Mandatory)]
            [object]$InputObject,

            [hashtable]$RenameMap = @{},

            [switch]$HighlightMissing,

            [switch]$ConvertDateTimes,

            [switch]$AppendTimezone
        )

        $rows = [System.Collections.Generic.List[object]]::new()
        foreach ($property in @($InputObject.PSObject.Properties)) {
            $displayName = if ($RenameMap.ContainsKey($property.Name)) {
                [string]$RenameMap[$property.Name]
            } else {
                $property.Name
            }

            if ($null -eq $property.Value) {
                $value = '(null)'
            } elseif ($ConvertDateTimes -and $property.Value -is [datetime]) {
                $formattedValue = (Convert-TzTime $property.Value).ToString()
                if ($AppendTimezone -and $TimezoneAbbreviation) {
                    $value = "$formattedValue $TimezoneAbbreviation"
                } else {
                    $value = $formattedValue
                }
            } else {
                $value = $property.Value.ToString()
            }

            $color = 'White'
            if ($HighlightMissing -and ($null -eq $property.Value -or $property.Value -eq '' -or $property.Value -eq '-')) {
                $color = 'DarkYellow'
            }

            [void]$rows.Add([PSCustomObject]@{
                Name  = $displayName
                Value = $value
                Color = $color
            })
        }

        return @($rows)
    }

    [object[]]$lockoutEvents = @(& $getCollection $Findings 'LockoutEvents')
    [object[]]$lockoutTimeline = @(& $getCollection $Findings 'LockoutTimeline')
    [object[]]$dcFailedLogons = @(& $getCollection $Findings 'DCFailedLogons')
    [object[]]$ntlmFailures = @(& $getCollection $Findings 'NTLMFailures')
    [object[]]$kerberosFailures = @(& $getCollection $Findings 'KerberosFailures')

    $lockoutSectionMessages = [System.Collections.Generic.List[object]]::new()
    $lockoutEventSection = [PSCustomObject]@{
        Header   = $null
        Rows     = @()
        Messages = @()
    }

    if ($lockoutEvents.Count -gt 0) {
        $first4740 = $lockoutEvents[0]
        $lockoutEventSection = [PSCustomObject]@{
            Header   = 'Event 4740 (Lockout) -- most recent'
            Rows     = @(& $newPropertyRows $first4740 @{ DomainController = 'DomainController (DC that processed lockout)' } -ConvertDateTimes -AppendTimezone)
            Messages = @()
        }

        if (-not $first4740.CallerComputer -or $first4740.CallerComputer -eq '') {
            [void]$lockoutSectionMessages.Add((& $newMessage 'Warn' 'CallerComputer is BLANK in the 4740 event.'))

            $lockoutAuditOK = Test-FindingsAuditPolicyOK -Findings $Findings -Subcategory 'Account Lockout'
            if ($lockoutAuditOK) {
                [void]$lockoutSectionMessages.Add((& $newMessage 'Warn' "Audit policy 'Account Lockout' IS configured, but CallerComputer is still blank."))
                [void]$lockoutSectionMessages.Add((& $newMessage 'Warn' 'Possible reasons:'))
                [void]$lockoutSectionMessages.Add((& $newMessage 'Warn' '  - This lockout event occurred BEFORE the audit policy was enabled'))
                [void]$lockoutSectionMessages.Add((& $newMessage 'Warn' '  - The source machine cannot reach the DC via Netlogon (RPC)'))
                [void]$lockoutSectionMessages.Add((& $newMessage 'Warn' '  - The source is a non-Windows device (Linux, Mac, network appliance)'))
                [void]$lockoutSectionMessages.Add((& $newMessage 'Warn' '  - The source connected through a proxy/VPN that obscures the hostname'))
                [void]$lockoutSectionMessages.Add((& $newMessage 'Warn' 'Action: Trigger a new lockout and re-run to verify the field populates.'))
            } else {
                [void]$lockoutSectionMessages.Add((& $newMessage 'Warn' 'This is typically caused by insufficient audit policy configuration.'))
                [void]$lockoutSectionMessages.Add((& $newMessage 'Warn' "Enable 'Account Lockout: Success and Failure' in Advanced Audit Policy."))
                [void]$lockoutSectionMessages.Add((& $newMessage 'Warn' 'The CallerComputer field is populated by the Netlogon service --'))
                [void]$lockoutSectionMessages.Add((& $newMessage 'Warn' 'ensure the source machine can reach the DC over the Netlogon (RPC) channel.'))
            }
        }
    } else {
        [void]$lockoutSectionMessages.Add((& $newMessage 'Info' 'No 4740 events to dump.'))
    }

    $lockoutEventSection.Messages = @($lockoutSectionMessages)

    $lockoutsWithCausal = @($lockoutTimeline |
        Where-Object { $_.CausalEventCount -gt 0 } |
        Sort-Object LockoutTime -Descending)

    $causalEventSections = [System.Collections.Generic.List[object]]::new()
    $resolvedStatusRows = [System.Collections.Generic.List[object]]::new()
    $fallbackSectionMessages = [System.Collections.Generic.List[object]]::new()
    $fallbackDcSection = $null

    if ($lockoutsWithCausal.Count -gt 0) {
        $shownSignatures = @{}

        foreach ($tl in $lockoutsWithCausal) {
            foreach ($causalSample in @($tl.CausalEvents | Sort-Object TimeCreated -Descending)) {
                if (-not $causalSample) { continue }

                $signature = "$($causalSample.LogonType)|$($causalSample.EventSource)|$($causalSample.StatusCode)"
                if ($shownSignatures.ContainsKey($signature)) { continue }
                $shownSignatures[$signature] = $true

                $lockLabel = "$((Convert-TzTime $tl.LockoutTime).ToString('yyyy-MM-dd HH:mm:ss')) $TimezoneAbbreviation"
                $sourceLabel = if ($tl.CallerComputer) { $tl.CallerComputer } else { 'unknown' }

                $diagFields = [ordered]@{
                    TimeCreated = if ($causalSample.TimeCreated) { "$((Convert-TzTime $causalSample.TimeCreated).ToString()) $TimezoneAbbreviation" } else { '(null)' }
                    Source      = if ($causalSample.Source) { $causalSample.Source } else { '(null)' }
                    LogonType   = if ($causalSample.LogonType) { $causalSample.LogonType } else { '(null)' }
                    ProcessName = if ($causalSample.ProcessName) { $causalSample.ProcessName } else { '' }
                    Status      = if ($causalSample.StatusText) { $causalSample.StatusText } else { $causalSample.StatusCode }
                }

                if ($causalSample.EventSource -eq 'DC 4625') {
                    if ($causalSample.PSObject.Properties['LogonProcessName'] -and
                        $causalSample.LogonProcessName -and
                        $causalSample.LogonProcessName -ne '-') {
                        $diagFields['LogonProcessName'] = $causalSample.LogonProcessName
                    }
                } elseif ($causalSample.EventSource -eq 'DC 4771') {
                    if ($causalSample.PSObject.Properties['ServiceName'] -and
                        $causalSample.ServiceName -and
                        $causalSample.ServiceName -ne '-') {
                        $diagFields['ServiceName (SPN)'] = $causalSample.ServiceName
                    }
                } elseif ($causalSample.TargetServer -and $causalSample.TargetServer -ne '') {
                    $diagFields['TargetServer'] = $causalSample.TargetServer
                }

                $diagFields['EventID'] = ($causalSample.EventSource -replace '^DC ', '')

                $rows = [System.Collections.Generic.List[object]]::new()
                foreach ($key in $diagFields.Keys) {
                    $value = $diagFields[$key]
                    $color = if ($value -eq '' -or $value -eq '(null)' -or $value -eq '-') { 'DarkYellow' } else { 'White' }
                    [void]$rows.Add([PSCustomObject]@{
                        Name  = $key
                        Value = $value
                        Color = $color
                    })
                }

                [void]$causalEventSections.Add([PSCustomObject]@{
                    Header   = "Causal event for lockout at $lockLabel (source: $sourceLabel)"
                    Rows     = @($rows)
                    Messages = @()
                })
            }
        }

        $allCausalEvents = @($lockoutsWithCausal | ForEach-Object { $_.CausalEvents } | Where-Object { $_ })
        $uniqueStatuses = @($allCausalEvents | ForEach-Object { $_.StatusCode } |
            Where-Object { Test-HasNonZeroNtStatus $_ } |
            Sort-Object -Unique)

        foreach ($statusCode in $uniqueStatuses) {
            $resolvedStatus = Resolve-SubStatus $statusCode
            $guidanceMessages = [System.Collections.Generic.List[string]]::new()

            if ($resolvedStatus -match 'Bad password') {
                [void]$guidanceMessages.Add('  -> The correct username is being used but the password is wrong.')
                [void]$guidanceMessages.Add('     Most likely a stale/changed password stored somewhere on the')
                [void]$guidanceMessages.Add('     source machine (credential manager, task, service, script).')
            } elseif ($resolvedStatus -match 'locked out') {
                [void]$guidanceMessages.Add('  -> Account was already locked when this attempt occurred (consequence, not cause).')
            } elseif ($resolvedStatus -match 'No such user|unknown user') {
                [void]$guidanceMessages.Add('  -> The username does not exist. Check for typos in service/task configuration.')
            } elseif ($resolvedStatus -match 'clock skew|0xC0000133') {
                [void]$guidanceMessages.Add('  -> Kerberos clock skew detected. Fix NTP on the source machine.')
            } elseif ($resolvedStatus -match 'pre-authentication failed|0x18') {
                [void]$guidanceMessages.Add('  -> Kerberos pre-auth failed (bad password). Same root cause as NTLM bad password.')
            } elseif ($resolvedStatus -match 'expired|disabled') {
                [void]$guidanceMessages.Add('  -> Account or password is expired/disabled.')
            }

            [void]$resolvedStatusRows.Add([PSCustomObject]@{
                StatusText       = $resolvedStatus
                GuidanceMessages = @($guidanceMessages)
            })
        }
    } else {
        if ($dcFailedLogons.Count -gt 0) {
            $fallback4625 = @($dcFailedLogons | Where-Object {
                    $_.FailureReason -ne '%%2307' -and
                    $_.SubStatus -ne '0xC0000234' -and
                    $_.Status -ne '0xC0000234'
                } | Select-Object -First 1)
            if ($fallback4625.Count -eq 0) {
                $fallback4625 = @($dcFailedLogons[0])
            }

            $fbLabel = if ($fallback4625[0].FailureReason -eq '%%2307' -or
                    $fallback4625[0].SubStatus -eq '0xC0000234') {
                'consequence -- no causal events found in any lockout'
            } else {
                'causal event (no lockout timeline match)'
            }

            $fallbackDcSection = [PSCustomObject]@{
                Header   = "Event 4625 (DC Failed Logon) -- $fbLabel"
                Rows     = @(& $newPropertyRows $fallback4625[0] -HighlightMissing)
                Messages = @()
            }
        } else {
            [void]$fallbackSectionMessages.Add((& $newMessage 'Info' 'No DC 4625 events to dump.'))
        }
    }

    $ntlmSection = $null
    $ntlmInfoMessages = [System.Collections.Generic.List[object]]::new()
    if ($ntlmFailures.Count -gt 0) {
        $ntlmSection = [PSCustomObject]@{
            Header   = 'Event 4776 (NTLM Failure) -- most recent'
            Rows     = @(& $newPropertyRows $ntlmFailures[0] -ConvertDateTimes -AppendTimezone)
            Messages = @()
        }
    } else {
        $credValConfigured = Test-FindingsAuditPolicyOK -Findings $Findings -Subcategory 'Credential Validation'
        if ($credValConfigured) {
            [void]$ntlmInfoMessages.Add((& $newMessage 'Info' 'No 4776 events found (audit policy is configured).'))
            [void]$ntlmInfoMessages.Add((& $newMessage 'Info' 'Authentication may have used Kerberos rather than NTLM,'))
            [void]$ntlmInfoMessages.Add((& $newMessage 'Info' 'or the lockout occurred before the policy was enabled.'))
        } else {
            [void]$ntlmInfoMessages.Add((& $newMessage 'Info' 'No 4776 events found -- NTLM failure auditing may be disabled.'))
            [void]$ntlmInfoMessages.Add((& $newMessage 'Info' 'Enable: Audit Credential Validation -> Success and Failure'))
        }
    }

    $kerberosSection = $null
    $kerberosInfoMessages = [System.Collections.Generic.List[object]]::new()
    $kerbCausalShown = $false
    if ($lockoutsWithCausal.Count -gt 0) {
        $has4771Causal = @($lockoutsWithCausal | Where-Object {
                @($_.CausalEvents | Where-Object { $_.EventSource -eq 'DC 4771' }).Count -gt 0
            })
        if ($has4771Causal.Count -gt 0) { $kerbCausalShown = $true }
    }

    if (-not $kerbCausalShown -and $kerberosFailures.Count -gt 0) {
        $first4771 = @($kerberosFailures | Where-Object { $_.FailureCode -ne '0x12' } | Select-Object -First 1)
        if ($first4771.Count -eq 0) {
            $first4771 = @($kerberosFailures[0])
        }

        $kerbLabel = if ($first4771[0].FailureCode -eq '0x12') {
            'most recent event (consequence -- no causal events found)'
        } else {
            'most recent causal event'
        }

        $kerberosSection = [PSCustomObject]@{
            Header   = "Event 4771 (Kerberos Failure) -- $kerbLabel"
            Rows     = @(& $newPropertyRows $first4771[0])
            Messages = @()
        }
    } elseif (-not $kerbCausalShown) {
        $kerbConfigured = Test-FindingsAuditPolicyOK -Findings $Findings -Subcategory 'Kerberos Authentication Service'
        if ($kerbConfigured) {
            [void]$kerberosInfoMessages.Add((& $newMessage 'Info' 'No 4771 events found (audit policy is configured).'))
            [void]$kerberosInfoMessages.Add((& $newMessage 'Info' 'Authentication may have used NTLM rather than Kerberos,'))
            [void]$kerberosInfoMessages.Add((& $newMessage 'Info' 'or the lockout occurred before the policy was enabled.'))
        } else {
            [void]$kerberosInfoMessages.Add((& $newMessage 'Info' 'No 4771 events found -- Kerberos failure auditing may be disabled.'))
            [void]$kerberosInfoMessages.Add((& $newMessage 'Info' 'Enable: Audit Kerberos Authentication Service -> Success and Failure'))
        }
    }

    return [PSCustomObject]@{
        LockoutEventSection  = $lockoutEventSection
        CausalEventSections  = @($causalEventSections)
        ResolvedStatusHeader = if ($resolvedStatusRows.Count -gt 0) { 'Resolved interpretations (all causal event types)' } else { $null }
        ResolvedStatusRows   = @($resolvedStatusRows)
        FallbackDcSection    = $fallbackDcSection
        FallbackInfoMessages = @($fallbackSectionMessages)
        NtlmSection          = $ntlmSection
        NtlmInfoMessages     = @($ntlmInfoMessages)
        KerberosSection      = $kerberosSection
        KerberosInfoMessages = @($kerberosInfoMessages)
    }
}

function Write-DiagnosticRawDumpDisplay {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object]$DisplayData
    )

    $writeMessages = {
        param([object[]]$Messages)

        foreach ($message in @($Messages)) {
            switch ($message.Level) {
                'Warn' { Write-Warn $message.Message }
                default { Write-Info $message.Message }
            }
        }
    }

    $writeSection = {
        param([object]$Section)

        if ($null -eq $Section) { return }

        if ($Section.PSObject.Properties['Header'] -and $Section.Header) {
            Write-Host "    -- $($Section.Header) --" -ForegroundColor Cyan
        }

        foreach ($row in @($Section.Rows)) {
            Write-Host "      $($row.Name) = " -ForegroundColor Gray -NoNewline
            Write-Host $row.Value -ForegroundColor $row.Color
        }

        & $writeMessages @($Section.Messages)
    }

    & $writeSection $DisplayData.LockoutEventSection
    Write-Host ""

    if (@($DisplayData.CausalEventSections).Count -gt 0) {
        foreach ($section in @($DisplayData.CausalEventSections)) {
            & $writeSection $section
            Write-Host ""
        }

        if ($DisplayData.ResolvedStatusHeader -and @($DisplayData.ResolvedStatusRows).Count -gt 0) {
            Write-Host "    -- $($DisplayData.ResolvedStatusHeader) --" -ForegroundColor Cyan
            foreach ($statusRow in @($DisplayData.ResolvedStatusRows)) {
                Write-Detail "  Status" $statusRow.StatusText
                foreach ($message in @($statusRow.GuidanceMessages)) {
                    Write-Info $message
                }
            }
        }
    } else {
        & $writeSection $DisplayData.FallbackDcSection
        & $writeMessages @($DisplayData.FallbackInfoMessages)
    }

    Write-Host ""

    if ($DisplayData.NtlmSection) {
        & $writeSection $DisplayData.NtlmSection
    } else {
        & $writeMessages @($DisplayData.NtlmInfoMessages)
    }

    Write-Host ""

    if ($DisplayData.KerberosSection) {
        & $writeSection $DisplayData.KerberosSection
    } else {
        & $writeMessages @($DisplayData.KerberosInfoMessages)
    }
}

function Write-RemediationPlanDisplay {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object]$PlanData
    )

    $getCollection = {
        param(
            [object]$InputObject,
            [string]$Name
        )

        if ($null -eq $InputObject) { return @() }

        if ($InputObject -is [System.Collections.IDictionary]) {
            if ($InputObject.Contains($Name)) {
                return @($InputObject[$Name])
            }
            return @()
        }

        $property = $InputObject.PSObject.Properties[$Name]
        if ($property) {
            return @($property.Value)
        }

        return @()
    }

    if (-not $PlanData.Enabled) {
        return
    }

    Write-Banner "REMEDIATION PLAN" "Yellow"
    Write-Host ""
    if ($PlanData.Mode -eq 'Apply') {
        Write-Info "Apply mode executed the findings-driven plan below."
    } else {
        Write-Info "Plan only. No changes were applied."
    }
    Write-Detail "Selected actions" $(if (@($PlanData.SelectedActions).Count -gt 0) { @($PlanData.SelectedActions) -join ', ' } else { '(none)' })
    Write-Detail "Selected targets" $PlanData.SelectedTargetsText
    Write-Detail "Plan rows" ([string]@(& $getCollection $PlanData 'Rows').Count)
    Write-Host ""

    $planRows = @(& $getCollection $PlanData 'Rows')
    if (
        (Write-GroupedRemediationRows -Rows $planRows `
            -GetRowText {
                param($row)
                "[$($row.Status)] $($row.Action) | $($row.CheckName) | Current: $($row.CurrentSetting) | Desired: $($row.DesiredSetting) | Method: $($row.Method) | Cred: $($row.CredentialScope)"
            } `
            -GetRowColor {
                param($row)
                switch ($row.Status) {
                    'PLANNED'                   { 'Yellow' }
                    'SKIPPED_ALREADY_COMPLIANT' { 'Green' }
                    default                     { 'Red' }
                }
            }
        ) -eq 0
    ) {
        Write-Info "No remediation plan rows were generated."
        Write-Host ""
        return
    }
}

function Write-GroupedRemediationRows {
    [CmdletBinding()]
    param(
        [object[]]$Rows = @(),

        [Parameter(Mandatory)]
        [scriptblock]$GetRowText,

        [Parameter(Mandatory)]
        [scriptblock]$GetRowColor
    )

    $groupedRows = @(@($Rows) | Group-Object -Property Role, ComputerName)
    if ($groupedRows.Count -eq 0) {
        return 0
    }

    foreach ($rowGroup in $groupedRows) {
        $groupRows = @($rowGroup.Group)
        $firstRow = $groupRows[0]
        Write-Host "    -- $($firstRow.Role) | $($firstRow.ComputerName) --" -ForegroundColor Cyan

        foreach ($row in $groupRows) {
            $rowText = & $GetRowText $row
            $rowColor = & $GetRowColor $row
            Write-Host "      $rowText" -ForegroundColor $rowColor
            if ($row.Reason) {
                Write-Host "          -> $($row.Reason)" -ForegroundColor DarkGray
            }
        }

        Write-Host ""
    }

    return $groupedRows.Count
}

function Write-RemediationResultsDisplay {
    [CmdletBinding()]
    param(
        [object[]]$Rows = @()
    )

    $rows = @($Rows)
    if ($rows.Count -eq 0) {
        return
    }

    Write-Banner "REMEDIATION RESULTS" "Yellow"
    Write-Host ""
    Write-Detail "Result rows" ([string]$rows.Count)
    Write-Detail "Applied" ([string]@($rows | Where-Object { $_.Status -eq 'APPLIED' }).Count) 'Green'
    Write-Detail "Failed" ([string]@($rows | Where-Object { $_.Status -eq 'FAILED' }).Count) $(if (@($rows | Where-Object { $_.Status -eq 'FAILED' }).Count -gt 0) { 'Red' } else { 'White' })
    Write-Detail "WhatIf" ([string]@($rows | Where-Object { $_.Status -eq 'WHATIF' }).Count) 'Yellow'
    Write-Host ""

    [void](Write-GroupedRemediationRows -Rows $rows `
        -GetRowText {
            param($row)
            $afterText = if ($row.PSObject.Properties['ObservedSettingAfter'] -and $row.ObservedSettingAfter) {
                " | After: $($row.ObservedSettingAfter)"
            } else {
                ''
            }

            "[$($row.Status)] $($row.Action) | $($row.CheckName) | Current: $($row.CurrentSetting) | Desired: $($row.DesiredSetting)$afterText | Transport: $($row.Transport) | Cred: $($row.CredentialRoute)"
        } `
        -GetRowColor {
            param($row)
            switch ($row.Status) {
                'APPLIED' { 'Green' }
                'WHATIF'  { 'Yellow' }
                'FAILED'  { 'Red' }
                default   { if ($row.Status -like 'SKIPPED_*') { 'DarkGray' } else { 'Yellow' } }
            }
        }
    )
}

function Get-LockoutHtmlReportContent {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object]$InvocationContext,

        [Parameter(Mandatory)]
        [object]$Findings,

        [datetime]$GeneratedAt = (Get-Date),

        [string[]]$ResolvedSources = @(),

        [string]$TimezoneAbbreviation = '',

        [string]$ScriptVersion = '3.0'
    )

    $getMemberValue = {
        param(
            [object]$InputObject,
            [string]$Name
        )

        if ($null -eq $InputObject) { return $null }

        if ($InputObject -is [System.Collections.IDictionary]) {
            if ($InputObject.Contains($Name)) {
                return $InputObject[$Name]
            }
            return $null
        }

        $property = $InputObject.PSObject.Properties[$Name]
        if ($property) {
            return $property.Value
        }

        return $null
    }

    $getCollection = {
        param(
            [object]$InputObject,
            [string]$Name
        )

        $value = & $getMemberValue $InputObject $Name
        if ($null -eq $value) { return @() }
        return @($value)
    }

    [string[]]$resolvedSources = @($ResolvedSources)
    [object[]]$rootCauseHints = @(& $getCollection $Findings 'RootCauseHints')
    [object[]]$lockoutTimeline = @(& $getCollection $Findings 'LockoutTimeline')
    [object[]]$netlogonEvidence = @(& $getCollection $Findings 'NetlogonEvidence')
    [object[]]$dataGaps = @(& $getCollection $Findings 'DataGaps')
    [object[]]$remediationPlanRows = @(& $getCollection $Findings 'RemediationPlan')
    [object[]]$remediationResultRows = @(& $getCollection $Findings 'RemediationResults')
    [string]$remediationMode = [string](& $getMemberValue $InvocationContext 'RemediationMode')
    [string[]]$remediationActions = @(& $getCollection $InvocationContext 'RemediationActions')
    [string[]]$remediationTargets = @(& $getCollection $InvocationContext 'RemediationTargets')
    $invocationSearchStart = & $getMemberValue $InvocationContext 'SearchStart'
    $invocationSearchEnd = & $getMemberValue $InvocationContext 'SearchEnd'
    $searchWindowHours = & $getMemberValue $InvocationContext 'SearchWindowHours'
    if ($null -eq $searchWindowHours) {
        $searchWindowHours = & $getMemberValue $InvocationContext 'HoursBack'
    }
    if ($null -eq $searchWindowHours -and $invocationSearchStart -and $invocationSearchEnd) {
        $searchWindowHours = [math]::Round((([datetime]$invocationSearchEnd) - ([datetime]$invocationSearchStart)).TotalHours, 1)
    }
    $searchWindowHoursText = if ($null -ne $searchWindowHours) {
        $roundedSearchWindowHours = [math]::Round([double]$searchWindowHours, 1)
        if ($roundedSearchWindowHours -eq [math]::Round($roundedSearchWindowHours)) {
            [string][int][math]::Round($roundedSearchWindowHours)
        } else {
            $roundedSearchWindowHours.ToString('0.0', [System.Globalization.CultureInfo]::InvariantCulture)
        }
    } else {
        'Unknown'
    }
    $searchWindowText = if ($invocationSearchStart -and $invocationSearchEnd) {
        "$searchWindowHoursText hours ($((Convert-TzTime ([datetime]$invocationSearchStart)).ToString('yyyy-MM-dd HH:mm:ss')) $TimezoneAbbreviation -> $((Convert-TzTime ([datetime]$invocationSearchEnd)).ToString('yyyy-MM-dd HH:mm:ss')) $TimezoneAbbreviation)"
    } elseif ($null -ne $searchWindowHours) {
        "$searchWindowHoursText hours"
    } else {
        'Unknown'
    }
    $remediationActionsText = if ($remediationActions.Count -gt 0) { $remediationActions -join ', ' } else { '(none)' }
    $remediationTargetsText = if ($remediationTargets.Count -gt 0) { $remediationTargets -join ', ' } else { '(none)' }

    $css = @"
<style>
    body { font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; margin: 20px; background: #1e1e2e; color: #cdd6f4; }
    h1 { color: #89b4fa; border-bottom: 2px solid #89b4fa; padding-bottom: 10px; }
    h2 { color: #a6e3a1; margin-top: 30px; border-bottom: 1px solid #45475a; padding-bottom: 5px; }
    h3 { color: #f9e2af; }
    table { border-collapse: collapse; width: 100%; margin: 10px 0 20px 0; font-size: 13px; }
    th { background-color: #313244; color: #cba6f7; text-align: left; padding: 8px 12px; border: 1px solid #45475a; }
    td { padding: 6px 12px; border: 1px solid #45475a; }
    tr:nth-child(even) { background-color: #181825; }
    tr:nth-child(odd)  { background-color: #1e1e2e; }
    .locked    { color: #f38ba8; font-weight: bold; }
    .ok        { color: #a6e3a1; }
    .warn      { color: #f9e2af; }
    .hint-box  { background: #313244; border-left: 4px solid #f9e2af; padding: 12px 16px; margin: 8px 0; border-radius: 4px; }
    .summary   { background: #313244; padding: 16px; border-radius: 8px; margin: 16px 0; }
    .summary span { display: inline-block; margin-right: 24px; }
    .meta      { color: #6c7086; font-size: 12px; margin-bottom: 20px; }
    code       { background: #313244; padding: 2px 6px; border-radius: 3px; font-family: 'Cascadia Code', Consolas, monospace; }
</style>
"@

    $coverageWarningsHtml = ""
    foreach ($coverageWarning in @(Get-ExplicitCredCorrelationCoverageWarnings -Findings $Findings -MinTotalEvents 100 -MaxCorrelatedRatio 0.25)) {
        $coverageWarningsHtml += @"
<div class="hint-box">
    <strong>Coverage warning:</strong> $([System.Web.HttpUtility]::HtmlEncode($coverageWarning.Message))
</div>
"@
    }

    $hintsHtml = ""
    foreach ($rch in $rootCauseHints) {
        $detailLabel = switch -Wildcard ($rch.LogonType) {
            'Service'            { 'Service' }
            '5 - Service'        { 'Service' }
            'Batch*'             { 'Task' }
            '4 - Batch*'         { 'Task' }
            'IIS*'               { 'App Pool' }
            'Cached Credential'  { 'Target' }
            'Explicit*'          { 'Process' }
            default              { 'Process' }
        }
        $parentLabel = if ($rch.PSObject.Properties['ParentEvidenceType'] -and $rch.ParentEvidenceType -eq 'LiveProcessSnapshot') { 'Parent (live snapshot)' } else { 'Parent' }
        $parentDetail = if ($rch.PSObject.Properties['ParentProcessName'] -and $rch.ParentProcessName) { " | ${parentLabel}: $($rch.ParentProcessName)" } else { '' }
        $lineageDetail = if ($rch.PSObject.Properties['ProcessLineageDisplay'] -and $rch.ProcessLineageDisplay) {
            " | Lineage: $([System.Web.HttpUtility]::HtmlEncode($rch.ProcessLineageDisplay))"
        } else {
            ''
        }
        $hintsHtml += @"
<div class="hint-box">
    <strong>$([System.Web.HttpUtility]::HtmlEncode($rch.Hint))</strong><br/>
    <span class="meta">Machine: $($rch.SourceMachine) | Type: $($rch.LogonType) | ${detailLabel}: $($rch.ProcessName)$parentDetail$lineageDetail | Count: $($rch.OccurrenceCount)</span>
</div>
"@
    }
    if (-not $hintsHtml) { $hintsHtml = "<p><em>No root-cause hints generated.</em></p>" }
    $hintsHtml = $coverageWarningsHtml + $hintsHtml

    $timelineHtml = if ($lockoutTimeline.Count -gt 0) {
        $timelineBuilder = [System.Text.StringBuilder]::new()
        $netlogonEvidenceByTicks = @{}
        foreach ($entry in @($netlogonEvidence)) {
            if ($entry.PSObject.Properties['LockoutTime'] -and $entry.LockoutTime) {
                $netlogonEvidenceByTicks[[string]([datetime]$entry.LockoutTime).Ticks] = $entry
            }
        }
        foreach ($tl in $lockoutTimeline) {
            $lockTimeStr = "$((Convert-TzTime $tl.LockoutTime).ToString('yyyy-MM-dd HH:mm:ss')) $TimezoneAbbreviation"
            $callerStr = if ($tl.CallerComputer) { $tl.CallerComputer } else { 'unknown' }
            $netlogonEntry = if ($netlogonEvidenceByTicks.ContainsKey([string]([datetime]$tl.LockoutTime).Ticks)) {
                $netlogonEvidenceByTicks[[string]([datetime]$tl.LockoutTime).Ticks]
            } else {
                $null
            }
            $attemptMetrics = if ($tl.PSObject.Properties['AttemptMetrics'] -and $tl.AttemptMetrics) { $tl.AttemptMetrics } else { $null }
            $uniqueAttemptCount = if ($attemptMetrics -and $attemptMetrics.PSObject.Properties['UniqueAttempts']) { $attemptMetrics.UniqueAttempts } else { $null }
            $showObservedThresholdNote = ($tl.Threshold -gt 0) -and (
                ($tl.CausalEventCount -gt $tl.Threshold) -or
                ($null -ne $uniqueAttemptCount -and $uniqueAttemptCount -gt $tl.Threshold)
            )
            [void]$timelineBuilder.Append("<h3>Lockout at $lockTimeStr (CallerComputer: $callerStr)</h3>")
            [void]$timelineBuilder.Append("<p>Observation window: $($tl.ObservationWindow) min | Threshold: $($tl.Threshold) attempts</p>")
            [void]$timelineBuilder.Append("<p><strong>Observed pre-lockout bad-password events: $($tl.CausalEventCount)</strong> | Consequences: $($tl.ConsequenceCount) total</p>")
            if ($tl.ReclassifiedConsequenceCount -gt 0 -or $tl.PostLockoutConsequenceCount -gt 0) {
                [void]$timelineBuilder.Append("<p>Within-window reclassified consequences: $($tl.ReclassifiedConsequenceCount) | True post-lockout consequences: $($tl.PostLockoutConsequenceCount)</p>")
            }
            if ($tl.CausalEventCount -gt 0) {
                [void]$timelineBuilder.Append("<p><em>These rows show the full in-window bad-password set before the 4740 lockout record. They are not reduced to a minimal threshold-crossing subset.</em></p>")
                if ($showObservedThresholdNote) {
                    [void]$timelineBuilder.Append("<p><em>Observed counts can exceed the $($tl.Threshold)-attempt policy when multiple bad-password events are logged before the 4740 lockout record is written or when the same auth activity is represented by more than one failure event.</em></p>")
                }
                [void]$timelineBuilder.Append((ConvertTo-LockoutTimelineHtmlTable $tl.CausalEvents))
            } elseif ($callerStr -ne 'unknown') {
                [void]$timelineBuilder.Append("<div class='hint-box'>CallerComputer '$callerStr' identified in the 4740 event, but no corresponding 4625/4771/4776 events found on this DC.</div>")
            }
            if ($netlogonEntry) {
                $netlogonDisplayRecords = @(Get-NetlogonDisplayRecords -MatchedRecords $netlogonEntry.MatchedRecords)
                $netlogonPatternSummary = Get-NetlogonPatternSummary `
                    -MatchedRecords $netlogonEntry.MatchedRecords `
                    -LockoutTime $tl.LockoutTime `
                    -EvidenceHostOverlap $(if ($netlogonEntry.PSObject.Properties['EvidenceHostOverlap']) { @($netlogonEntry.EvidenceHostOverlap) } else { @() }) `
                    -UniqueSources $(if ($netlogonEntry.PSObject.Properties['UniqueSources']) { @($netlogonEntry.UniqueSources) } else { @() }) `
                    -UniqueViaHosts $(if ($netlogonEntry.PSObject.Properties['UniqueViaHosts']) { @($netlogonEntry.UniqueViaHosts) } else { @() })
                $readableLogsText = if ($netlogonEntry.ReadableLogs.Count -gt 0) {
                    @($netlogonEntry.ReadableLogs | ForEach-Object { Split-Path -Leaf $_ }) -join ', '
                } else {
                    '(none)'
                }
                $uniqueSourcesText = if ($netlogonEntry.UniqueSources.Count -gt 0) { $netlogonEntry.UniqueSources -join ', ' } else { '(none)' }
                $uniqueViaText = if ($netlogonEntry.UniqueViaHosts.Count -gt 0) { $netlogonEntry.UniqueViaHosts -join ', ' } else { '(none)' }
                $overlapText = if ($netlogonEntry.EvidenceHostOverlap.Count -gt 0) { $netlogonEntry.EvidenceHostOverlap -join ', ' } else { '(none)' }
                $badPasswordDeltaText = if ($null -ne $netlogonPatternSummary.SecondsFromLastBadPasswordReturnToLockout) {
                    "$($netlogonPatternSummary.SecondsFromLastBadPasswordReturnToLockout) second(s) before 4740"
                } else {
                    'delta unavailable'
                }
                $badPasswordSpanText = if ($null -ne $netlogonPatternSummary.FirstBadPasswordReturnTime -and $null -ne $netlogonPatternSummary.LastBadPasswordReturnTime) {
                    "$((Convert-TzTime $netlogonPatternSummary.FirstBadPasswordReturnTime).ToString('yyyy-MM-dd HH:mm:ss')) $TimezoneAbbreviation -> $((Convert-TzTime $netlogonPatternSummary.LastBadPasswordReturnTime).ToString('yyyy-MM-dd HH:mm:ss')) $TimezoneAbbreviation"
                } else {
                    '(none)'
                }
                $badPasswordViaText = switch ($netlogonPatternSummary.BadPasswordViaMode) {
                    'CONSISTENT_VIA_HOST' { "Via=$($netlogonPatternSummary.BadPasswordViaHosts -join ', ') on all bad-password returns" }
                    'MULTIPLE_VIA_HOSTS' { "multiple Via hosts across all bad-password returns ($($netlogonPatternSummary.BadPasswordViaHosts -join ', '))" }
                    'MIXED_DIRECT_AND_VIA' { 'mixed direct and Via-host bad-password returns' }
                    'DIRECT_ONLY' { 'direct-source bad-password returns only (no Via host)' }
                    default { '(none)' }
                }
                [void]$timelineBuilder.Append("<h4>Netlogon Host/Time Corroboration</h4>")
                [void]$timelineBuilder.Append("<p><strong>DC:</strong> $([System.Web.HttpUtility]::HtmlEncode([string]$netlogonEntry.DomainController)) | <strong>Verdict:</strong> $([System.Web.HttpUtility]::HtmlEncode([string]$netlogonEntry.Verdict)) | <strong>Host correlation:</strong> $([System.Web.HttpUtility]::HtmlEncode([string]$netlogonPatternSummary.HostCorrelationStrength)) | <strong>Readable logs:</strong> $([System.Web.HttpUtility]::HtmlEncode($readableLogsText))</p>")
                [void]$timelineBuilder.Append("<p><strong>Netlogon source(s):</strong> $([System.Web.HttpUtility]::HtmlEncode($uniqueSourcesText)) | <strong>Via host(s):</strong> $([System.Web.HttpUtility]::HtmlEncode($uniqueViaText)) | <strong>Overlap with lockout evidence:</strong> $([System.Web.HttpUtility]::HtmlEncode($overlapText))</p>")
                [void]$timelineBuilder.Append("<p><strong>Return summary:</strong> bad-password=$($netlogonPatternSummary.BadPasswordReturnCount), success=$($netlogonPatternSummary.SuccessReturnCount), locked-out=$($netlogonPatternSummary.LockedOutReturnCount), other-nonzero=$($netlogonPatternSummary.OtherFailureReturnCount), entered-suppressed=$($netlogonPatternSummary.EnteredRecordCount)</p>")
                if ($netlogonPatternSummary.BadPasswordReturnCount -gt 0) {
                    [void]$timelineBuilder.Append("<p><strong>Bad-password return span:</strong> $([System.Web.HttpUtility]::HtmlEncode($badPasswordSpanText)) | <strong>Last bad-password return:</strong> $([System.Web.HttpUtility]::HtmlEncode($badPasswordDeltaText))</p>")
                    [void]$timelineBuilder.Append("<p><strong>Bad-password return path:</strong> $([System.Web.HttpUtility]::HtmlEncode($badPasswordViaText))</p>")
                }
                if ($netlogonPatternSummary.SuccessReturnCount -gt 0) {
                    $successContext = if ($netlogonPatternSummary.SuccessBetweenBadPasswords) {
                        "including between bad-password returns"
                    } else {
                        "within the same observation window"
                    }
                    [void]$timelineBuilder.Append("<p><em>In-window Netlogon success returns are also present ($($netlogonPatternSummary.SuccessReturnCount) total), $([System.Web.HttpUtility]::HtmlEncode($successContext)); this section corroborates host/time activity but does not model the lockout counter. Success rows are summarized here and omitted from the default row list below.</em></p>")
                }
                [void]$timelineBuilder.Append("<p><em>$([System.Web.HttpUtility]::HtmlEncode([string]$netlogonEntry.Interpretation))</em></p>")
                if ($netlogonDisplayRecords.Count -gt 0) {
                    [void]$timelineBuilder.Append((ConvertTo-NetlogonEvidenceHtmlTable $netlogonEntry.MatchedRecords))
                } elseif ($netlogonPatternSummary.SuccessReturnCount -gt 0) {
                    [void]$timelineBuilder.Append("<p><em>Matched Netlogon rows were success-only; default operator output summarizes success returns above and shows only non-success returns below.</em></p>")
                } elseif ($netlogonEntry.MatchedRecords.Count -gt 0) {
                    [void]$timelineBuilder.Append("<p><em>Matched Netlogon rows were Entered-only; default operator output shows Returns rows only.</em></p>")
                } else {
                    [void]$timelineBuilder.Append("<p><em>No matched Netlogon SamLogon lines were found inside the requested time band.</em></p>")
                }
                if ($netlogonEntry.ReadErrors.Count -gt 0) {
                    foreach ($readError in @($netlogonEntry.ReadErrors)) {
                        [void]$timelineBuilder.Append("<div class='hint-box'><strong>Netlogon read note:</strong> $([System.Web.HttpUtility]::HtmlEncode([string]$readError))</div>")
                    }
                }
            }
            if ($tl.ReclassifiedConsequenceCount -gt 0) {
                [void]$timelineBuilder.Append("<h4>Reclassified Within-Window Consequences</h4>")
                [void]$timelineBuilder.Append("<p>These events occurred inside the observation window, but their status indicates the account was already locked or otherwise revoked.</p>")
                [void]$timelineBuilder.Append((ConvertTo-LockoutTimelineHtmlTable $tl.ReclassifiedConsequenceEvents))
            }
            if ($tl.PostLockoutConsequenceCount -gt 0) {
                [void]$timelineBuilder.Append("<h4>Post-Lockout Consequences</h4>")
                [void]$timelineBuilder.Append("<p>These events occurred after the lockout timestamp and reflect fallout from the already-locked account.</p>")
                [void]$timelineBuilder.Append((ConvertTo-LockoutTimelineHtmlTable $tl.PostLockoutConsequenceEvents))
            }
        }
        $timelineBuilder.ToString()
    } else {
        "<p><em>No lockout events found for timeline analysis.</em></p>"
    }

    return @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Account Lockout Report -- $(& $getMemberValue $InvocationContext 'AccountName') -- $((Convert-TzTime $GeneratedAt).ToString('yyyy-MM-dd HH:mm')) $TimezoneAbbreviation</title>
$css
</head>
<body>
<h1>Account Lockout Investigation Report</h1>
<div class="meta">
    Account: <strong>$(& $getMemberValue $InvocationContext 'AccountName')</strong> &nbsp;|&nbsp;
    Generated: $((Convert-TzTime $GeneratedAt).ToString('yyyy-MM-dd HH:mm:ss')) $TimezoneAbbreviation &nbsp;|&nbsp;
    Search window: $searchWindowText &nbsp;|&nbsp;
    DC scope: $(if (& $getMemberValue $InvocationContext 'SearchAllDCs') { 'All DCs' } else { 'PDC Emulator only' })
</div>

<div class="summary">
    <span>Lockout events (4740): <strong>$(@(& $getCollection $Findings 'LockoutEvents').Count)</strong></span>
    <span>NTLM failures (4776): <strong>$(@(& $getCollection $Findings 'NTLMFailures').Count)</strong></span>
    <span>Kerberos failures (4771): <strong>$(@(& $getCollection $Findings 'KerberosFailures').Count)</strong></span>
    <span>Source machines: <strong>$($resolvedSources.Count)</strong></span>
    <span>Source failed logons: <strong>$(@(& $getCollection $Findings 'SourceFailedLogons').Count)</strong></span>
    <span>Explicit credentials: <strong>$(@(& $getCollection $Findings 'ExplicitCredLogons').Count)</strong></span>
    <span>Scheduled tasks: <strong>$(@(& $getCollection $Findings 'ScheduledTasks').Count)</strong></span>
    <span>Services: <strong>$(@(& $getCollection $Findings 'Services').Count)</strong></span>
    <span>Cached credentials: <strong>$(@(& $getCollection $Findings 'CredentialEntries').Count)</strong></span>
</div>

$(if ($remediationMode -in @('Plan', 'Apply')) {
"<div class=""meta"">Remediation mode: <strong>$([System.Web.HttpUtility]::HtmlEncode((Get-Culture).TextInfo.ToTitleCase($remediationMode.ToLowerInvariant())))</strong> $(if ($remediationMode -eq 'Plan') { '(no changes applied)' } else { '(selected changes attempted)' }) &nbsp;|&nbsp; Selected actions: $([System.Web.HttpUtility]::HtmlEncode($remediationActionsText)) &nbsp;|&nbsp; Selected targets: $([System.Web.HttpUtility]::HtmlEncode($remediationTargetsText))</div>"
})

<h2>Root-Cause Hints</h2>
$hintsHtml

<h2>Data Gaps</h2>
$(if ($dataGaps.Count -gt 0) {
    ConvertTo-HtmlTable @($dataGaps | Sort-Object -Property Source, Phase, Operation, Status)
} else {
    "<p><em>No material data gaps identified.</em></p>"
})

<h2>1. Account Status Across Domain Controllers</h2>
$(ConvertTo-HtmlTable (& $getCollection $Findings 'AccountStatus'))

<h2>2. Lockout Events (Event ID 4740)</h2>
$(ConvertTo-HtmlTable (& $getCollection $Findings 'LockoutEvents'))

<h2>2b. Lockout Timeline Analysis</h2>
$timelineHtml

<h2>3a. NTLM Credential Validation Failures (Event ID 4776)</h2>
$(ConvertTo-HtmlTable (& $getCollection $Findings 'NTLMFailures'))

<h2>3b. Kerberos Pre-Authentication Failures (Event ID 4771)</h2>
$(ConvertTo-HtmlTable (& $getCollection $Findings 'KerberosFailures'))

<h2>3c. Failed Logon Events on DCs (Event ID 4625)</h2>
$(ConvertTo-HtmlTable (& $getCollection $Findings 'DCFailedLogons'))

<h2>4a. Failed Logons on Source Machines (Event ID 4625)</h2>
$(ConvertTo-HtmlTable (& $getCollection $Findings 'SourceFailedLogons'))

<h2>4b. Explicit Credential Logons on Source Machines (Event ID 4648)</h2>
$(ConvertTo-HtmlTable (& $getCollection $Findings 'ExplicitCredLogons'))

$(if (& $getMemberValue $InvocationContext 'IncludeSuccessEvents') {
"<h2>4c. Successful Logons on Source Machines (Event ID 4624)</h2>"
ConvertTo-HtmlTable (& $getCollection $Findings 'SourceSuccessLogons')
})

<h2>5a. Scheduled Tasks Running as $(& $getMemberValue $InvocationContext 'AccountName')</h2>
$(ConvertTo-HtmlTable (& $getCollection $Findings 'ScheduledTasks'))

<h2>5b. Services Running as $(& $getMemberValue $InvocationContext 'AccountName')</h2>
$(ConvertTo-HtmlTable (& $getCollection $Findings 'Services'))

<h2>5c. IIS Application Pools Running as $(& $getMemberValue $InvocationContext 'AccountName')</h2>
$(ConvertTo-HtmlTable (& $getCollection $Findings 'IISAppPools'))

<h2>5d. Cached Credentials in Credential Manager</h2>
$(ConvertTo-HtmlTable (& $getCollection $Findings 'CredentialEntries'))

<h2>6. Audit Policy Status on PDC Emulator</h2>
$(ConvertTo-HtmlTable (& $getCollection $Findings 'AuditPolicyStatus'))

$(if (& $getMemberValue $InvocationContext 'Diagnostic') {
"<h2>6b. Relevant Event Coverage by Host/Event Type</h2>"
ConvertTo-HtmlTable (& $getCollection $Findings 'EventCoverageStatus')
})

$(if ((& $getMemberValue $InvocationContext 'Diagnostic') -or $remediationMode -in @('Plan', 'Apply')) {
"<h2>6c. Audit/GPO Coverage on Relevant DCs and Sources</h2>"
ConvertTo-HtmlTable (& $getCollection $Findings 'HostAuditCoverageStatus')
})

$(if ($remediationMode -in @('Plan', 'Apply')) {
"<h2>6d. Remediation Plan</h2>"
"<p><em>$(if ($remediationMode -eq 'Plan') { 'Plan only. No changes were applied.' } else { 'Plan rows below were evaluated for execution during this apply-mode run.' })</em></p>"
if ($remediationPlanRows.Count -gt 0) {
    ConvertTo-HtmlTable @($remediationPlanRows)
} else {
    "<p><em>No remediation plan rows were generated.</em></p>"
}
})

$(if ($remediationMode -eq 'Apply') {
"<h2>6e. Remediation Results</h2>"
"<p><em>Apply mode attempted the actions below. Re-run the investigation after fresh authentication activity to validate evidence changes end-to-end.</em></p>"
if ($remediationResultRows.Count -gt 0) {
    ConvertTo-HtmlTable @($remediationResultRows)
} else {
    "<p><em>No remediation result rows were recorded.</em></p>"
}
})

<hr/>
<p class="meta">Report generated by Invoke-LockoutInvestigation.ps1 v$ScriptVersion</p>
</body>
</html>
"@
}

function Get-ReplaySafeRenderData {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object]$Snapshot,

        [Parameter(Mandatory)]
        [object]$AnalysisOutput,

        [timespan]$Elapsed = [timespan]::Zero,

        [string]$HtmlReportPath,

        [switch]$GenerateHtmlContent
    )

    $getMemberValue = {
        param(
            [object]$InputObject,
            [string]$Name
        )

        if ($null -eq $InputObject) { return $null }

        if ($InputObject -is [System.Collections.IDictionary]) {
            if ($InputObject.Contains($Name)) {
                return $InputObject[$Name]
            }
            return $null
        }

        $property = $InputObject.PSObject.Properties[$Name]
        if ($property) {
            return $property.Value
        }

        return $null
    }

    $getCollection = {
        param(
            [object]$InputObject,
            [string]$Name
        )

        $value = & $getMemberValue $InputObject $Name
        if ($null -eq $value) { return @() }
        return @($value)
    }

    $findings = & $getMemberValue $AnalysisOutput 'Findings'
    if ($null -eq $findings) {
        throw 'AnalysisOutput is missing Findings.'
    }

    $invocationContext = & $getMemberValue $Snapshot 'InvocationContext'
    $accountContext = & $getMemberValue $Snapshot 'AccountContext'
    $domainContext = & $getMemberValue $Snapshot 'DomainContext'
    $generatedAt = & $getMemberValue $Snapshot 'CapturedAt'
    $timezoneAbbreviation = [string](& $getMemberValue $Snapshot 'TimezoneAbbreviation')
    $scriptVersion = [string](& $getMemberValue $Snapshot 'ScriptVersion')
    $sourceMode = [string](& $getMemberValue $Snapshot 'SourceMode')
    [string[]]$resolvedSources = @(& $getCollection $domainContext 'ResolvedSources')

    $confidence = & $getMemberValue $AnalysisOutput 'Confidence'
    $diagnosticRecommendationData = & $getMemberValue $AnalysisOutput 'DiagnosticRecommendationData'
    $remediationPlanData = & $getMemberValue $AnalysisOutput 'RemediationPlanData'

    if ($null -eq $confidence) {
        throw 'AnalysisOutput is missing Confidence.'
    }
    if ($null -eq $diagnosticRecommendationData) {
        throw 'AnalysisOutput is missing DiagnosticRecommendationData.'
    }
    if ($null -eq $remediationPlanData) {
        $remediationPlanData = Get-RemediationPlanData `
            -InvocationContext $invocationContext `
            -Findings $findings `
            -DomainControllers @(& $getCollection $domainContext 'DomainControllersQueried') `
            -ResolvedSources $resolvedSources
    }

    $diagnosticDisplayData = Get-ReplaySafeDiagnosticDisplayData `
        -Findings $findings `
        -Confidence $confidence `
        -DiagnosticRecommendationData $diagnosticRecommendationData

    $diag2DisplayData = Get-DiagnosticRawDumpDisplayData `
        -Findings $findings `
        -TimezoneAbbreviation $timezoneAbbreviation

    $finalSummaryData = Get-LockoutFinalSummaryData `
        -InvocationContext $invocationContext `
        -AccountContext $accountContext `
        -Findings $findings `
        -ResolvedSources $resolvedSources `
        -Elapsed $Elapsed `
        -HtmlReportPath $HtmlReportPath

    $htmlContent = $null
    if ($GenerateHtmlContent) {
        $htmlContent = Get-LockoutHtmlReportContent `
            -InvocationContext $invocationContext `
            -Findings $findings `
            -GeneratedAt $generatedAt `
            -ResolvedSources $resolvedSources `
            -TimezoneAbbreviation $timezoneAbbreviation `
            -ScriptVersion $scriptVersion
    }

    return [PSCustomObject]@{
        Findings                     = $findings
        InvocationContext            = $invocationContext
        AccountContext               = $accountContext
        DomainContext                = $domainContext
        GeneratedAt                  = $generatedAt
        TimezoneAbbreviation         = $timezoneAbbreviation
        ScriptVersion                = $scriptVersion
        SourceMode                   = $sourceMode
        ResolvedSources              = @($resolvedSources)
        ReplayCapabilities           = & $getMemberValue $AnalysisOutput 'ReplayCapabilities'
        LiveOnlyDiagnosticNotices    = @(& $getCollection $AnalysisOutput 'LiveOnlyDiagnosticNotices')
        CorrelatedExplicitCredLogons = @(& $getCollection $AnalysisOutput 'CorrelatedExplicitCredLogons')
        Confidence                   = $confidence
        DiagnosticRecommendationData = $diagnosticRecommendationData
        RemediationPlanData          = $remediationPlanData
        DiagnosticDisplayData        = $diagnosticDisplayData
        Diag2DisplayData             = $diag2DisplayData
        FinalSummaryData             = $finalSummaryData
        HtmlContent                  = $htmlContent
    }
}

function Get-RelevantEventCoverageRows {
    <#
    .SYNOPSIS
        Retrieves oldest-retained event visibility for the relevant Event IDs on
        a specific host, using the same transport path as the main investigation.
    #>
    param(
        [Parameter(Mandatory)]
        [string]$Role,

        [Parameter(Mandatory)]
        [string]$ComputerName,

        [Parameter(Mandatory)]
        [int[]]$EventIds,

        [PSCredential]$RemoteCredential,

        [string]$Transport = 'RPC',

        [switch]$UseWinRmXml,

        [string]$UnavailableReason
    )

    $rows = [System.Collections.Generic.List[object]]::new()
    foreach ($eventId in @($EventIds | Sort-Object -Unique)) {
        $eventName = switch ($eventId) {
            4740 { 'Account Lockout' }
            4776 { 'Credential Validation Failure' }
            4771 { 'Kerberos Pre-Authentication Failure' }
            4625 { 'Failed Logon' }
            4648 { 'Explicit Credential Logon' }
            4624 { 'Successful Logon' }
            4688 { 'Process Creation' }
            default { "Event ID $eventId" }
        }

        $row = [ordered]@{
            Role            = $Role
            ComputerName    = $ComputerName
            EventId         = $eventId
            EventName       = $eventName
            Transport       = $Transport
            OldestAvailable = 'Unknown'
            CoverageHours   = $null
            Status          = 'UNKNOWN'
            Note            = ''
        }

        if ($UnavailableReason) {
            $row.Status = 'UNAVAILABLE'
            $row.Note = $UnavailableReason
            [void]$rows.Add([PSCustomObject]$row)
            continue
        }

        try {
            $oldestEvent = @(Get-RemoteWinEvent -ComputerName $ComputerName `
                -RemoteCredential $RemoteCredential `
                -MaxEvents 1 `
                -Oldest `
                -UseWinRmXml:$UseWinRmXml `
                -ThrowOnFailure `
                -FilterHashtable @{
                    LogName = 'Security'
                    Id      = $eventId
                } `
                -QueryDescription "oldest retained EventId=$eventId")

            if ($oldestEvent.Count -eq 0 -or -not $oldestEvent[0].TimeCreated) {
                $row.OldestAvailable = 'None retained'
                $row.Status = 'NO_EVENTS'
                $row.Note = 'No retained events of this type were found. Auditing may be disabled, recently enabled, or this event type has not occurred on the host.'
                [void]$rows.Add([PSCustomObject]$row)
                continue
            }

            $oldestTime = $oldestEvent[0].TimeCreated
            $coverageHours = [math]::Round(($ScriptStart - $oldestTime).TotalHours, 1)
            if ($coverageHours -lt 0) { $coverageHours = 0 }

            $row.OldestAvailable = "$((Convert-TzTime $oldestTime).ToString('yyyy-MM-dd HH:mm:ss')) $Script:TzAbbrev"
            $row.CoverageHours = $coverageHours

            if ($oldestTime -gt $SearchStart) {
                $gapHours = [math]::Round(($oldestTime - $SearchStart).TotalHours, 1)
                $row.Status = 'WINDOW_TRUNCATED'
                $row.Note = "Oldest retained event is $gapHours hour(s) newer than the search window start; earlier evidence for this event type may be missing."
            } else {
                $row.Status = 'OK'
                $row.Note = 'Oldest retained event covers the requested search window.'
            }
        } catch {
            $row.Status = 'QUERY_FAILED'
            $row.Note = $_.Exception.Message
        }

        [void]$rows.Add([PSCustomObject]$row)
    }

    return @($rows)
}

function Get-HostAuditCoverageRows {
    <#
    .SYNOPSIS
        Retrieves best-effort audit-policy and command-line-GPO coverage for a
        relevant DC or source host using local execution or WinRM.
    #>
    param(
        [Parameter(Mandatory)]
        [string]$Role,

        [Parameter(Mandatory)]
        [string]$ComputerName,

        [PSCredential]$RemoteCredential,

        [string]$TransportHint = 'WinRM'
    )

    $isLocalTarget = Test-IsLocalComputer $ComputerName
    $queryTarget = if ($isLocalTarget) { $env:COMPUTERNAME } else { $ComputerName }
    $transport = if ($isLocalTarget) { 'Local' } elseif ($TransportHint) { $TransportHint } else { 'WinRM' }

    $coverageScript = {
        param($roleParam)

        $rows = [System.Collections.Generic.List[object]]::new()
        $policyDefinitions = switch ($roleParam) {
            'DC' {
                @(
                    @{ CheckName = 'Credential Validation'; Required = 'Success and Failure' },
                    @{ CheckName = 'Kerberos Authentication Service'; Required = 'Success and Failure' },
                    @{ CheckName = 'User Account Management'; Required = 'Success and Failure' },
                    @{ CheckName = 'Logon'; Required = 'Success and Failure' },
                    @{ CheckName = 'Account Lockout'; Required = 'Success and Failure' },
                    @{ CheckName = 'Process Creation'; Required = 'Success' }
                )
                break
            }
            default {
                @(
                    @{ CheckName = 'Logon'; Required = 'Success and Failure' },
                    @{ CheckName = 'Process Creation'; Required = 'Success' }
                )
                break
            }
        }

        foreach ($pol in $policyDefinitions) {
            $setting = 'Unknown'
            try {
                $raw = auditpol /get /subcategory:"$($pol.CheckName)" /r 2>&1
                $csvLine = $raw | Where-Object { $_ -is [string] -and $_ -match ',' -and $_ -notmatch '^Machine Name' }
                if ($csvLine) {
                    $firstLine = if ($csvLine -is [array]) { $csvLine[0] } else { $csvLine }
                    $parts = $firstLine -split ','
                    foreach ($part in $parts) {
                        $trimmed = $part.Trim()
                        if ($trimmed -match 'Success|Failure|No Auditing') {
                            $setting = $trimmed
                            break
                        }
                    }
                }

                if ($setting -eq 'Unknown') {
                    $rawText = auditpol /get /subcategory:"$($pol.CheckName)" 2>&1
                    foreach ($line in $rawText) {
                        if ($line -is [string] -and $line -match [regex]::Escape($pol.CheckName)) {
                            if ($line -match '(Success and Failure|Success|Failure|No Auditing)\s*$') {
                                $setting = $Matches[1].Trim()
                            }
                        }
                    }
                }
            } catch {
                $setting = "Error: $($_.Exception.Message)"
            }

            $status = 'MISCONFIGURED'
            $note = ''
            if ($setting -like 'Error:*' -or $setting -eq 'Unknown') {
                $status = 'QUERY_FAILED'
                $note = 'Could not parse or retrieve the current auditpol setting.'
            } else {
                $ok = ($setting -match 'Success' -and ($setting -match 'Failure' -or $pol.Required -eq 'Success'))
                if ($ok) {
                    $status = 'OK'
                }
            }

            [void]$rows.Add([PSCustomObject]@{
                CheckType      = 'AuditPolicy'
                CheckName      = $pol.CheckName
                CurrentSetting = $setting
                Required       = $pol.Required
                Status         = $status
                Note           = $note
            })
        }

        $cmdLineValue = $null
        $cmdLinePath = $null
        foreach ($regPath in @(
                'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit',
                'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System\Audit')) {
            try {
                $regItem = Get-ItemProperty -Path $regPath -ErrorAction Stop
                if ($regItem.PSObject.Properties['ProcessCreationIncludeCmdLine_Enabled']) {
                    $cmdLineValue = [int]$regItem.ProcessCreationIncludeCmdLine_Enabled
                    $cmdLinePath = $regPath
                    break
                }
            } catch {}
        }

        $cmdLineCurrent = if ($cmdLineValue -eq 1) {
            'Enabled'
        } elseif ($null -eq $cmdLineValue) {
            'Not configured / missing'
        } else {
            "Disabled ($cmdLineValue)"
        }
        $cmdLineStatus = if ($cmdLineValue -eq 1) { 'OK' } else { 'MISCONFIGURED' }
        $cmdLineNote = if ($cmdLinePath) {
            "Read from $cmdLinePath"
        } else {
            'Registry value absent; command-line capture is not explicitly enabled on this host.'
        }

        [void]$rows.Add([PSCustomObject]@{
            CheckType      = 'Registry'
            CheckName      = 'Include command line in process creation events'
            CurrentSetting = $cmdLineCurrent
            Required       = 'Enabled'
            Status         = $cmdLineStatus
            Note           = $cmdLineNote
        })

        return @($rows)
    }

    try {
        if ($isLocalTarget) {
            $rawRows = @(& $coverageScript $Role)
        } else {
            $invokeParams = @{
                ComputerName = $queryTarget
                ScriptBlock  = $coverageScript
                ArgumentList = @($Role)
                ErrorAction  = 'Stop'
            }
            if ($RemoteCredential) {
                $invokeParams['Credential'] = $RemoteCredential
            }
            $rawRows = @(Invoke-Command @invokeParams)
            Set-SourceAccessCapabilityState -SourceName $ComputerName -Capability 'InvokeCommand' -Usable $true
        }
    } catch {
        if (-not $isLocalTarget -and (Test-IsTransportBlockingErrorMessage $_.Exception.Message)) {
            Set-SourceAccessCapabilityState -SourceName $ComputerName -Capability 'InvokeCommand' -Usable $false -FailureReason $_.Exception.Message
        }
        return @([PSCustomObject]@{
            Role           = $Role
            ComputerName   = $ComputerName
            Transport      = $transport
            CheckType      = 'HostAccess'
            CheckName      = 'Policy coverage query'
            CurrentSetting = 'Unavailable'
            Required       = 'n/a'
            Status         = 'UNAVAILABLE'
            Note           = $_.Exception.Message
        })
    }

    return @($rawRows | ForEach-Object {
        [PSCustomObject]@{
            Role           = $Role
            ComputerName   = $ComputerName
            Transport      = $transport
            CheckType      = $_.CheckType
            CheckName      = $_.CheckName
            CurrentSetting = $_.CurrentSetting
            Required       = $_.Required
            Status         = $_.Status
            Note           = $_.Note
        }
    })
}

function Add-DataGap {
    <#
    .SYNOPSIS
        Adds a normalized blind-spot entry to the shared DataGaps ledger,
        suppressing exact duplicates.
    #>
    param(
        [string]$Source,
        [string]$Phase,
        [string]$Operation,
        [string]$Status,
        [string]$Reason,
        [string]$Impact
    )

    if (-not $Script:Findings -or -not $Script:Findings.Contains('DataGaps')) { return }

    if ([string]::IsNullOrWhiteSpace($Source)) { $Source = '(general)' }
    if ([string]::IsNullOrWhiteSpace($Phase)) { $Phase = 'Unknown' }
    if ([string]::IsNullOrWhiteSpace($Operation)) { $Operation = 'Unknown' }
    if ([string]::IsNullOrWhiteSpace($Status)) { $Status = 'UNKNOWN' }
    if ([string]::IsNullOrWhiteSpace($Reason)) { $Reason = 'Blind spot detected.' }
    if ([string]::IsNullOrWhiteSpace($Impact)) { $Impact = 'Investigation completeness is reduced.' }

    foreach ($existing in @($Script:Findings.DataGaps)) {
        if ($existing.Source -eq $Source -and
            $existing.Phase -eq $Phase -and
            $existing.Operation -eq $Operation -and
            $existing.Status -eq $Status -and
            $existing.Reason -eq $Reason -and
            $existing.Impact -eq $Impact) {
            return
        }
    }

    [void]$Script:Findings.DataGaps.Add([PSCustomObject]@{
        Source    = $Source
        Phase     = $Phase
        Operation = $Operation
        Status    = $Status
        Reason    = $Reason
        Impact    = $Impact
    })
}

function Get-DataGapImpactForEventCoverageRow {
    param([object]$CoverageRow)

    $eventLabel = if ($CoverageRow.PSObject.Properties['EventName'] -and $CoverageRow.EventName) {
        "$($CoverageRow.EventId) $($CoverageRow.EventName)"
    } else {
        "Event $($CoverageRow.EventId)"
    }

    switch ($CoverageRow.Status) {
        'WINDOW_TRUNCATED' {
            return "Historical $eventLabel evidence before $($CoverageRow.OldestAvailable) may be missing on this host."
        }
        'NO_EVENTS' {
            return "No retained $eventLabel entries are available on this host, so this evidence type cannot currently contribute to attribution."
        }
        default {
            return "Coverage for $eventLabel could not be confirmed on this host."
        }
    }
}

function Get-DataGapImpactForAuditCoverageRow {
    param([object]$CoverageRow)

    if ($CoverageRow.Status -in @('UNAVAILABLE', 'QUERY_FAILED')) {
        return 'Policy-state visibility is incomplete for this host, so audit prerequisites cannot be confirmed.'
    }

    switch ($CoverageRow.CheckName) {
        'Account Lockout' {
            return 'Lockout-event completeness and CallerComputer reliability may be reduced on this DC.'
        }
        'Credential Validation' {
            return 'DC-side 4776 coverage may be incomplete until this audit setting is corrected.'
        }
        'Kerberos Authentication Service' {
            return 'DC-side 4771 coverage may be incomplete until this audit setting is corrected.'
        }
        'User Account Management' {
            return 'Account-management audit context may be incomplete on this DC.'
        }
        'Logon' {
            if ($CoverageRow.Role -eq 'Source') {
                return 'Source-side 4625/4624 visibility may be incomplete on this host.'
            }
            return 'DC-side 4625 visibility may be incomplete on this host.'
        }
        'Process Creation' {
            return '4688 parent-process and command-line evidence may remain incomplete on this host.'
        }
        'Include command line in process creation events' {
            return '4688 command-line detail will stay blank on this host until the policy is enabled.'
        }
        default {
            return 'Relevant audit prerequisites are not fully satisfied on this host.'
        }
    }
}

function Sync-DataGapsFromCurrentState {
    <#
    .SYNOPSIS
        Rebuilds the shared DataGaps ledger from existing evidence, coverage,
        and policy-state structures without issuing any new remote probes.
    #>
    $Script:Findings.DataGaps.Clear()

    $sourceEvidenceEntries = @($Script:SourceEvidence.Values |
        Sort-Object -Property @{ Expression = { $_.Primary4740Hits }; Descending = $true }, SourceName)
    foreach ($entry in $sourceEvidenceEntries) {
        if (-not $entry) { continue }

        if (-not $entry.Reachable) {
            Add-DataGap -Source $entry.SourceName `
                -Phase 'Phase 4/5' `
                -Operation 'Source access' `
                -Status 'UNAVAILABLE' `
                -Reason 'Host was unreachable or blocked over the required remoting paths.' `
                -Impact 'No source-side event logs or component-enumeration evidence could be collected from this host.'
            continue
        }

        if (-not $entry.Phase4QuerySucceeded) {
            $phase4Reason = if ($entry.WinRmAvailable -and -not $entry.RpcAvailable) {
                'RPC is unavailable and no validated WinRM event-log session succeeded for this source.'
            } elseif (-not $entry.WinRmAvailable -and -not $entry.RpcAvailable) {
                'Neither RPC nor WinRM was available for source event-log collection.'
            } elseif (-not $entry.RpcAvailable) {
                'RPC was unavailable for source event-log collection.'
            } else {
                'Source event-log collection did not complete.'
            }

            Add-DataGap -Source $entry.SourceName `
                -Phase 'Phase 4' `
                -Operation 'Source event-log collection' `
                -Status 'UNAVAILABLE' `
                -Reason $phase4Reason `
                -Impact 'Source-side 4625 / 4648 / 4624 evidence is incomplete for this host.'
        }

        if (-not $entry.Phase5QuerySucceeded) {
            $phase5Reason = if (Test-IsLocalComputer $entry.SourceName) {
                'Local Phase 5 component-enumeration queries did not complete.'
            } elseif ($entry.WinRmAvailable) {
                'Phase 5 remoting queries did not complete despite host reachability.'
            } else {
                'WinRM was unavailable or unusable for richer task / IIS / credential-store enumeration.'
            }

            Add-DataGap -Source $entry.SourceName `
                -Phase 'Phase 5' `
                -Operation 'Component enumeration' `
                -Status 'UNAVAILABLE' `
                -Reason $phase5Reason `
                -Impact 'Task / service / IIS / Credential Manager evidence is incomplete for this host.'
        }
    }

    $hostAuditCoverageRows = @($Script:Findings.HostAuditCoverageStatus)
    if ($hostAuditCoverageRows.Count -gt 0) {
        foreach ($coverageRow in @($hostAuditCoverageRows | Where-Object { $_.Status -ne 'OK' })) {
            $reason = if ($coverageRow.Note) {
                $coverageRow.Note
            } else {
                "Current: $($coverageRow.CurrentSetting) | Required: $($coverageRow.Required)"
            }

            Add-DataGap -Source $coverageRow.ComputerName `
                -Phase 'Phase 7' `
                -Operation $coverageRow.CheckName `
                -Status $coverageRow.Status `
                -Reason $reason `
                -Impact (Get-DataGapImpactForAuditCoverageRow -CoverageRow $coverageRow)
        }
    } else {
        foreach ($auditRow in @($Script:Findings.AuditPolicyStatus | Where-Object { $_.Status -ne 'OK' })) {
            $reason = if ($auditRow.PSObject.Properties['Note'] -and $auditRow.Note) {
                $auditRow.Note
            } else {
                "Current: $($auditRow.CurrentSetting) | Required: $($auditRow.Required)"
            }

            Add-DataGap -Source $auditRow.DomainController `
                -Phase 'Phase 7' `
                -Operation $auditRow.Subcategory `
                -Status $auditRow.Status `
                -Reason $reason `
                -Impact (Get-DataGapImpactForAuditCoverageRow -CoverageRow ([PSCustomObject]@{
                    Role      = 'DC'
                    CheckName = $auditRow.Subcategory
                    Status    = $auditRow.Status
                }))
        }
    }

    foreach ($coverageRow in @($Script:Findings.EventCoverageStatus |
            Where-Object { $_.Status -in @('WINDOW_TRUNCATED', 'NO_EVENTS', 'UNAVAILABLE', 'QUERY_FAILED') })) {
        $reason = if ($coverageRow.Note) {
            $coverageRow.Note
        } else {
            "Coverage status: $($coverageRow.Status)"
        }

        Add-DataGap -Source $coverageRow.ComputerName `
            -Phase $(if ($coverageRow.Role -eq 'DC') { 'Phase 3' } else { 'Phase 4' }) `
            -Operation "$($coverageRow.EventId) $($coverageRow.EventName) coverage" `
            -Status $coverageRow.Status `
            -Reason $reason `
            -Impact (Get-DataGapImpactForEventCoverageRow -CoverageRow $coverageRow)
    }
}

function Write-DataGapSummary {
    <#
    .SYNOPSIS
        Renders the consolidated DataGaps ledger in the console.
    #>
    param([object]$Findings = $Script:Findings)

    $getCollection = {
        param(
            [object]$InputObject,
            [string]$Name
        )

        if ($null -eq $InputObject) { return @() }

        if ($InputObject -is [System.Collections.IDictionary]) {
            if ($InputObject.Contains($Name)) {
                return @($InputObject[$Name])
            }
            return @()
        }

        $property = $InputObject.PSObject.Properties[$Name]
        if ($property) {
            return @($property.Value)
        }

        return @()
    }

    $dataGaps = @(& $getCollection $Findings 'DataGaps' |
        Sort-Object -Property Source, Phase, Operation, Status)

    Write-Host "  DATA GAPS:" -ForegroundColor Yellow
    Write-Host ""

    if ($dataGaps.Count -eq 0) {
        Write-Host "    No material data gaps identified." -ForegroundColor Green
        Write-Host ""
        return
    }

    $currentSource = $null
    foreach ($gap in $dataGaps) {
        if ($gap.Source -ne $currentSource) {
            if ($null -ne $currentSource) {
                Write-Host ""
            }
            Write-Host "    -- $($gap.Source) --" -ForegroundColor Cyan
            $currentSource = $gap.Source
        }

        $gapColor = switch ($gap.Status) {
            'MISCONFIGURED' { 'Yellow' }
            'WINDOW_TRUNCATED' { 'Yellow' }
            'NO_EVENTS' { 'Yellow' }
            default { 'Red' }
        }

        Write-Host "      [$($gap.Status)] $($gap.Phase) | $($gap.Operation)" -ForegroundColor $gapColor
        Write-Host "          Reason: $($gap.Reason)" -ForegroundColor DarkGray
        Write-Host "          Impact: $($gap.Impact)" -ForegroundColor DarkGray
    }

    Write-Host ""
}

function Get-SourceAccessSummaryRows {
    <#
    .SYNOPSIS
        Normalizes the source-access cache into a stable row set that can be
        carried across a future collection/analysis boundary.
    #>
    param([object]$SourceAccessCache)

    $rows = [System.Collections.Generic.List[object]]::new()
    if ($null -eq $SourceAccessCache -or
        -not ($SourceAccessCache -is [System.Collections.IDictionary])) {
        return @()
    }

    foreach ($entry in @($SourceAccessCache.GetEnumerator() | Sort-Object -Property Key)) {
        $value = $entry.Value
        [void]$rows.Add([PSCustomObject]@{
            SourceName = [string]$entry.Key
            DNS        = [bool]$value.DNS
            WinRM      = [bool]$value.WinRM
            RPC        = [bool]$value.RPC
            Reachable  = [bool]$value.Reachable
            Method     = $value.Method
        })
    }

    return @($rows)
}

function New-LockoutInvestigationSnapshot {
    <#
    .SYNOPSIS
        Packages the collected evidence plus the ambient analysis/reporting
        context into a single contract object.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$AccountName,

        [Parameter(Mandatory)]
        [datetime]$CapturedAt,

        [Parameter(Mandatory)]
        [double]$HoursBack,

        [Parameter(Mandatory)]
        [datetime]$SearchStart,

        [Parameter(Mandatory)]
        [datetime]$SearchEnd,

        [Parameter(Mandatory)]
        [double]$SearchWindowHours,

        [Parameter(Mandatory)]
        [bool]$SearchAllDCs,

        [Parameter(Mandatory)]
        [bool]$IncludeSuccessEvents,

        [Parameter(Mandatory)]
        [bool]$Diagnostic,

        [bool]$CollectNetlogon = $false,

        [bool]$DeepProcessLineage = $false,

        [ValidateRange(1, 6)]
        [int]$LineageMaxDepth = 4,

        [string]$TargetDomain,

        [string]$RemediationMode = 'Off',

        [string[]]$RemediationActions = @(),

        [string[]]$RemediationTargets = @(),

        [Parameter(Mandatory)]
        [object]$Domain,

        [Parameter(Mandatory)]
        [object]$ADUser,

        [string[]]$DomainControllersQueried = @(),

        [string[]]$ResolvedSources = @(),

        [Parameter(Mandatory)]
        [int]$LockoutThreshold,

        [Parameter(Mandatory)]
        [int]$LockoutObservationWindowMin,

        [Parameter(Mandatory)]
        [int]$MaxClockSkewMin,

        [Parameter(Mandatory)]
        [string]$TimezoneAbbreviation,

        [object[]]$Rodcs = @(),

        [object[]]$RodcReplicationStatus = @(),

        [Parameter(Mandatory)]
        [object]$Findings,

        [object[]]$SourceEvidenceEntries = @(),

        [object[]]$SourceAccessSummary = @(),

        [object[]]$Timings = @(),

        [string]$SourceMode = 'Live',

        [string]$ScriptVersion = '3.0'
    )

    $getMemberValue = {
        param(
            [object]$InputObject,
            [string]$Name
        )

        if ($null -eq $InputObject) { return $null }

        if ($InputObject -is [System.Collections.IDictionary]) {
            if ($InputObject.Contains($Name)) {
                return $InputObject[$Name]
            }
            return $null
        }

        $property = $InputObject.PSObject.Properties[$Name]
        if ($property) {
            return $property.Value
        }

        return $null
    }

    return [PSCustomObject]@{
        SchemaVersion    = '1.1'
        ScriptVersion    = $ScriptVersion
        SourceMode       = $SourceMode
        CapturedAt       = $CapturedAt
        TimezoneAbbreviation = $TimezoneAbbreviation
        ReplayCapabilities = [PSCustomObject]@{
            ReplayV1Scope               = 'CoreInvestigationPlusDiag256'
            ReplaySafeOutputs           = @('LockoutTimeline', 'RootCauseHints', 'DataGaps', 'ConfidenceScore', 'DiagnosticRecommendations', 'HtmlReport', 'FinalSummary')
            SupportedDiagnosticSections = @('DIAG 2', 'DIAG 5', 'DIAG 6')
            LiveOnlyDiagnosticSections  = @('DIAG 1', 'DIAG 3', 'DIAG 4')
            LiveOnlyBehavior            = 'Emit explicit live-only notice in replay mode'
        }
        InvocationContext = [PSCustomObject]@{
            AccountName          = $AccountName
            HoursBack            = $HoursBack
            SearchStart          = $SearchStart
            SearchEnd            = $SearchEnd
            SearchWindowHours    = $SearchWindowHours
            SearchAllDCs         = $SearchAllDCs
            IncludeSuccessEvents = $IncludeSuccessEvents
            Diagnostic           = $Diagnostic
            CollectNetlogon      = $CollectNetlogon
            DeepProcessLineage   = $DeepProcessLineage
            LineageMaxDepth      = $LineageMaxDepth
            TargetDomain         = $TargetDomain
            RemediationMode      = $RemediationMode
            RemediationActions   = @($RemediationActions)
            RemediationTargets   = @($RemediationTargets)
        }
        AccountContext = [PSCustomObject]@{
            SamAccountName    = & $getMemberValue $ADUser 'SamAccountName'
            UserPrincipalName = & $getMemberValue $ADUser 'UserPrincipalName'
            DistinguishedName = & $getMemberValue $ADUser 'DistinguishedName'
            Enabled           = & $getMemberValue $ADUser 'Enabled'
            LockedOut         = & $getMemberValue $ADUser 'LockedOut'
            BadPwdCount       = & $getMemberValue $ADUser 'BadPwdCount'
        }
        DomainContext = [PSCustomObject]@{
            DNSRoot                    = & $getMemberValue $Domain 'DNSRoot'
            DistinguishedName          = & $getMemberValue $Domain 'DistinguishedName'
            PDCEmulator                = & $getMemberValue $Domain 'PDCEmulator'
            DomainControllersQueried   = @($DomainControllersQueried)
            ResolvedSources            = @($ResolvedSources)
            LockoutThreshold           = $LockoutThreshold
            LockoutObservationWindowMin = $LockoutObservationWindowMin
            MaxClockSkewMin            = $MaxClockSkewMin
            RODCs                      = @($Rodcs)
            RODCReplicationStatus      = @($RodcReplicationStatus)
        }
        Findings            = $Findings
        SourceEvidence      = @($SourceEvidenceEntries)
        SourceAccessSummary = @($SourceAccessSummary)
        Timings             = @($Timings)
    }
}

function Export-LockoutInvestigationSnapshot {
    <#
    .SYNOPSIS
        Persists the internal snapshot contract to CLIXML without exposing a
        public replay/save command-line surface yet.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object]$Snapshot,

        [Parameter(Mandatory)]
        [string]$LiteralPath
    )

    $parentPath = Split-Path -Parent $LiteralPath
    if ($parentPath -and -not (Test-Path -LiteralPath $parentPath)) {
        $null = New-Item -ItemType Directory -Path $parentPath -Force
    }

    Export-Clixml -InputObject $Snapshot -LiteralPath $LiteralPath -Depth 20 -Force
    return (Resolve-Path -LiteralPath $LiteralPath).Path
}

function Import-LockoutInvestigationSnapshot {
    <#
    .SYNOPSIS
        Loads a previously persisted internal snapshot contract and normalizes
        it for replay-safe analysis helpers.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$LiteralPath,

        [switch]$AsReplay = $true
    )

    $getMemberValue = {
        param(
            [object]$InputObject,
            [string]$Name
        )

        if ($null -eq $InputObject) { return $null }

        if ($InputObject -is [System.Collections.IDictionary]) {
            if ($InputObject.Contains($Name)) {
                return $InputObject[$Name]
            }
            return $null
        }

        $property = $InputObject.PSObject.Properties[$Name]
        if ($property) {
            return $property.Value
        }

        return $null
    }

    $setMemberValue = {
        param(
            [object]$InputObject,
            [string]$Name,
            [object]$Value
        )

        if ($null -eq $InputObject) { return }

        if ($InputObject -is [System.Collections.IDictionary]) {
            $InputObject[$Name] = $Value
            return
        }

        $property = $InputObject.PSObject.Properties[$Name]
        if ($property) {
            $property.Value = $Value
            return
        }

        $InputObject | Add-Member -NotePropertyName $Name -NotePropertyValue $Value -Force
    }

    $ensureCollection = {
        param(
            [object]$InputObject,
            [string]$Name
        )

        $value = & $getMemberValue $InputObject $Name
        if ($null -eq $value) {
            & $setMemberValue $InputObject $Name @()
            return
        }

        & $setMemberValue $InputObject $Name @($value)
    }

    $snapshot = Import-Clixml -LiteralPath $LiteralPath -ErrorAction Stop
    if ($null -eq $snapshot) {
        throw "Imported snapshot from '$LiteralPath' was null."
    }

    $schemaVersion = & $getMemberValue $snapshot 'SchemaVersion'
    if ([string]::IsNullOrWhiteSpace([string]$schemaVersion)) {
        & $setMemberValue $snapshot 'SchemaVersion' '1.0'
        $schemaVersion = '1.0'
    }

    if (@('1.0', '1.1') -notcontains [string]$schemaVersion) {
        throw "Unsupported snapshot schema version '$schemaVersion'."
    }

    if ($AsReplay) {
        & $setMemberValue $snapshot 'SourceMode' 'Replay'
    }

    $replayCapabilities = & $getMemberValue $snapshot 'ReplayCapabilities'
    if ($null -eq $replayCapabilities) {
        $replayCapabilities = [PSCustomObject]@{
            ReplayV1Scope               = 'CoreInvestigationPlusDiag256'
            ReplaySafeOutputs           = @('LockoutTimeline', 'RootCauseHints', 'DataGaps', 'ConfidenceScore', 'DiagnosticRecommendations', 'HtmlReport', 'FinalSummary')
            SupportedDiagnosticSections = @('DIAG 2', 'DIAG 5', 'DIAG 6')
            LiveOnlyDiagnosticSections  = @('DIAG 1', 'DIAG 3', 'DIAG 4')
            LiveOnlyBehavior            = 'Emit explicit live-only notice in replay mode'
        }
        & $setMemberValue $snapshot 'ReplayCapabilities' $replayCapabilities
    }

    foreach ($name in @('ReplaySafeOutputs', 'SupportedDiagnosticSections', 'LiveOnlyDiagnosticSections')) {
        & $ensureCollection $replayCapabilities $name
    }

    $invocationContext = & $getMemberValue $snapshot 'InvocationContext'
    if ($null -eq $invocationContext) {
        $invocationContext = [PSCustomObject]@{}
        & $setMemberValue $snapshot 'InvocationContext' $invocationContext
    }

    $capturedAt = & $getMemberValue $snapshot 'CapturedAt'
    $searchStart = & $getMemberValue $invocationContext 'SearchStart'
    $searchEnd = & $getMemberValue $invocationContext 'SearchEnd'
    $hoursBack = & $getMemberValue $invocationContext 'HoursBack'
    $searchWindowHours = & $getMemberValue $invocationContext 'SearchWindowHours'
    $remediationMode = & $getMemberValue $invocationContext 'RemediationMode'
    $deepProcessLineage = & $getMemberValue $invocationContext 'DeepProcessLineage'
    $lineageMaxDepth = & $getMemberValue $invocationContext 'LineageMaxDepth'
    $collectNetlogon = & $getMemberValue $invocationContext 'CollectNetlogon'

    if ([string]::IsNullOrWhiteSpace([string]$remediationMode)) {
        & $setMemberValue $invocationContext 'RemediationMode' 'Off'
    }
    if ($null -eq $collectNetlogon) {
        & $setMemberValue $invocationContext 'CollectNetlogon' $false
    }
    if ($null -eq $deepProcessLineage) {
        & $setMemberValue $invocationContext 'DeepProcessLineage' $false
    }
    if ($null -eq $lineageMaxDepth) {
        & $setMemberValue $invocationContext 'LineageMaxDepth' 4
    }
    foreach ($name in @('RemediationActions', 'RemediationTargets')) {
        & $ensureCollection $invocationContext $name
    }

    if ($null -eq $searchEnd) {
        if ($capturedAt) {
            $searchEnd = [datetime]$capturedAt
            & $setMemberValue $invocationContext 'SearchEnd' $searchEnd
        } elseif ($searchStart -and $null -ne $hoursBack) {
            $searchEnd = ([datetime]$searchStart).AddHours([double]$hoursBack)
            & $setMemberValue $invocationContext 'SearchEnd' $searchEnd
        }
    }

    if ($null -eq $searchWindowHours) {
        if ($searchStart -and $searchEnd) {
            $searchWindowHours = [math]::Round((([datetime]$searchEnd) - ([datetime]$searchStart)).TotalHours, 1)
        } elseif ($null -ne $hoursBack) {
            $searchWindowHours = [double]$hoursBack
        }
        if ($null -ne $searchWindowHours) {
            & $setMemberValue $invocationContext 'SearchWindowHours' $searchWindowHours
        }
    }

    $accountContext = & $getMemberValue $snapshot 'AccountContext'
    if ($null -eq $accountContext) {
        $accountContext = [PSCustomObject]@{}
        & $setMemberValue $snapshot 'AccountContext' $accountContext
    }

    $domainContext = & $getMemberValue $snapshot 'DomainContext'
    if ($null -eq $domainContext) {
        $domainContext = [PSCustomObject]@{}
        & $setMemberValue $snapshot 'DomainContext' $domainContext
    }

    foreach ($name in @('DomainControllersQueried', 'ResolvedSources', 'RODCs', 'RODCReplicationStatus')) {
        & $ensureCollection $domainContext $name
    }

    foreach ($name in @('SourceEvidence', 'SourceAccessSummary', 'Timings')) {
        & $ensureCollection $snapshot $name
    }

    $findings = & $getMemberValue $snapshot 'Findings'
    if ($null -eq $findings) {
        $findings = [ordered]@{}
        & $setMemberValue $snapshot 'Findings' $findings
    }

    foreach ($name in @(
            'AccountStatus',
            'LockoutEvents',
            'NTLMFailures',
            'KerberosFailures',
            'DCFailedLogons',
            'SourceMachines',
            'SourceFailedLogons',
            'SourceSuccessLogons',
            'ExplicitCredLogons',
            'ScheduledTasks',
            'Services',
            'IISAppPools',
            'CredentialEntries',
            'AuditPolicyStatus',
            'EventCoverageStatus',
            'HostAuditCoverageStatus',
            'DataGaps',
            'RootCauseHints',
            'LockoutTimeline',
            'NetlogonEvidence',
            'RemediationPlan',
            'RemediationResults',
            'DiagnosticResults')) {
        & $ensureCollection $findings $name
    }

    return $snapshot
}

function Invoke-LockoutAnalysisFromSnapshot {
    <#
    .SYNOPSIS
        Rebuilds replay-safe derived analysis surfaces from a snapshot-backed
        contract object without reaching back into live script scope.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object]$Snapshot,

        [switch]$ShowFullProcessPath
    )

    $getMemberValue = {
        param(
            [object]$InputObject,
            [string]$Name
        )

        if ($null -eq $InputObject) { return $null }

        if ($InputObject -is [System.Collections.IDictionary]) {
            if ($InputObject.Contains($Name)) {
                return $InputObject[$Name]
            }
            return $null
        }

        $property = $InputObject.PSObject.Properties[$Name]
        if ($property) {
            return $property.Value
        }

        return $null
    }

    $getCollection = {
        param(
            [object]$InputObject,
            [string]$Name
        )

        $value = & $getMemberValue $InputObject $Name
        if ($null -eq $value) { return @() }
        return @($value)
    }

    $setMemberValue = {
        param(
            [object]$InputObject,
            [string]$Name,
            [object]$Value
        )

        if ($InputObject -is [System.Collections.IDictionary]) {
            $InputObject[$Name] = $Value
            return
        }

        $property = $InputObject.PSObject.Properties[$Name]
        if ($property) {
            $property.Value = $Value
            return
        }

        $InputObject | Add-Member -NotePropertyName $Name -NotePropertyValue $Value -Force
    }

    $setCollection = {
        param(
            [object]$InputObject,
            [string]$Name,
            [object[]]$Items
        )

        $collection = [System.Collections.Generic.List[object]]::new()
        foreach ($item in @($Items)) {
            [void]$collection.Add($item)
        }

        & $setMemberValue $InputObject $Name $collection
    }

    $findings = & $getMemberValue $Snapshot 'Findings'
    if ($null -eq $findings) {
        throw 'Snapshot is missing Findings.'
    }

    $invocationContext = & $getMemberValue $Snapshot 'InvocationContext'
    $domainContext = & $getMemberValue $Snapshot 'DomainContext'
    $replayCapabilities = & $getMemberValue $Snapshot 'ReplayCapabilities'
    $timezoneAbbreviation = & $getMemberValue $Snapshot 'TimezoneAbbreviation'
    $sourceMode = & $getMemberValue $Snapshot 'SourceMode'

    $timelineAnalysis = Get-LockoutTimelineAnalysisData `
        -Findings $findings `
        -SearchStart (& $getMemberValue $invocationContext 'SearchStart') `
        -LockoutObservationWindowMin (& $getMemberValue $domainContext 'LockoutObservationWindowMin') `
        -LockoutThreshold (& $getMemberValue $domainContext 'LockoutThreshold')
    & $setCollection $findings 'LockoutTimeline' @($timelineAnalysis.TimelineEntries)

    $rootCauseAnalysis = Get-RootCauseAnalysisData `
        -Findings $findings `
        -AccountName (& $getMemberValue $invocationContext 'AccountName') `
        -PdcComputerName (& $getMemberValue $domainContext 'PDCEmulator') `
        -DomainDistinguishedName (& $getMemberValue $domainContext 'DistinguishedName') `
        -MaxClockSkewMin (& $getMemberValue $domainContext 'MaxClockSkewMin') `
        -Rodcs @(& $getCollection $domainContext 'RODCs') `
        -RodcReplicationStatus @(& $getCollection $domainContext 'RODCReplicationStatus') `
        -TimezoneAbbreviation $timezoneAbbreviation `
        -ShowFullProcessPath:$ShowFullProcessPath
    & $setCollection $findings 'RootCauseHints' @($rootCauseAnalysis.RootCauseHints)

    $sourceEvidenceEntries = @(& $getCollection $Snapshot 'SourceEvidence')
    $resolvedSources = @(& $getCollection $domainContext 'ResolvedSources')
    $correlatedExplicitCredLogons = @(Get-FailureCorrelatedExplicitCredLogons -Findings $findings -WindowSeconds 10)
    $confidence = Get-InvestigationConfidence `
        -Findings $findings `
        -SourceEvidenceEntries $sourceEvidenceEntries `
        -CorrelatedExplicitCredLogons $correlatedExplicitCredLogons

    $diagRecommendationData = Get-DiagnosticRecommendationData `
        -Findings $findings `
        -ResolvedSources $resolvedSources `
        -SearchWindowHours (& $getMemberValue $invocationContext 'SearchWindowHours') `
        -HasCallerComputer:$confidence.HasCallerComputer `
        -ReachableSourceCount $confidence.ReachableSourceCount `
        -SourceDataCount $confidence.SourceDataCount `
        -PrimarySourceEntry $confidence.PrimarySourceEntry `
        -PrimarySourceDataMissing:$confidence.PrimarySourceDataMissing `
        -CorrelatedExplicitCredLogons $correlatedExplicitCredLogons `
        -AccountLockoutAuditOk:(Test-FindingsAuditPolicyOK -Findings $findings -Subcategory 'Account Lockout') `
        -CredentialValidationAuditOk:(Test-FindingsAuditPolicyOK -Findings $findings -Subcategory 'Credential Validation') `
        -KerberosAuthenticationServiceAuditOk:(Test-FindingsAuditPolicyOK -Findings $findings -Subcategory 'Kerberos Authentication Service') `
        -ProcessCreationAuditOk:(Test-FindingsAuditPolicyOK -Findings $findings -Subcategory 'Process Creation')

    $remediationPlanData = Get-RemediationPlanData `
        -InvocationContext $invocationContext `
        -Findings $findings `
        -DomainControllers @(& $getCollection $domainContext 'DomainControllersQueried') `
        -ResolvedSources $resolvedSources
    & $setCollection $findings 'RemediationPlan' @($remediationPlanData.Rows)

    $liveOnlyDiagnosticNotices = [System.Collections.Generic.List[object]]::new()
    if ($sourceMode -eq 'Replay') {
        foreach ($section in @(& $getCollection $replayCapabilities 'LiveOnlyDiagnosticSections')) {
            [void]$liveOnlyDiagnosticNotices.Add([PSCustomObject]@{
                Section = $section
                Message = "$section is live-only in replay mode and is intentionally omitted."
            })
        }
    }

    return [PSCustomObject]@{
        Findings                      = $findings
        CorrelatedExplicitCredLogons  = @($correlatedExplicitCredLogons)
        Confidence                    = $confidence
        DiagnosticRecommendationData  = $diagRecommendationData
        RemediationPlanData           = $remediationPlanData
        ReplayCapabilities            = $replayCapabilities
        LiveOnlyDiagnosticNotices     = @($liveOnlyDiagnosticNotices)
    }
}

function Invoke-LockoutReplayAnalysis {
    <#
    .SYNOPSIS
        Internal helper that loads a persisted snapshot contract and runs the
        replay-safe analysis path without exposing a public replay CLI surface.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$LiteralPath,

        [switch]$ShowFullProcessPath
    )

    $resolvedPath = (Resolve-Path -LiteralPath $LiteralPath -ErrorAction Stop).Path
    $snapshot = Import-LockoutInvestigationSnapshot -LiteralPath $resolvedPath
    $analysisOutput = Invoke-LockoutAnalysisFromSnapshot `
        -Snapshot $snapshot `
        -ShowFullProcessPath:$ShowFullProcessPath

    return [PSCustomObject]@{
        SnapshotPath   = $resolvedPath
        Snapshot       = $snapshot
        AnalysisOutput = $analysisOutput
    }
}

function Invoke-LockoutReplayRender {
    <#
    .SYNOPSIS
        Internal helper that loads a persisted snapshot contract, rebuilds the
        replay-safe analysis package, and returns the bundled render data for
        the supported replay-v1 output surfaces.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$LiteralPath,

        [switch]$ShowFullProcessPath,

        [switch]$GenerateHtmlContent,

        [string]$HtmlReportPath
    )

    $resolvedPath = (Resolve-Path -LiteralPath $LiteralPath -ErrorAction Stop).Path
    $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()

    $snapshot = Import-LockoutInvestigationSnapshot -LiteralPath $resolvedPath
    $analysisOutput = Invoke-LockoutAnalysisFromSnapshot `
        -Snapshot $snapshot `
        -ShowFullProcessPath:$ShowFullProcessPath

    $stopwatch.Stop()

    $renderData = Get-ReplaySafeRenderData `
        -Snapshot $snapshot `
        -AnalysisOutput $analysisOutput `
        -Elapsed $stopwatch.Elapsed `
        -HtmlReportPath $HtmlReportPath `
        -GenerateHtmlContent:$GenerateHtmlContent

    if ($GenerateHtmlContent -and $HtmlReportPath) {
        $htmlParent = Split-Path -Path $HtmlReportPath -Parent
        if ($htmlParent -and -not (Test-Path -LiteralPath $htmlParent)) {
            [void](New-Item -ItemType Directory -Path $htmlParent -Force)
        }

        $renderData.HtmlContent | Out-File -FilePath $HtmlReportPath -Encoding UTF8 -Force
    }

    return [PSCustomObject]@{
        SnapshotPath   = $resolvedPath
        Snapshot       = $snapshot
        AnalysisOutput = $analysisOutput
        RenderData     = $renderData
        HtmlReportPath = if ($GenerateHtmlContent -and $HtmlReportPath) { $HtmlReportPath } else { $null }
    }
}

function Invoke-LockoutLateLiveCollection {
    <#
    .SYNOPSIS
        Performs the late live evidence-collection pass that currently occurs
        after the main analysis flow: audit policy verification, diagnostic
        host coverage, event coverage, and data-gap materialization.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$PdcComputerName,

        [Parameter(Mandatory)]
        [string[]]$DomainControllers,

        [Parameter(Mandatory)]
        [string[]]$ResolvedSources,

        [PSCredential]$RemoteCredential,

        [PSCredential]$DefaultSourceCredential,

        [hashtable]$SourceCredentialOverrides,

        [switch]$DiagnosticMode,

        [switch]$CollectRemediationCoverage,

        [switch]$IncludeSuccessEventsFlag
    )

    Write-Phase "7/7" "Verifying audit policy configuration on PDC Emulator"
    $Script:Findings.AuditPolicyStatus.Clear()
    $Script:Findings.EventCoverageStatus.Clear()
    $Script:Findings.HostAuditCoverageStatus.Clear()

    try {
        $remoteAuditParams = @{ ComputerName = $PdcComputerName; ErrorAction = 'Stop' }
        if ($RemoteCredential) { $remoteAuditParams['Credential'] = $RemoteCredential }

        $auditOutput = Invoke-Command @remoteAuditParams -ScriptBlock {
            $results = @()
            $policies = @(
                @{ Category = 'Account Logon';      Subcategory = 'Credential Validation';           Required = 'Success and Failure' },
                @{ Category = 'Account Logon';      Subcategory = 'Kerberos Authentication Service'; Required = 'Success and Failure' },
                @{ Category = 'Account Management'; Subcategory = 'User Account Management';         Required = 'Success and Failure' },
                @{ Category = 'Logon/Logoff';       Subcategory = 'Logon';                           Required = 'Success and Failure' },
                @{ Category = 'Logon/Logoff';       Subcategory = 'Account Lockout';                 Required = 'Success and Failure' },
                @{ Category = 'Detailed Tracking';  Subcategory = 'Process Creation';                Required = 'Success' }
            )

            foreach ($pol in $policies) {
                $setting = 'Unknown'
                try {
                    $raw = auditpol /get /subcategory:"$($pol.Subcategory)" /r 2>&1
                    $csvLine = $raw | Where-Object { $_ -is [string] -and $_ -match ',' -and $_ -notmatch '^Machine Name' }
                    if ($csvLine) {
                        $firstLine = if ($csvLine -is [array]) { $csvLine[0] } else { $csvLine }
                        $parts = $firstLine -split ','
                        foreach ($part in $parts) {
                            $trimmed = $part.Trim()
                            if ($trimmed -match 'Success|Failure|No Auditing') {
                                $setting = $trimmed
                                break
                            }
                        }
                    }

                    if ($setting -eq 'Unknown') {
                        $rawText = auditpol /get /subcategory:"$($pol.Subcategory)" 2>&1
                        foreach ($line in $rawText) {
                            if ($line -is [string] -and $line -match $pol.Subcategory) {
                                if ($line -match '(Success and Failure|Success|Failure|No Auditing)\s*$') {
                                    $setting = $Matches[1].Trim()
                                }
                            }
                        }
                    }
                } catch {
                    $setting = "Error: $($_.Exception.Message)"
                }

                $ok = ($setting -match 'Success' -and ($setting -match 'Failure' -or $pol.Required -eq 'Success'))
                $results += [PSCustomObject]@{
                    Category       = $pol.Category
                    Subcategory    = $pol.Subcategory
                    CurrentSetting = $setting
                    Required       = $pol.Required
                    Status         = if ($ok) { 'OK' } else { 'MISCONFIGURED' }
                }
            }
            $results
        }

        foreach ($ap in $auditOutput) {
            $ap | Add-Member -NotePropertyName DomainController -NotePropertyValue $PdcComputerName -Force
            [void]$Script:Findings.AuditPolicyStatus.Add($ap)

            if ($ap.Status -eq 'OK') {
                Write-Success "$($ap.Subcategory): $($ap.CurrentSetting)"
            } else {
                Write-Fail "$($ap.Subcategory): $($ap.CurrentSetting) (SHOULD BE: $($ap.Required))"
            }
        }

        $misconfig = $auditOutput | Where-Object { $_.Status -eq 'MISCONFIGURED' }
        if ($misconfig) {
            Write-Host ""
            Write-Warn "Some audit policies are not fully configured. Without proper auditing,"
            Write-Warn "event IDs 4740, 4776, 4771, 4625, or 4688 may not be logged. Fix with GPO:"
            Write-Host "    Computer Configuration -> Policies -> Windows Settings -> Security Settings" -ForegroundColor Gray
            Write-Host "        -> Advanced Audit Policy Configuration -> Audit Policies" -ForegroundColor Gray
        }
    } catch {
        [void]$Script:Findings.AuditPolicyStatus.Add([PSCustomObject]@{
            Category         = 'Audit Policy'
            Subcategory      = 'Audit policy verification'
            CurrentSetting   = 'Unavailable'
            Required         = 'n/a'
            Status           = 'QUERY_FAILED'
            Note             = $_.Exception.Message
            DomainController = $PdcComputerName
        })
        Write-Warn "Could not verify audit policies on ${PdcComputerName}: $($_.Exception.Message)"
    }

    $shouldCollectHostAuditCoverage = ($DiagnosticMode -or $CollectRemediationCoverage)
    if ($shouldCollectHostAuditCoverage) {
        foreach ($dcHost in $DomainControllers) {
            $dcAuditCoverageRows = @(Get-HostAuditCoverageRows -Role 'DC' `
                -ComputerName $dcHost `
                -RemoteCredential $RemoteCredential `
                -TransportHint $(if (Test-IsLocalComputer $dcHost) { 'Local' } else { 'WinRM' }))
            foreach ($auditRow in $dcAuditCoverageRows) {
                [void]$Script:Findings.HostAuditCoverageStatus.Add($auditRow)
            }
        }

        foreach ($sourceHost in $ResolvedSources) {
            $sourceIsDC = $false
            foreach ($dcHost in $DomainControllers) {
                if (Test-SourceNameMatch $sourceHost $dcHost) {
                    $sourceIsDC = $true
                    break
                }
            }
            if ($sourceIsDC) { continue }

            $sourceCredentialRoute = Get-SourceCredentialRoute -SourceName $sourceHost `
                -GlobalCredential $RemoteCredential `
                -DefaultSourceCredential $DefaultSourceCredential `
                -SourceCredentialOverrides $SourceCredentialOverrides
            $sourceRemoteCredential = $sourceCredentialRoute.Credential

            if (Test-IsLocalComputer $sourceHost) {
                $sourceAuditCoverageRows = @(Get-HostAuditCoverageRows -Role 'Source' `
                    -ComputerName $sourceHost `
                    -RemoteCredential $sourceRemoteCredential `
                    -TransportHint 'Local')
            } else {
                $sourceEvidenceEntry = Get-SourceEvidenceEntry -SourceName $sourceHost -Create
                $invokeCommandState = Get-SourceAccessCapabilityState -SourceName $sourceHost -Capability 'InvokeCommand'
                if ($sourceEvidenceEntry -and $sourceEvidenceEntry.WinRmAvailable -and
                    -not ($invokeCommandState.Known -and $invokeCommandState.Usable -eq $false)) {
                    $sourceAuditCoverageRows = @(Get-HostAuditCoverageRows -Role 'Source' `
                        -ComputerName $sourceHost `
                        -RemoteCredential $sourceRemoteCredential `
                        -TransportHint 'WinRM')
                } elseif ($invokeCommandState.Known -and $invokeCommandState.Usable -eq $false) {
                    $sourceAuditCoverageRows = @([PSCustomObject]@{
                        Role           = 'Source'
                        ComputerName   = $sourceHost
                        Transport      = 'Unavailable'
                        CheckType      = 'HostAccess'
                        CheckName      = 'Policy coverage query'
                        CurrentSetting = 'Unavailable'
                        Required       = 'n/a'
                        Status         = 'UNAVAILABLE'
                        Note           = "Skipped because WinRM session access already failed earlier in this run: $($invokeCommandState.FailureReason)"
                    })
                } else {
                    $sourceAuditCoverageRows = @([PSCustomObject]@{
                        Role           = 'Source'
                        ComputerName   = $sourceHost
                        Transport      = 'Unavailable'
                        CheckType      = 'HostAccess'
                        CheckName      = 'Policy coverage query'
                        CurrentSetting = 'Unavailable'
                        Required       = 'n/a'
                        Status         = 'UNAVAILABLE'
                        Note           = 'Best-effort source audit coverage checks require local access or a usable WinRM session.'
                    })
                }
            }

            foreach ($auditRow in $sourceAuditCoverageRows) {
                [void]$Script:Findings.HostAuditCoverageStatus.Add($auditRow)
            }
        }
    }

    if ($DiagnosticMode) {
        $hostAuditCoverageRows = @($Script:Findings.HostAuditCoverageStatus |
            Sort-Object -Property Role, ComputerName, CheckType, CheckName)
        if ($hostAuditCoverageRows.Count -gt 0) {
            Write-Host ""
            Write-Info "Relevant DC/source audit-policy and command-line GPO coverage:"
            foreach ($coverageRow in $hostAuditCoverageRows) {
                $coverageColor = switch ($coverageRow.Status) {
                    'OK'            { 'Green' }
                    'MISCONFIGURED' { 'Yellow' }
                    default         { 'Red' }
                }
                Write-Host "      [$($coverageRow.Status)] $($coverageRow.Role) | $($coverageRow.ComputerName) | $($coverageRow.CheckName) | Current: $($coverageRow.CurrentSetting) | Required: $($coverageRow.Required) | Via: $($coverageRow.Transport)" -ForegroundColor $coverageColor
                if ($coverageRow.Note) {
                    Write-Host "          -> $($coverageRow.Note)" -ForegroundColor DarkGray
                }
            }

            $misconfiguredAuditRows = @($hostAuditCoverageRows | Where-Object { $_.Status -eq 'MISCONFIGURED' })
            $unavailableAuditRows = @($hostAuditCoverageRows | Where-Object { $_.Status -in @('UNAVAILABLE', 'QUERY_FAILED') })
            if ($misconfiguredAuditRows.Count -gt 0) {
                Write-Warn "$($misconfiguredAuditRows.Count) relevant audit/GPO coverage check(s) are not configured as required."
            }
            if ($unavailableAuditRows.Count -gt 0) {
                Write-Warn "$($unavailableAuditRows.Count) relevant audit/GPO coverage check(s) could not be confirmed on the target host."
            }
        }

        foreach ($dcHost in $DomainControllers) {
            $dcCoverageRows = @(Get-RelevantEventCoverageRows -Role 'DC' `
                -ComputerName $dcHost `
                -EventIds @(4740, 4776, 4771, 4625) `
                -RemoteCredential $RemoteCredential `
                -Transport 'RPC')
            foreach ($coverageRow in $dcCoverageRows) {
                [void]$Script:Findings.EventCoverageStatus.Add($coverageRow)
            }
        }

        foreach ($sourceHost in $ResolvedSources) {
            $sourceEventIds = [System.Collections.Generic.List[int]]::new()
            $sourceIsDC = $false
            foreach ($dcHost in $DomainControllers) {
                if (Test-SourceNameMatch $sourceHost $dcHost) {
                    $sourceIsDC = $true
                    break
                }
            }

            if (-not $sourceIsDC) {
                [void]$sourceEventIds.Add(4625)
            }
            [void]$sourceEventIds.Add(4648)
            [void]$sourceEventIds.Add(4688)
            if ($IncludeSuccessEventsFlag) {
                [void]$sourceEventIds.Add(4624)
            }

            $transport = 'RPC'
            $useWinRmXmlCoverage = $false
            $unavailableReason = $null

            if (Test-IsLocalComputer $sourceHost) {
                $transport = 'Local'
            } else {
                $sourceEvidenceEntry = Get-SourceEvidenceEntry -SourceName $sourceHost -Create
                $rpcEventState = Get-SourceAccessCapabilityState -SourceName $sourceHost -Capability 'RpcEventQuery'
                $invokeCommandState = Get-SourceAccessCapabilityState -SourceName $sourceHost -Capability 'InvokeCommand'
                if ($sourceEvidenceEntry -and $sourceEvidenceEntry.RpcAvailable -and
                    -not ($rpcEventState.Known -and $rpcEventState.Usable -eq $false)) {
                    $transport = 'RPC'
                } elseif ($sourceEvidenceEntry -and $sourceEvidenceEntry.WinRmAvailable -and
                    -not ($invokeCommandState.Known -and $invokeCommandState.Usable -eq $false)) {
                    $transport = 'WinRM XML'
                    $useWinRmXmlCoverage = $true
                } elseif ($sourceEvidenceEntry -and $sourceEvidenceEntry.WinRmAvailable -and $sourceEvidenceEntry.Phase4QuerySucceeded) {
                    $transport = 'WinRM XML'
                    $useWinRmXmlCoverage = $true
                } elseif ($rpcEventState.Known -and $rpcEventState.Usable -eq $false) {
                    $transport = 'Unavailable'
                    $unavailableReason = "RPC event access already failed earlier in this run: $($rpcEventState.FailureReason)"
                } elseif ($invokeCommandState.Known -and $invokeCommandState.Usable -eq $false) {
                    $transport = 'Unavailable'
                    $unavailableReason = "WinRM session access already failed earlier in this run: $($invokeCommandState.FailureReason)"
                } elseif ($sourceEvidenceEntry -and $sourceEvidenceEntry.WinRmAvailable) {
                    $transport = 'WinRM XML'
                    $unavailableReason = 'RPC is unavailable and no validated WinRM event-log session succeeded during Phase 4.'
                } elseif ($sourceEvidenceEntry -and -not $sourceEvidenceEntry.Reachable) {
                    $transport = 'Unavailable'
                    $unavailableReason = 'Source host is unreachable; oldest-event coverage could not be checked.'
                } else {
                    $transport = 'Unavailable'
                    $unavailableReason = 'No usable remote event-log transport was available for this source host.'
                }
            }

            $sourceCredentialRoute = Get-SourceCredentialRoute -SourceName $sourceHost `
                -GlobalCredential $RemoteCredential `
                -DefaultSourceCredential $DefaultSourceCredential `
                -SourceCredentialOverrides $SourceCredentialOverrides
            $sourceRemoteCredential = $sourceCredentialRoute.Credential

            $sourceCoverageRows = @(Get-RelevantEventCoverageRows -Role 'Source' `
                -ComputerName $sourceHost `
                -EventIds $sourceEventIds `
                -RemoteCredential $sourceRemoteCredential `
                -Transport $transport `
                -UseWinRmXml:$useWinRmXmlCoverage `
                -UnavailableReason $unavailableReason)
            foreach ($coverageRow in $sourceCoverageRows) {
                [void]$Script:Findings.EventCoverageStatus.Add($coverageRow)
            }
        }
    }

    Sync-DataGapsFromCurrentState
}

function ConvertTo-XPathLiteral {
    <#
    .SYNOPSIS
        Escapes arbitrary text as an XPath string literal.
    #>
    param([string]$Value)

    if ($null -eq $Value) { return "''" }
    if ($Value -notmatch "'") { return "'$Value'" }
    if ($Value -notmatch '"') { return '"' + $Value + '"' }

    $parts = $Value -split "'"
    $segments = [System.Collections.Generic.List[string]]::new()
    foreach ($part in $parts) {
        [void]$segments.Add("'$part'")
        [void]$segments.Add('"''"')
    }
    if ($segments.Count -gt 0) {
        $segments.RemoveAt($segments.Count - 1)
    }

    return "concat($($segments -join ', '))"
}

function New-EventDataExactMatchXPath {
    <#
    .SYNOPSIS
        Builds an EventData XPath predicate that matches a named field against
        one or more exact candidate values.
    #>
    param(
        [Parameter(Mandatory)]
        [string]$FieldName,

        [string[]]$Values
    )

    $distinctValues = [System.Collections.Generic.List[string]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($value in @($Values)) {
        if ([string]::IsNullOrWhiteSpace($value)) { continue }
        if ($seen.Add($value)) {
            [void]$distinctValues.Add($value)
        }
    }

    if ($distinctValues.Count -eq 0) {
        throw "New-EventDataExactMatchXPath requires at least one non-empty candidate value."
    }

    $clauses = [System.Collections.Generic.List[string]]::new()
    foreach ($value in $distinctValues) {
        [void]$clauses.Add("Data[@Name='$FieldName']=$(ConvertTo-XPathLiteral $value)")
    }

    if ($clauses.Count -eq 1) {
        return $clauses[0]
    }

    return '(' + ($clauses -join ' or ') + ')'
}

function Get-DistinctCaseInsensitiveStrings {
    <#
    .SYNOPSIS
        Returns non-empty strings with case-insensitive deduplication while
        preserving first-seen order.
    #>
    param([string[]]$Values)

    $results = [System.Collections.Generic.List[string]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($value in @($Values)) {
        if ([string]::IsNullOrWhiteSpace($value)) { continue }
        if ($seen.Add($value)) {
            [void]$results.Add($value)
        }
    }

    return @($results)
}

function Get-Historical4688LineageChain {
    <#
    .SYNOPSIS
        Walks retained 4688 parentage beyond an already-known immediate parent.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$ComputerName,

        [pscredential]$RemoteCredential,

        [switch]$UseWinRmXml,

        [Parameter(Mandatory)]
        [string]$SeedProcessId,

        [Parameter(Mandatory)]
        [string]$SeedProcessName,

        [Parameter(Mandatory)]
        [datetime]$ReferenceTime,

        [Parameter(Mandatory)]
        [ValidateRange(1, 6)]
        [int]$MaxDepth
    )

    $rows = [System.Collections.Generic.List[object]]::new()
    $seenKeys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $currentProcessId = $SeedProcessId
    $currentProcessName = $SeedProcessName
    $currentReferenceTime = $ReferenceTime
    $stopReason = $null
    $getCreationMatch = {
        param(
            [Parameter(Mandatory)]
            [string]$ChildProcessId,

            [Parameter(Mandatory)]
            [string]$ChildProcessName,

            [Parameter(Mandatory)]
            [datetime]$EndTime,

            [int]$MaxEvents = 200
        )

        $childProcessIdInt = $null
        if (-not [string]::IsNullOrWhiteSpace($ChildProcessId)) {
            if ($ChildProcessId -match '^0x([0-9A-Fa-f]+)$') {
                try {
                    $childProcessIdInt = [Convert]::ToInt32($Matches[1], 16)
                } catch {
                    $childProcessIdInt = $null
                }
            } else {
                try {
                    $childProcessIdInt = [int]$ChildProcessId
                } catch {
                    $childProcessIdInt = $null
                }
            }
        }

        $queryValues = [System.Collections.Generic.List[string]]::new()
        if (-not [string]::IsNullOrWhiteSpace($ChildProcessId)) {
            [void]$queryValues.Add($ChildProcessId)
        }
        if ($null -ne $childProcessIdInt) {
            $childProcessIdIntText = [string]$childProcessIdInt
            if (-not $queryValues.Contains($childProcessIdIntText)) {
                [void]$queryValues.Add($childProcessIdIntText)
            }
        }

        $candidateEvents = [System.Collections.Generic.List[object]]::new()
        foreach ($queryValue in @($queryValues)) {
            $events4688 = @(Get-RemoteWinEvent -ComputerName $ComputerName `
                -RemoteCredential $RemoteCredential `
                -MaxEvents $MaxEvents `
                -UseWinRmXml:$UseWinRmXml `
                -FilterHashtable @{
                    LogName = 'Security'
                    Id      = 4688
                    EndTime = $EndTime
                    Data    = @($queryValue)
                } `
                -QueryDescription "4688 lineage creation candidates PID=$queryValue")

            foreach ($event4688 in @($events4688)) {
                $newProcessId = Get-EventProp $event4688 'NewProcessId'
                $newProcessName = Get-EventProp $event4688 'NewProcessName'
                if (-not $event4688.TimeCreated -or $event4688.TimeCreated -gt $EndTime) { continue }
                if ([string]::IsNullOrWhiteSpace($newProcessId) -or [string]::IsNullOrWhiteSpace($newProcessName)) { continue }
                if ($newProcessName -ine $ChildProcessName) { continue }

                $idMatches = $newProcessId -ieq $ChildProcessId
                if (-not $idMatches -and $null -ne $childProcessIdInt) {
                    $idMatches = ($newProcessId -ieq ([string]$childProcessIdInt))
                }
                if (-not $idMatches) { continue }

                [void]$candidateEvents.Add($event4688)
            }
        }

        $distinctMatches = [System.Collections.Generic.List[object]]::new()
        $seenMatchKeys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($candidateEvent in @($candidateEvents | Sort-Object TimeCreated -Descending)) {
            $candidateKey = Get-UniqueEventRecordKey $candidateEvent
            if ([string]::IsNullOrWhiteSpace($candidateKey)) {
                $candidateKey = "$($candidateEvent.RecordId)|$($candidateEvent.TimeCreated.ToUniversalTime().ToString('o'))"
            }
            if ($seenMatchKeys.Add($candidateKey)) {
                [void]$distinctMatches.Add($candidateEvent)
            }
        }

        if ($distinctMatches.Count -eq 1) {
            return [pscustomobject]@{
                Match      = $distinctMatches[0]
                MatchCount = 1
                StopReason = $null
            }
        }

        if ($distinctMatches.Count -gt 1) {
            return [pscustomobject]@{
                Match      = $null
                MatchCount = $distinctMatches.Count
                StopReason = 'MultipleHistoricalMatches'
            }
        }

        return [pscustomobject]@{
            Match      = $null
            MatchCount = 0
            StopReason = 'NoRetained4688CreationMatch'
        }
    }

    for ($hop = 1; $hop -le $MaxDepth; $hop++) {
        if ([string]::IsNullOrWhiteSpace($currentProcessId) -or [string]::IsNullOrWhiteSpace($currentProcessName)) {
            $stopReason = 'ParentNotPopulated'
            break
        }

        $loopKey = "$currentProcessId`n$currentProcessName"
        if (-not $seenKeys.Add($loopKey)) {
            $stopReason = 'LoopDetected'
            break
        }

        $matchResult = & $getCreationMatch `
            -ChildProcessId $currentProcessId `
            -ChildProcessName $currentProcessName `
            -EndTime $currentReferenceTime
        if ($null -eq $matchResult.Match) {
            $stopReason = $matchResult.StopReason
            break
        }

        $event4688 = $matchResult.Match
        $parentProcessId = Get-EventProp $event4688 'ProcessId'
        $parentProcessName = Get-EventProp $event4688 'ParentProcessName'
        [void]$rows.Add([pscustomobject]@{
            Hop               = $hop
            TimeCreated       = $event4688.TimeCreated
            ChildProcessId    = Get-EventProp $event4688 'NewProcessId'
            ChildProcessName  = Get-EventProp $event4688 'NewProcessName'
            ParentProcessId   = $parentProcessId
            ParentProcessName = $parentProcessName
        })

        if ([string]::IsNullOrWhiteSpace($parentProcessId) -or
            [string]::IsNullOrWhiteSpace($parentProcessName) -or
            $parentProcessName -eq '-') {
            $stopReason = 'ParentNotPopulated'
            break
        }

        $currentProcessId = $parentProcessId
        $currentProcessName = $parentProcessName
        $currentReferenceTime = $event4688.TimeCreated.AddMilliseconds(-1)

        if ($hop -eq $MaxDepth) {
            $stopReason = 'MaxDepthReached'
        }
    }

    return [pscustomobject]@{
        Rows                  = @($rows)
        BoundaryProcessId     = $currentProcessId
        BoundaryProcessName   = $currentProcessName
        BoundaryReferenceTime = $currentReferenceTime
        StopReason            = $stopReason
    }
}

function Get-Historical4688CorrelationTransportDecision {
    param(
        [Parameter(Mandatory)]
        [string]$SourceName,

        [switch]$UseWinRmXml
    )

    if (Test-IsLocalComputer $SourceName) {
        return [PSCustomObject]@{
            Skip       = $false
            Capability = 'Local'
            Message    = $null
        }
    }

    $transportCapability = if ($UseWinRmXml) { 'InvokeCommand' } else { 'RpcEventQuery' }
    $capabilityState = Get-SourceAccessCapabilityState -SourceName $SourceName -Capability $transportCapability
    if ($capabilityState.Known -and $capabilityState.Usable -eq $false) {
        $blockedReason = if ($capabilityState.FailureReason) {
            $capabilityState.FailureReason
        } else {
            "$transportCapability is already marked unusable for this run."
        }
        return [PSCustomObject]@{
            Skip       = $true
            Capability = $transportCapability
            Message    = "$transportCapability is already marked unusable for this run: $blockedReason"
        }
    }

    return [PSCustomObject]@{
        Skip       = $false
        Capability = $transportCapability
        Message    = $null
    }
}

function Get-LiveProcessLineageChain {
    <#
    .SYNOPSIS
        Captures a bounded live Win32_Process ancestry chain for a seed
        executable path or process name.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$ComputerName,

        [pscredential]$Credential,

        [Parameter(Mandatory)]
        [string]$SeedProcessName,

        [Parameter(Mandatory)]
        [ValidateRange(1, 6)]
        [int]$MaxDepth
    )

    if ([string]::IsNullOrWhiteSpace($SeedProcessName)) {
        return [pscustomobject]@{
            Rows          = @()
            CandidateCount = 0
            SignatureCount = 0
            StopReason    = 'NoLiveSeedProcess'
        }
    }

    $isLocalTarget = Test-IsLocalComputer $ComputerName
    $queryTarget = if ($isLocalTarget) { $env:COMPUTERNAME } else { $ComputerName }
    if (-not $isLocalTarget) {
        $invokeState = Get-SourceAccessCapabilityState -SourceName $ComputerName -Capability 'InvokeCommand'
        if ($invokeState.Known -and $invokeState.Usable -eq $false) {
            return [pscustomobject]@{
                Rows           = @()
                CandidateCount = 0
                SignatureCount = 0
                StopReason     = 'LiveSnapshotQueryBlocked'
            }
        }
    }

    $invokeParams = @{
        ComputerName = $queryTarget
        ErrorAction  = 'Stop'
        ArgumentList = @($SeedProcessName, $MaxDepth)
        ScriptBlock  = {
            param(
                [string]$SeedProcessNameArg,
                [int]$MaxDepthArg
            )

            Set-StrictMode -Version Latest
            $ErrorActionPreference = 'Stop'

            $isPathLike = ($SeedProcessNameArg -match '[\\/]|:')
            $leafName = [System.IO.Path]::GetFileName($SeedProcessNameArg)
            if ([string]::IsNullOrWhiteSpace($leafName)) {
                $leafName = $SeedProcessNameArg
            }

            $candidateProcesses = @()
            if (-not [string]::IsNullOrWhiteSpace($leafName)) {
                $safeLeafName = $leafName.Replace("'", "''")
                try {
                    $candidateProcesses = @(Get-CimInstance -ClassName Win32_Process -Filter "Name = '$safeLeafName'" -ErrorAction Stop)
                } catch {
                    $candidateProcesses = @()
                }
            }

            $candidateChains = [System.Collections.Generic.List[object]]::new()
            foreach ($candidateProcess in @($candidateProcesses | Sort-Object ProcessId)) {
                $candidatePath = [string]$candidateProcess.ExecutablePath
                if ($isPathLike) {
                    if ([string]::IsNullOrWhiteSpace($candidatePath) -or $candidatePath -ine $SeedProcessNameArg) {
                        continue
                    }
                }

                $rows = [System.Collections.Generic.List[object]]::new()
                $seenPids = [System.Collections.Generic.HashSet[int]]::new()
                $currentProcess = $candidateProcess
                $stopReason = $null

                for ($hop = 0; $hop -le $MaxDepthArg; $hop++) {
                    $currentPid = [int]$currentProcess.ProcessId
                    if (-not $seenPids.Add($currentPid)) {
                        $stopReason = 'LoopDetected'
                        break
                    }

                    $displayName = if ([string]::IsNullOrWhiteSpace([string]$currentProcess.ExecutablePath)) {
                        [string]$currentProcess.Name
                    } else {
                        [string]$currentProcess.ExecutablePath
                    }

                    [void]$rows.Add([pscustomobject]@{
                        Hop             = $hop
                        ProcessId       = $currentPid
                        ProcessName     = $displayName
                        ParentProcessId = if ($null -ne $currentProcess.ParentProcessId) { [int]$currentProcess.ParentProcessId } else { $null }
                    })

                    if ($hop -eq $MaxDepthArg) {
                        $stopReason = 'MaxDepthReached'
                        break
                    }

                    if ($null -eq $currentProcess.ParentProcessId -or [int]$currentProcess.ParentProcessId -le 0) {
                        $stopReason = 'NoLiveParent'
                        break
                    }

                    try {
                        $parentRows = @(Get-CimInstance -ClassName Win32_Process -Filter "ProcessId = $($currentProcess.ParentProcessId)" -ErrorAction Stop | Select-Object -First 1)
                    } catch {
                        $parentRows = @()
                    }

                    if ($parentRows.Count -eq 0) {
                        $stopReason = 'NoLiveParent'
                        break
                    }

                    $currentProcess = $parentRows[0]
                }

                [void]$candidateChains.Add([pscustomobject]@{
                    SeedProcessId = [int]$candidateProcess.ProcessId
                    Rows          = @($rows)
                    Signature     = (@($rows | ForEach-Object { $_.ProcessName }) -join "`n")
                    StopReason    = $stopReason
                })
            }

            if ($candidateChains.Count -eq 0) {
                return [pscustomobject]@{
                    Rows           = @()
                    CandidateCount = 0
                    SignatureCount = 0
                    StopReason     = 'NoLiveSeedProcess'
                }
            }

            $distinctSignatures = [System.Collections.Generic.List[string]]::new()
            $seenSignatures = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            foreach ($candidateChain in @($candidateChains)) {
                if ($seenSignatures.Add($candidateChain.Signature)) {
                    [void]$distinctSignatures.Add($candidateChain.Signature)
                }
            }

            if ($distinctSignatures.Count -ne 1) {
                return [pscustomobject]@{
                    Rows           = @()
                    CandidateCount = $candidateChains.Count
                    SignatureCount = $distinctSignatures.Count
                    StopReason     = 'AmbiguousLiveSeedProcess'
                }
            }

            $selectedChain = @($candidateChains | Sort-Object SeedProcessId | Select-Object -First 1)
            return [pscustomobject]@{
                Rows           = @($selectedChain[0].Rows)
                CandidateCount = $candidateChains.Count
                SignatureCount = $distinctSignatures.Count
                StopReason     = $selectedChain[0].StopReason
            }
        }
    }

    if ($Credential) {
        $invokeParams.Credential = $Credential
    }

    try {
        $lineageResult = Invoke-Command @invokeParams
        if (-not $isLocalTarget) {
            Set-SourceAccessCapabilityState -SourceName $ComputerName -Capability 'InvokeCommand' -Usable $true
        }
        return $lineageResult
    } catch {
        if (-not $isLocalTarget -and (Test-IsTransportBlockingErrorMessage $_.Exception.Message)) {
            Set-SourceAccessCapabilityState -SourceName $ComputerName -Capability 'InvokeCommand' -Usable $false -FailureReason $_.Exception.Message
        }
        Write-Verbose "Get-LiveProcessLineageChain: failed on ${queryTarget}: $($_.Exception.Message)"
        return [pscustomobject]@{
            Rows           = @()
            CandidateCount = 0
            SignatureCount = 0
            StopReason     = 'LiveSnapshotQueryFailed'
        }
    }
}

function Format-ProcessLineageDisplay {
    <#
    .SYNOPSIS
        Formats a compact operator-facing lineage string and suppresses output
        when nothing beyond the already-rendered immediate parent is known.
    #>
    [CmdletBinding()]
    param(
        [string[]]$HistoricalChain = @(),
        [string[]]$LiveChain = @()
    )

    $historicalNodes = [System.Collections.Generic.List[string]]::new()
    foreach ($node in @($HistoricalChain)) {
        if ([string]::IsNullOrWhiteSpace($node)) { continue }
        [void]$historicalNodes.Add([string]$node)
    }

    $liveNodes = [System.Collections.Generic.List[string]]::new()
    foreach ($node in @($LiveChain)) {
        if ([string]::IsNullOrWhiteSpace($node)) { continue }
        [void]$liveNodes.Add([string]$node)
    }

    $displayNodes = [System.Collections.Generic.List[string]]::new()
    if ($historicalNodes.Count -gt 0) {
        foreach ($node in @($historicalNodes)) {
            [void]$displayNodes.Add($node)
        }

        if ($liveNodes.Count -gt 1 -and $liveNodes[0] -ieq $historicalNodes[$historicalNodes.Count - 1]) {
            [void]$displayNodes.Add("[live] $($liveNodes[1])")
            for ($i = 2; $i -lt $liveNodes.Count; $i++) {
                [void]$displayNodes.Add($liveNodes[$i])
            }
        }
    } elseif ($liveNodes.Count -gt 0) {
        [void]$displayNodes.Add($liveNodes[0])
        if ($liveNodes.Count -gt 1) {
            [void]$displayNodes.Add("[live] $($liveNodes[1])")
            for ($i = 2; $i -lt $liveNodes.Count; $i++) {
                [void]$displayNodes.Add($liveNodes[$i])
            }
        }
    }

    if ($displayNodes.Count -lt 3) {
        return $null
    }

    return (@($displayNodes) -join ' -> ')
}

function Get-AccountScopedEvents {
    <#
    .SYNOPSIS
        Queries account-scoped security events using exact named-node XPath by
        default, with broad EventData fallback preserved for compatibility.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$ComputerName,

        [Parameter(Mandatory)]
        [int]$EventId,

        [Parameter(Mandatory)]
        [datetime]$SearchStart,

        [Parameter(Mandatory)]
        [datetime]$SearchEnd,

        [Parameter(Mandatory)]
        [string[]]$SearchNames,

        [Parameter(Mandatory)]
        [string]$FieldName,

        [Parameter(Mandatory)]
        [string]$QueryLabel,

        [Parameter(Mandatory)]
        [int]$MaxEvents,

        [AllowNull()]
        [pscredential]$RemoteCredential,

        [switch]$UseWinRmXml,

        [switch]$UseExactXPath
    )

    $distinctSearchNames = @(Get-DistinctCaseInsensitiveStrings $SearchNames)
    if ($distinctSearchNames.Count -eq 0) {
        return @()
    }

    $resolvedUseWinRmXml = [bool]$UseWinRmXml
    $queryLabelForFallback = "EventId=$EventId broad EventData fallback ($FieldName account match)"
    if (-not (Test-IsLocalComputer $ComputerName)) {
        $sourceCacheEntry = Get-SourceAccessCacheEntry -SourceName $ComputerName
        if ($resolvedUseWinRmXml) {
            $invokeState = Get-SourceAccessCapabilityState -SourceName $ComputerName -Capability 'InvokeCommand'
            if ($invokeState.Known -and $invokeState.Usable -eq $false -and
                $sourceCacheEntry -and $sourceCacheEntry.RPC) {
                Write-Verbose "$QueryLabel on ${ComputerName}: switching to RPC because WinRM session access is already marked unusable for this run."
                $resolvedUseWinRmXml = $false
            }
        } else {
            $rpcState = Get-SourceAccessCapabilityState -SourceName $ComputerName -Capability 'RpcEventQuery'
            $invokeState = Get-SourceAccessCapabilityState -SourceName $ComputerName -Capability 'InvokeCommand'
            if ($rpcState.Known -and $rpcState.Usable -eq $false -and
                $sourceCacheEntry -and $sourceCacheEntry.WinRM -and
                $invokeState.Usable -ne $false) {
                Write-Verbose "$QueryLabel on ${ComputerName}: switching to WinRM XML because RPC event access is already marked unusable for this run."
                $resolvedUseWinRmXml = $true
            }
        }
    }

    if ($UseExactXPath) {
        $startUtc = $SearchStart.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
        $endUtc = $SearchEnd.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
        $targetUserXPath = New-EventDataExactMatchXPath -FieldName $FieldName -Values $distinctSearchNames
        try {
            return @(Get-RemoteWinEvent -ComputerName $ComputerName `
                -RemoteCredential $RemoteCredential `
                -MaxEvents $MaxEvents `
                -UseWinRmXml:$resolvedUseWinRmXml `
                -LogName 'Security' `
                -FilterXPath "*[System[(EventID=$EventId) and TimeCreated[@SystemTime>='$startUtc' and @SystemTime<='$endUtc']] and EventData[$targetUserXPath]]" `
                -QueryDescription "EventId=$EventId XPath($FieldName exact account match)" `
                -ThrowOnFailure)
        } catch {
            $exactFailureMessage = $_.Exception.Message
            if ($exactFailureMessage -like 'Skipping *') {
                Write-Warn "$QueryLabel on ${ComputerName} skipped before execution. $exactFailureMessage"
            } else {
                Write-Warn "$QueryLabel named-node XPath query failed on ${ComputerName}; falling back to broad EventData filter. $exactFailureMessage"
            }

            if (-not (Test-IsLocalComputer $ComputerName)) {
                $sourceCacheEntry = Get-SourceAccessCacheEntry -SourceName $ComputerName
                if ($resolvedUseWinRmXml) {
                    $invokeState = Get-SourceAccessCapabilityState -SourceName $ComputerName -Capability 'InvokeCommand'
                    if ($invokeState.Known -and $invokeState.Usable -eq $false -and
                        $sourceCacheEntry -and $sourceCacheEntry.RPC) {
                        Write-Verbose "$QueryLabel on ${ComputerName}: broad fallback will use RPC because the WinRM exact-query attempt failed with a blocking transport error."
                        $resolvedUseWinRmXml = $false
                    }
                } else {
                    $rpcState = Get-SourceAccessCapabilityState -SourceName $ComputerName -Capability 'RpcEventQuery'
                    $invokeState = Get-SourceAccessCapabilityState -SourceName $ComputerName -Capability 'InvokeCommand'
                    if ($rpcState.Known -and $rpcState.Usable -eq $false -and
                        $sourceCacheEntry -and $sourceCacheEntry.WinRM -and
                        $invokeState.Usable -ne $false) {
                        Write-Verbose "$QueryLabel on ${ComputerName}: broad fallback will use WinRM XML because the RPC exact-query attempt failed with a blocking transport error."
                        $resolvedUseWinRmXml = $true
                    }
                }

                $rpcState = Get-SourceAccessCapabilityState -SourceName $ComputerName -Capability 'RpcEventQuery'
                $invokeState = Get-SourceAccessCapabilityState -SourceName $ComputerName -Capability 'InvokeCommand'
                $broadFallbackBlockedReason = $null
                if ($resolvedUseWinRmXml) {
                    if ($invokeState.Known -and $invokeState.Usable -eq $false) {
                        $broadFallbackBlockedReason = if ($invokeState.FailureReason) {
                            $invokeState.FailureReason
                        } else {
                            'InvokeCommand access is already marked unusable for this run.'
                        }
                    }
                } else {
                    if ($rpcState.Known -and $rpcState.Usable -eq $false) {
                        $broadFallbackBlockedReason = if ($rpcState.FailureReason) {
                            $rpcState.FailureReason
                        } else {
                            'RPC event access is already marked unusable for this run.'
                        }
                    }
                }

                if ($broadFallbackBlockedReason) {
                    Write-Verbose "$QueryLabel on ${ComputerName}: broad fallback skipped because no viable event-log transport remains. $broadFallbackBlockedReason"
                    return @()
                }
            }
        }
    }

    return @(Get-RemoteWinEvent -ComputerName $ComputerName `
        -RemoteCredential $RemoteCredential `
        -MaxEvents $MaxEvents `
        -UseWinRmXml:$resolvedUseWinRmXml `
        -QueryDescription $queryLabelForFallback `
        -FilterHashtable @{
            LogName   = 'Security'
            Id        = $EventId
            StartTime = $SearchStart
            EndTime   = $SearchEnd
            Data      = $distinctSearchNames
        })
}

function Get-UniqueEventRecordKey {
    <#
    .SYNOPSIS
        Builds a stable dedupe key for live event objects.
    #>
    param([object]$EventRecord)

    if (-not $EventRecord) { return $null }

    $machineName = if ($EventRecord.PSObject.Properties['MachineName']) { $EventRecord.MachineName } else { $null }
    $recordId = if ($EventRecord.PSObject.Properties['RecordId']) { $EventRecord.RecordId } else { $null }
    if ($machineName -and $recordId) {
        return "$machineName|$recordId"
    }

    $timeCreated = if ($EventRecord.PSObject.Properties['TimeCreated'] -and $EventRecord.TimeCreated) {
        $EventRecord.TimeCreated.ToUniversalTime().ToString('o')
    } else {
        ''
    }
    $id = if ($EventRecord.PSObject.Properties['Id']) { $EventRecord.Id } else { '' }
    return "$machineName|$id|$timeCreated"
}

function ConvertFrom-WinRmEventXml {
    <#
    .SYNOPSIS
        Converts WinRM-remoted event XML strings into lightweight event records
        that remain compatible with Get-EventProp and downstream Phase 4 logic.
    #>
    param(
        [string[]]$XmlEvents,
        [string]$ComputerName
    )

    $records = [System.Collections.Generic.List[object]]::new()
    $fallbackRecordId = -1

    foreach ($xmlText in @($XmlEvents)) {
        if ([string]::IsNullOrWhiteSpace($xmlText)) { continue }

        try {
            [xml]$xml = $xmlText
            $systemNode = $xml.Event.System
            if ($null -eq $systemNode) { continue }

            $machineName = if ($systemNode.Computer) {
                [string]$systemNode.Computer
            } elseif ($ComputerName) {
                $ComputerName
            } else {
                '_'
            }

            $recordId = $null
            if ($systemNode.EventRecordID) {
                try { $recordId = [long]([string]$systemNode.EventRecordID) } catch {}
            }
            if ($null -eq $recordId) {
                $recordId = $fallbackRecordId
                $fallbackRecordId--
            }

            $eventId = $null
            if ($systemNode.EventID) {
                try { $eventId = [int]([string]$systemNode.EventID) } catch {}
            }

            $timeCreated = $null
            if ($systemNode.TimeCreated -and $systemNode.TimeCreated.SystemTime) {
                try {
                    $timeCreated = [datetime]::Parse(
                        [string]$systemNode.TimeCreated.SystemTime,
                        [System.Globalization.CultureInfo]::InvariantCulture,
                        [System.Globalization.DateTimeStyles]::RoundtripKind
                    )
                } catch {}
            }

            [void]$records.Add([PSCustomObject]@{
                MachineName = $machineName
                RecordId    = $recordId
                Id          = $eventId
                TimeCreated = $timeCreated
                Properties  = @()
                RawXml      = $xmlText
            })
        } catch {
            Write-Verbose "ConvertFrom-WinRmEventXml: could not parse remoted event XML from $ComputerName -- $($_.Exception.Message)"
        }
    }

    return @($records)
}

function Get-LiveProcessSnapshotByPath {
    <#
    .SYNOPSIS
        Captures current Win32_Process rows for one or more exact executable
        paths and returns parent-process ancestry for matching live processes.
    .DESCRIPTION
        This is a snapshot-only fallback used when historical 4688 creation
        events are no longer retained for a long-running process. It is not
        equivalent to a prior-time-correlated 4688 record.
    #>
    param(
        [Parameter(Mandatory)]
        [string]$ComputerName,

        [PSCredential]$Credential,

        [string[]]$ProcessPaths
    )

    $distinctProcessPaths = @(Get-DistinctCaseInsensitiveStrings $ProcessPaths)
    if ($distinctProcessPaths.Count -eq 0) {
        return @()
    }

    $queryTarget = $ComputerName
    if (Test-IsLocalComputer $ComputerName) {
        $queryTarget = $env:COMPUTERNAME
    }

    $invokeParams = @{
        ComputerName = $queryTarget
        ErrorAction  = 'Stop'
        ArgumentList = @(, $distinctProcessPaths)
        ScriptBlock  = {
            param([string[]]$ProcessPaths)

            Set-StrictMode -Version Latest
            $ErrorActionPreference = 'Stop'

            $targetPaths = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            $leafNames = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            foreach ($processPath in @($ProcessPaths)) {
                if ([string]::IsNullOrWhiteSpace($processPath)) { continue }
                if ($targetPaths.Add($processPath)) {
                    $leafName = [System.IO.Path]::GetFileName($processPath)
                    if (-not [string]::IsNullOrWhiteSpace($leafName)) {
                        [void]$leafNames.Add($leafName)
                    }
                }
            }

            $rows = [System.Collections.Generic.List[object]]::new()
            foreach ($leafName in $leafNames) {
                $safeLeafName = $leafName.Replace("'", "''")
                try {
                    $liveProcesses = @(Get-CimInstance -ClassName Win32_Process -Filter "Name = '$safeLeafName'" -ErrorAction Stop)
                } catch {
                    continue
                }

                foreach ($liveProcess in @($liveProcesses)) {
                    $processPath = [string]$liveProcess.ExecutablePath
                    if ([string]::IsNullOrWhiteSpace($processPath) -or -not $targetPaths.Contains($processPath)) {
                        continue
                    }

                    $parentRows = @()
                    if ($null -ne $liveProcess.ParentProcessId) {
                        try {
                            $parentRows = @(Get-CimInstance -ClassName Win32_Process -Filter "ProcessId = $($liveProcess.ParentProcessId)" -ErrorAction Stop | Select-Object -First 1)
                        } catch {}
                    }

                    $parentDisplay = $null
                    if (@($parentRows).Count -gt 0) {
                        if ($parentRows[0].ExecutablePath) {
                            $parentDisplay = [string]$parentRows[0].ExecutablePath
                        } else {
                            $parentDisplay = [string]$parentRows[0].Name
                        }
                    }

                    [void]$rows.Add([PSCustomObject]@{
                        ProcessPath       = $processPath
                        ProcessId         = [int]$liveProcess.ProcessId
                        ParentProcessId   = if ($null -ne $liveProcess.ParentProcessId) { [int]$liveProcess.ParentProcessId } else { $null }
                        ParentProcessName = $parentDisplay
                    })
                }
            }

            return @($rows)
        }
    }

    if ($Credential) {
        $invokeParams.Credential = $Credential
    }

    try {
        return @(Invoke-Command @invokeParams)
    } catch {
        Write-Verbose "Get-LiveProcessSnapshotByPath: failed on ${queryTarget}: $($_.Exception.Message)"
        return @()
    }
}

function Copy-WinEventFilterHashtable {
    <#
    .SYNOPSIS
        Clones a Get-WinEvent FilterHashtable while preserving the scalar and
        array types that Get-WinEvent expects, including array-valued Data
        filters used heavily by this script.
    #>
    param([hashtable]$FilterHashtable)

    if (-not $FilterHashtable) { return $null }

    $copy = @{}
    foreach ($key in @($FilterHashtable.Keys)) {
        $value = $FilterHashtable[$key]
        if ($null -eq $value) { continue }

        $isEnumerable = ($value -is [System.Collections.IEnumerable] -and
            -not ($value -is [string]) -and
            -not ($value -is [hashtable]))

        switch ($key) {
            'LogName' {
                $copy[$key] = [string]$value
            }
            'ProviderName' {
                if ($isEnumerable) {
                    $copy[$key] = @($value | ForEach-Object { [string]$_ })
                } else {
                    $copy[$key] = [string]$value
                }
            }
            'Id' {
                if ($isEnumerable) {
                    $copy[$key] = @($value | ForEach-Object { [int]$_ })
                } else {
                    $copy[$key] = [int]$value
                }
            }
            'Data' {
                $copy[$key] = @($value | ForEach-Object { [string]$_ })
            }
            'StartTime' {
                $copy[$key] = [datetime]$value
            }
            'EndTime' {
                $copy[$key] = [datetime]$value
            }
            default {
                if ($isEnumerable) {
                    $copy[$key] = @($value)
                } else {
                    $copy[$key] = $value
                }
            }
        }
    }

    return $copy
}

function Get-RemoteWinEvent {
    <#
    .SYNOPSIS
        Wraps Get-WinEvent with consistent error handling, credential support,
        and localhost normalization.
        Returns live event objects for RPC queries and XML-backed wrapper
        objects for WinRM fallback queries.
    #>
    param(
        [Parameter(Mandatory)]
        [string]$ComputerName,

        [hashtable]$FilterHashtable,

        [string]$LogName,

        [string]$FilterXPath,

        [int]$MaxEvents = 200,

        [PSCredential]$RemoteCredential,

        [switch]$Oldest,

        [switch]$UseWinRmXml,

        [switch]$ThrowOnFailure,

        [string]$QueryDescription
    )

    if (-not $FilterHashtable -and [string]::IsNullOrWhiteSpace($FilterXPath)) {
        throw "Get-RemoteWinEvent requires either FilterHashtable or LogName + FilterXPath."
    }
    if (-not [string]::IsNullOrWhiteSpace($FilterXPath) -and [string]::IsNullOrWhiteSpace($LogName)) {
        throw "Get-RemoteWinEvent requires LogName when FilterXPath is used."
    }

    # Normalize localhost references to the actual computer name
    $queryTarget = $ComputerName
    $isLocalTarget = Test-IsLocalComputer $ComputerName
    if ($isLocalTarget) {
        $queryTarget = $env:COMPUTERNAME
        Write-Verbose "Get-RemoteWinEvent: Normalized '$ComputerName' to '$queryTarget'"
    }

    $transportCapability = if ($UseWinRmXml) { 'InvokeCommand' } else { 'RpcEventQuery' }
    if (-not $isLocalTarget) {
        $capabilityState = Get-SourceAccessCapabilityState -SourceName $ComputerName -Capability $transportCapability
        if ($capabilityState.Known -and $capabilityState.Usable -eq $false) {
            $blockedReason = if ($capabilityState.FailureReason) {
                $capabilityState.FailureReason
            } else {
                "a prior $transportCapability attempt already failed on this host"
            }
            if ($ThrowOnFailure) {
                throw "Skipping $QueryDescription on ${ComputerName} because $transportCapability is already marked unusable for this run: $blockedReason"
            }
            Write-Verbose "Get-RemoteWinEvent: skipping $QueryDescription on ${ComputerName} because $transportCapability is already marked unusable for this run: $blockedReason"
            return @()
        }
    }

    $params = @{
        ComputerName = $queryTarget
        MaxEvents    = $MaxEvents
        ErrorAction  = 'Stop'
    }
    if ($Oldest) { $params['Oldest'] = $true }
    if ($RemoteCredential) { $params['Credential'] = $RemoteCredential }

    $remoteSessionParams = @{
        ComputerName = $queryTarget
        ErrorAction  = 'Stop'
    }
    if ($RemoteCredential) { $remoteSessionParams['Credential'] = $RemoteCredential }

    $normalizedFilterHashtable = $null
    if ($FilterHashtable) {
        $normalizedFilterHashtable = Copy-WinEventFilterHashtable -FilterHashtable $FilterHashtable
        $params['FilterHashtable'] = $normalizedFilterHashtable
        if ([string]::IsNullOrWhiteSpace($QueryDescription)) {
            if ($FilterHashtable.ContainsKey('Id') -and $FilterHashtable['Id']) {
                $QueryDescription = "EventId=$($FilterHashtable['Id'])"
            } else {
                $QueryDescription = 'FilterHashtable'
            }
        }
    } else {
        $params['LogName'] = $LogName
        $params['FilterXPath'] = $FilterXPath
        if ([string]::IsNullOrWhiteSpace($QueryDescription)) {
            $QueryDescription = "XPath[$LogName]"
        }
        Write-Verbose "Get-RemoteWinEvent: FilterXPath for $queryTarget : $FilterXPath"
    }

    Write-Verbose "Get-RemoteWinEvent: Querying $queryTarget for $QueryDescription MaxEvents=$MaxEvents"
    if ($UseWinRmXml) {
        Write-Verbose "Get-RemoteWinEvent: using WinRM XML fallback for $queryTarget"
    }

    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        if ($UseWinRmXml) {
            $xmlResults = @(Invoke-Command @remoteSessionParams -ScriptBlock {
                    param($fh, $logNameParam, $filterXPathParam, $max, $oldestParam)

                    function Copy-WinEventFilterHashtable {
                        param([hashtable]$FilterHashtable)

                        if (-not $FilterHashtable) { return $null }

                        $copy = @{}
                        foreach ($key in @($FilterHashtable.Keys)) {
                            $value = $FilterHashtable[$key]
                            if ($null -eq $value) { continue }

                            $isEnumerable = ($value -is [System.Collections.IEnumerable] -and
                                -not ($value -is [string]) -and
                                -not ($value -is [hashtable]))

                            switch ($key) {
                                'LogName' {
                                    $copy[$key] = [string]$value
                                }
                                'ProviderName' {
                                    if ($isEnumerable) {
                                        $copy[$key] = @($value | ForEach-Object { [string]$_ })
                                    } else {
                                        $copy[$key] = [string]$value
                                    }
                                }
                                'Id' {
                                    if ($isEnumerable) {
                                        $copy[$key] = @($value | ForEach-Object { [int]$_ })
                                    } else {
                                        $copy[$key] = [int]$value
                                    }
                                }
                                'Data' {
                                    $copy[$key] = @($value | ForEach-Object { [string]$_ })
                                }
                                'StartTime' {
                                    $copy[$key] = [datetime]$value
                                }
                                'EndTime' {
                                    $copy[$key] = [datetime]$value
                                }
                                default {
                                    if ($isEnumerable) {
                                        $copy[$key] = @($value)
                                    } else {
                                        $copy[$key] = $value
                                    }
                                }
                            }
                        }

                        return $copy
                    }

                    $gwParams = @{
                        MaxEvents   = $max
                        ErrorAction = 'Stop'
                    }
                    if ($oldestParam) {
                        $gwParams['Oldest'] = $true
                    }
                    if ($fh) {
                        $gwParams['FilterHashtable'] = Copy-WinEventFilterHashtable -FilterHashtable $fh
                    } else {
                        $gwParams['LogName'] = $logNameParam
                        $gwParams['FilterXPath'] = $filterXPathParam
                    }
                    @(Get-WinEvent @gwParams | ForEach-Object { $_.ToXml() })
                } -ArgumentList $normalizedFilterHashtable, $LogName, $FilterXPath, $MaxEvents, $Oldest)
            $results = @(ConvertFrom-WinRmEventXml -XmlEvents $xmlResults -ComputerName $queryTarget)
            $opLabel = "Invoke-Command $queryTarget $QueryDescription"
        } else {
            $results = @(Get-WinEvent @params)
            $opLabel = "Get-WinEvent $queryTarget $QueryDescription"
        }
        $sw.Stop()
        Write-Verbose "Get-RemoteWinEvent: Returned $($results.Count) event(s) from $queryTarget"
        if (-not $isLocalTarget) {
            Set-SourceAccessCapabilityState -SourceName $ComputerName -Capability $transportCapability -Usable $true
        }
        [void]$Script:Timings.Add([PSCustomObject]@{ Operation = $opLabel; Seconds = [math]::Round($sw.Elapsed.TotalSeconds, 1) })
        Write-Verbose "TIMER: $opLabel = $([math]::Round($sw.Elapsed.TotalSeconds, 1))s"
        return $results
    } catch {
        $sw.Stop()
        $failedTransport = if ($UseWinRmXml) { 'Invoke-Command' } else { 'Get-WinEvent' }
        $opLabel = "$failedTransport $queryTarget $QueryDescription (failed)"
        [void]$Script:Timings.Add([PSCustomObject]@{ Operation = $opLabel; Seconds = [math]::Round($sw.Elapsed.TotalSeconds, 1) })
        Write-Verbose "TIMER: $opLabel = $([math]::Round($sw.Elapsed.TotalSeconds, 1))s"
        if ($_.Exception.Message -notmatch 'No events were found') {
            if (-not $isLocalTarget -and (Test-IsTransportBlockingErrorMessage $_.Exception.Message)) {
                Set-SourceAccessCapabilityState -SourceName $ComputerName -Capability $transportCapability -Usable $false -FailureReason $_.Exception.Message
            }
            if ($ThrowOnFailure) { throw }
            Write-Warn "Could not query $ComputerName : $($_.Exception.Message)"
        } else {
            if (-not $isLocalTarget) {
                Set-SourceAccessCapabilityState -SourceName $ComputerName -Capability $transportCapability -Usable $true
            }
            Write-Verbose "Get-RemoteWinEvent: No events found on $queryTarget for $QueryDescription"
        }
        return @()
    }
}


# ============================================================================
#  PRE-FLIGHT CHECKS
# ============================================================================

Write-Banner "ACTIVE DIRECTORY ACCOUNT LOCKOUT INVESTIGATION"

Write-Phase "0/7" "Pre-flight checks"

# Check ActiveDirectory module
try {
    Import-Module ActiveDirectory -ErrorAction Stop -Verbose:$false
    Write-Success "ActiveDirectory module loaded"
} catch {
    Write-Fail "ActiveDirectory PowerShell module is not available."
    Write-Fail "Install RSAT or run from a machine with the AD module."
    exit 1
}

# --- Parse AccountName: extract sAMAccountName and optional target domain ---
$TargetDomain  = $null   # will be passed to -Server on AD cmdlets if set
$OriginalInput = $AccountName

if ($AccountName -match '^(.+)@(.+)$') {
    # UPN format: tswisdom@wisdomlabdom.local
    $AccountName  = $Matches[1]
    $TargetDomain = $Matches[2]
    Write-Success "Parsed UPN input     : user='$AccountName'  domain='$TargetDomain'"
}
elseif ($AccountName -match '^(.+)\\(.+)$') {
    # Down-level format: WISDOMLABDOM\tswisdom
    $TargetDomain = $Matches[1]
    $AccountName  = $Matches[2]
    Write-Success "Parsed DOMAIN\user   : user='$AccountName'  domain='$TargetDomain'"
}
else {
    # Bare sAMAccountName -- use the current domain
    Write-Success "Using sAMAccountName : '$AccountName' (current domain)"
}

# Identify domain and PDC Emulator
try {
    $domainParams = @{ ErrorAction = 'Stop' }
    if ($TargetDomain) { $domainParams['Identity'] = $TargetDomain }
    if ($Credential)   { $domainParams['Credential'] = $Credential }

    $Domain   = Get-ADDomain @domainParams
    $PDC      = $Domain.PDCEmulator
    $dcParams = @{ Filter = '*'; ErrorAction = 'Stop' }
    if ($TargetDomain) { $dcParams['Server'] = $Domain.DNSRoot }
    if ($Credential)   { $dcParams['Credential'] = $Credential }

    $AllDCObjects = @(Get-ADDomainController @dcParams)
    $AllDCs       = @($AllDCObjects | Select-Object -ExpandProperty HostName)
    $Script:RODCs = @($AllDCObjects | Where-Object { $_.IsReadOnly -eq $true })
    $Script:CanonicalLocalSource = ($PDC -split '\.')[0]

    Write-Success "Domain       : $($Domain.DNSRoot)"
    Write-Success "PDC Emulator : $PDC"
    Write-Success "Total DCs    : $($AllDCs.Count)"
    if ($Script:RODCs.Count -gt 0) {
        Write-Warn "RODCs detected: $($Script:RODCs.Count) ($($Script:RODCs.HostName -join ', '))"
    }
} catch {
    Write-Fail "Cannot contact Active Directory: $($_.Exception.Message)"
    if ($TargetDomain) {
        Write-Fail "Ensure the domain '$TargetDomain' is reachable and a trust relationship exists."
    }
    exit 1
}

# Validate account exists
try {
    $userParams = @{
        Identity    = $AccountName
        Properties  = @(
            'SamAccountName', 'DistinguishedName', 'Enabled', 'LockedOut',
            'PasswordLastSet', 'PasswordExpired', 'BadPwdCount',
            'BadPasswordTime', 'AccountLockoutTime', 'LastBadPasswordAttempt',
            'LastLogonDate', 'LogonCount', 'Description', 'UserPrincipalName'
        )
        ErrorAction = 'Stop'
    }
    if ($TargetDomain) { $userParams['Server'] = $Domain.DNSRoot }
    if ($Credential)   { $userParams['Credential'] = $Credential }

    $ADUser = Get-ADUser @userParams
    Write-Success "Account '$AccountName' found in $($Domain.DNSRoot)"

    # Build server-side EventData filter array to radically reduce RPC transfer times.
    # The 'Data' key inside Get-WinEvent's FilterHashtable performs an exact match
    # against any node inside the XML <EventData> payload.
    $Script:SearchNames = @($ADUser.SamAccountName)
    if ($ADUser.UserPrincipalName) { $Script:SearchNames += $ADUser.UserPrincipalName }
    if ($OriginalInput -notin $Script:SearchNames) { $Script:SearchNames += $OriginalInput }
    Write-Verbose "Server-side EventData filters: $($Script:SearchNames -join ', ')"

} catch {
    Write-Fail "Account '$AccountName' not found: $($_.Exception.Message)"
    exit 1
}

# --- RODC password replication check ---
# If RODCs exist in the domain, check whether this account's password is
# in the Allowed/Denied replication lists and whether it's actually cached.
$Script:RODCReplicationStatus = [System.Collections.Generic.List[PSCustomObject]]::new()

if ($Script:RODCs.Count -gt 0) {
    Write-Verbose "Checking RODC password replication policy for $AccountName..."
    foreach ($rodc in $Script:RODCs) {
        $rodcName  = $rodc.HostName
        $rodcShort = ($rodcName -split '\.')[0]
        $inAllowed = $false
        $inDenied  = $false
        $isCached  = $false

        try {
            # Check Allowed List
            $allowedParams = @{
                Identity    = $rodcName
                AllowedList = $true
                ErrorAction = 'Stop'
            }
            if ($TargetDomain) { $allowedParams['Server'] = $Domain.DNSRoot }
            if ($Credential)   { $allowedParams['Credential'] = $Credential }

            $allowedList = @(Get-ADDomainControllerPasswordReplicationPolicy @allowedParams)
            $userDN = $ADUser.DistinguishedName
            # Check if the user or any of their groups is in the allowed list
            if ($allowedList | Where-Object { $_.DistinguishedName -eq $userDN }) {
                $inAllowed = $true
            }
        } catch {
            Write-Verbose "Could not query Allowed List on ${rodcName}: $($_.Exception.Message)"
        }

        try {
            # Check Denied List
            $deniedParams = @{
                Identity    = $rodcName
                DeniedList  = $true
                ErrorAction = 'Stop'
            }
            if ($TargetDomain) { $deniedParams['Server'] = $Domain.DNSRoot }
            if ($Credential)   { $deniedParams['Credential'] = $Credential }

            $deniedList = @(Get-ADDomainControllerPasswordReplicationPolicy @deniedParams)
            if ($deniedList | Where-Object { $_.DistinguishedName -eq $userDN }) {
                $inDenied = $true
            }
        } catch {
            Write-Verbose "Could not query Denied List on ${rodcName}: $($_.Exception.Message)"
        }

        try {
            # Check if password is actually cached (revealed secrets)
            $cacheParams = @{
                Identity     = $rodcName
                RevealedList = $true
                ErrorAction  = 'Stop'
            }
            if ($TargetDomain) { $cacheParams['Server'] = $Domain.DNSRoot }
            if ($Credential)   { $cacheParams['Credential'] = $Credential }

            $cachedList = @(Get-ADDomainControllerPasswordReplicationPolicyUsage @cacheParams)
            if ($cachedList | Where-Object { $_.SamAccountName -eq $AccountName }) {
                $isCached = $true
            }
        } catch {
            Write-Verbose "Could not query cached secrets on ${rodcName}: $($_.Exception.Message)"
        }

        # Determine the replication status
        $status = 'Not in any list (default deny)'
        if ($inDenied)  { $status = 'DENIED -- password cannot be cached' }
        elseif ($inAllowed -and $isCached) { $status = 'Allowed and CACHED' }
        elseif ($inAllowed -and -not $isCached) { $status = 'Allowed but NOT YET CACHED' }

        [void]$Script:RODCReplicationStatus.Add([PSCustomObject]@{
            RODC           = $rodcShort
            RODCFullName   = $rodcName
            InAllowedList  = $inAllowed
            InDeniedList   = $inDenied
            PasswordCached = $isCached
            Status         = $status
        })

        # Display inline during pre-flight
        $statusColor = if ($isCached) { 'Green' }
                       elseif ($inAllowed) { 'Yellow' }
                       elseif ($inDenied) { 'DarkGray' }
                       else { 'Yellow' }
        Write-Host "    RODC $rodcShort : " -ForegroundColor Gray -NoNewline
        Write-Host $status -ForegroundColor $statusColor
    }
}

Write-Detail "Search window" "$($Script:SearchWindowHoursText) hours  ($((Convert-TzTime $SearchStart).ToString('yyyy-MM-dd HH:mm:ss')) $Script:TzAbbrev -> $((Convert-TzTime $SearchEnd).ToString('yyyy-MM-dd HH:mm:ss')) $Script:TzAbbrev)"
Write-Detail "DC scope" "$(if ($SearchAllDCs) { 'All DCs' } else { 'PDC Emulator only' })"

# Query domain lockout policy early -- needed for timeline analysis
$Script:LockoutThreshold  = 0
$Script:LockoutObservationWindowMin = 30
$Script:MaxClockSkewMin = 5   # Kerberos default

# Lockout policy is on the domain head object
try {
    $policyDN = $Domain.DistinguishedName
    $lpParams = @{
        Identity    = $policyDN
        Properties  = @('lockoutThreshold','lockOutObservationWindow')
        ErrorAction = 'Stop'
    }
    if ($TargetDomain) { $lpParams['Server'] = $Domain.DNSRoot }
    if ($Credential)   { $lpParams['Credential'] = $Credential }
    $lpObj = Get-ADObject @lpParams
    $Script:LockoutThreshold = $lpObj.lockoutThreshold
    if ($lpObj.lockOutObservationWindow -and $lpObj.lockOutObservationWindow -ne 0) {
        $Script:LockoutObservationWindowMin = [math]::Abs([int64]$lpObj.lockOutObservationWindow) / 600000000
    }
    Write-Detail "Lockout policy" "$($Script:LockoutThreshold) attempts / $($Script:LockoutObservationWindowMin) min window"
} catch {
    Write-Warn "Could not query lockout policy: $($_.Exception.Message)"
}

# MaxClockSkew is part of the Kerberos Policy in the Default Domain Policy GPO.
# Get-ADDefaultDomainPasswordPolicy exposes it as a TimeSpan property.
try {
    $ddpParams = @{ ErrorAction = 'Stop' }
    if ($TargetDomain) { $ddpParams['Identity'] = $Domain.DNSRoot }
    if ($Credential)   { $ddpParams['Credential'] = $Credential }
    $ddp = Get-ADDefaultDomainPasswordPolicy @ddpParams
    if ($null -ne $ddp.MaxClockSkew) {
        $Script:MaxClockSkewMin = $ddp.MaxClockSkew.TotalMinutes
    }
} catch {
    Write-Verbose "Could not query MaxClockSkew -- using default of $($Script:MaxClockSkewMin) minutes"
}
Write-Detail "Kerberos max clock skew" "$($Script:MaxClockSkewMin) minutes"


# ============================================================================
#  PHASE 1 -- ACCOUNT STATUS ACROSS ALL DCs
# ============================================================================

Write-Phase "1/7" "Querying account lockout attributes on every DC"

foreach ($DC in $AllDCs) {
    try {
        $dcUserParams = @{
            Identity    = $AccountName
            Server      = $DC
            Properties  = @('LockedOut','BadPwdCount','BadPasswordTime',
                           'PasswordLastSet','AccountLockoutTime','LastLogonDate')
            ErrorAction = 'Stop'
        }
        if ($Credential) { $dcUserParams['Credential'] = $Credential }

        $u = Get-ADUser @dcUserParams

        $badPwdTime = if ($u.BadPasswordTime -and $u.BadPasswordTime -gt 0) {
            [DateTime]::FromFileTime($u.BadPasswordTime)
        } else { $null }

        $entry = [PSCustomObject]@{
            DomainController = $DC
            LockedOut        = $u.LockedOut
            BadPwdCount      = $u.BadPwdCount
            BadPasswordTime  = $badPwdTime
            LockoutTime      = $u.AccountLockoutTime
            PasswordLastSet  = $u.PasswordLastSet
            LastLogonDate    = $u.LastLogonDate
        }
        [void]$Script:Findings.AccountStatus.Add($entry)

        $lockIcon = if ($u.LockedOut) { "[LOCKED]" } else { "[OK]" }
        $lockColor = if ($u.LockedOut) { "Red" } else { "Green" }
        Write-Host "    $lockIcon " -ForegroundColor $lockColor -NoNewline
        Write-Host "$DC  " -ForegroundColor White -NoNewline
        Write-Host "BadPwd=$($u.BadPwdCount)  " -NoNewline -ForegroundColor $(
            if ($u.BadPwdCount -gt 0) { 'Yellow' } else { 'Gray' })
        if ($badPwdTime) {
            Write-Host "LastBad=$((Convert-TzTime $badPwdTime).ToString('MM/dd HH:mm:ss')) $Script:TzAbbrev" -ForegroundColor Gray
        } else {
            Write-Host "LastBad=Never" -ForegroundColor DarkGray
        }
    } catch {
        Write-Warn "Could not reach DC $DC"
    }
}

# Account summary
Write-Host ""
if ($OriginalInput -ne $AccountName) {
    Write-Detail "Input provided"     $OriginalInput
}
Write-Detail "Account"            $ADUser.SamAccountName
Write-Detail "Domain"             $Domain.DNSRoot
Write-Detail "Distinguished Name" $ADUser.DistinguishedName
Write-Detail "Enabled"          "$($ADUser.Enabled)"
Write-Detail "Locked Out"       "$($ADUser.LockedOut)" $(if ($ADUser.LockedOut) { 'Red' } else { 'Green' })
Write-Detail "Password Last Set" "$(if ($ADUser.PasswordLastSet) { "$((Convert-TzTime $ADUser.PasswordLastSet).ToString()) $Script:TzAbbrev" } else { 'Never' })"
Write-Detail "Password Expired" "$($ADUser.PasswordExpired)"
Write-Detail "Description"      "$($ADUser.Description)"

if ($ADUser.LockedOut) {
    Write-Warn "ACCOUNT IS CURRENTLY LOCKED OUT"
}


# ============================================================================
#  PHASE 2 -- LOCKOUT EVENTS (4740) ON DOMAIN CONTROLLERS
# ============================================================================

Write-Phase "2/7" "Searching for lockout events (Event ID 4740)"
$Script:CurrentEventPropPhase = 'Phase 2'

$searchWindowDisplay = "$($Script:SearchWindowHoursText) hours  ($((Convert-TzTime $SearchStart).ToString('yyyy-MM-dd HH:mm:ss')) $Script:TzAbbrev -> $((Convert-TzTime $SearchEnd).ToString('yyyy-MM-dd HH:mm:ss')) $Script:TzAbbrev)"

$DCsToSearch = if ($SearchAllDCs) { $AllDCs } else { @($PDC) }

foreach ($DC in $DCsToSearch) {
    Write-Info "Querying $DC ..."

    $events = @(Get-AccountScopedEvents -ComputerName $DC `
        -EventId 4740 `
        -SearchStart $SearchStart `
        -SearchEnd $SearchEnd `
        -SearchNames $Script:SearchNames `
        -FieldName 'TargetUserName' `
        -QueryLabel '4740 DC exact account match' `
        -MaxEvents $MaxEvents `
        -RemoteCredential $Credential `
        -UseExactXPath)

    $filtered = @($events | Where-Object { (Test-AccountMatch (Get-EventProp $_ 'TargetUserName') $AccountName) })

    foreach ($evt in $filtered) {
        # NOTE: In 4740 event XML, the CallerComputer value is stored in the
        # 'TargetDomainName' field. Event Viewer displays it as "Caller Computer
        # Name" via its rendering template, but the raw XML element is TargetDomainName.
        # This is a known schema quirk -- see Microsoft docs for Event 4740.
        $entry = [PSCustomObject]@{
            TimeCreated    = $evt.TimeCreated
            DomainController = $DC
            LockedAccount  = (Get-EventProp $evt 'TargetUserName')
            CallerComputer = (Get-EventProp $evt 'TargetDomainName')
        }
        [void]$Script:Findings.LockoutEvents.Add($entry)
    }
}

if ($Script:Findings.LockoutEvents.Count -eq 0) {
    Write-Warn "No lockout events (4740) found in the requested search window ($searchWindowDisplay)."
    Write-Warn "This may mean: audit policy is not configured, logs rolled over, or lockout happened outside the search window."
} else {
    $lockoutDomainControllers = @($Script:Findings.LockoutEvents |
        Where-Object {
            $_.PSObject.Properties['DomainController'] -and
            $_.DomainController -and
            $_.DomainController -ne ''
        } |
        Select-Object -ExpandProperty DomainController -Unique)
    $showLockoutDomainControllerPerRow = ($lockoutDomainControllers.Count -gt 1)

    foreach ($entry in @($Script:Findings.LockoutEvents)) {
        Write-Host "    " -NoNewline
        Write-Host "$((Convert-TzTime $entry.TimeCreated).ToString('yyyy-MM-dd HH:mm:ss')) $Script:TzAbbrev" -ForegroundColor White -NoNewline
        Write-Host "  Source=" -ForegroundColor Gray -NoNewline
        Write-Host "$($entry.CallerComputer)" -ForegroundColor Green -NoNewline
        if ($showLockoutDomainControllerPerRow) {
            Write-Host "  DC=" -ForegroundColor Gray -NoNewline
            Write-Host "$($entry.DomainController)" -ForegroundColor DarkCyan
        } else {
            Write-Host ""
        }
    }

    Write-Success "$($Script:Findings.LockoutEvents.Count) lockout event(s) found"
}

# Build unique source-machine list from lockout events
$SourcesFrom4740 = @($Script:Findings.LockoutEvents |
    Where-Object { $_.CallerComputer -and $_.CallerComputer -ne '' } |
    Select-Object -ExpandProperty CallerComputer -Unique)


# ============================================================================
#  PHASE 3 -- NTLM AND KERBEROS FAILURES ON DOMAIN CONTROLLERS
# ============================================================================

Start-OpTimer "Phase 3: DC auth failure queries"
Write-Phase "3/7" "Searching for authentication failures on DCs (4776 NTLM / 4771 Kerberos)"
$Script:CurrentEventPropPhase = 'Phase 3'

foreach ($DC in $DCsToSearch) {

    # --- 4776: NTLM credential validation ---
    Write-Info "NTLM failures (4776) on $DC ..."
    $startUtc = $SearchStart.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
    $endUtc = $SearchEnd.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
    $events4776 = [System.Collections.Generic.List[object]]::new()
    $events4776Seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $events4776Fallback = $false
    $searchNames4776 = @(Get-DistinctCaseInsensitiveStrings $Script:SearchNames)

    foreach ($searchName in $searchNames4776) {
        $targetUserXPath = New-EventDataExactMatchXPath -FieldName 'TargetUserName' -Values @($searchName)
        $nonZeroStatusXPath = "(Data[@Name='Status']!='0x0') and (Data[@Name='Status']!='0x00000000') and (Data[@Name='Status']!='0')"
        try {
            $queryResults4776 = @(Get-RemoteWinEvent -ComputerName $DC -RemoteCredential $Credential -MaxEvents $MaxEvents `
                -LogName 'Security' `
                -FilterXPath "*[System[(EventID=4776) and TimeCreated[@SystemTime>='$startUtc' and @SystemTime<='$endUtc']] and EventData[($targetUserXPath) and $nonZeroStatusXPath]]" `
                -QueryDescription "EventId=4776 XPath(TargetUserName exact '$searchName' failures only)" `
                -ThrowOnFailure)

            foreach ($evt4776 in $queryResults4776) {
                $evtKey4776 = Get-UniqueEventRecordKey $evt4776
                if ($evtKey4776 -and $events4776Seen.Add($evtKey4776)) {
                    [void]$events4776.Add($evt4776)
                }
            }
        } catch {
            Write-Warn "4776 named-node XPath query failed on ${DC} for exact TargetUserName '$searchName'; falling back to broad EventData filter. $($_.Exception.Message)"
            $events4776Fallback = $true
            break
        }
    }

    if ($events4776Fallback) {
        $events4776 = [System.Collections.Generic.List[object]]::new()
        foreach ($evt4776 in @(Get-RemoteWinEvent -ComputerName $DC -RemoteCredential $Credential -MaxEvents $MaxEvents -FilterHashtable @{
                LogName   = 'Security'
                Id        = 4776
                StartTime = $SearchStart
                EndTime   = $SearchEnd
                Data      = $Script:SearchNames
            })) {
            [void]$events4776.Add($evt4776)
        }
    }

    $events4776 = @($events4776 | Sort-Object TimeCreated -Descending)
    $filtered4776 = [System.Collections.Generic.List[object]]::new()
    foreach ($evt in $events4776) {
        $evtFields = Get-EventFieldBag -Event $evt
        $targetUserName = $evtFields['TargetUserName']
        $status = $evtFields['Status']
        if ((Test-AccountMatch $targetUserName $AccountName) -and $status -ne '0x0') {
            [void]$filtered4776.Add([PSCustomObject]@{
                Event      = $evt
                TimeCreated = $evt.TimeCreated
                Fields     = $evtFields
            })
        }
    }
    foreach ($evtMatch in $filtered4776) {
        $evt = $evtMatch.Event
        $evtFields = $evtMatch.Fields
        $errHex = Format-NtStatus $evtFields['Status']
        $entry = [PSCustomObject]@{
            TimeCreated       = $evt.TimeCreated
            DomainController  = $DC
            Account           = $evtFields['TargetUserName']
            SourceWorkstation = $evtFields['Workstation']
            ErrorCode         = $errHex
            ErrorMeaning      = if ($SubStatusLookup[$errHex]) { $SubStatusLookup[$errHex] } else { 'Unknown' }
        }
        [void]$Script:Findings.NTLMFailures.Add($entry)
    }

    # --- 4771: Kerberos pre-authentication failure ---
    Write-Info "Kerberos failures (4771) on $DC ..."
    $events4771 = @(Get-AccountScopedEvents -ComputerName $DC `
        -EventId 4771 `
        -SearchStart $SearchStart `
        -SearchEnd $SearchEnd `
        -SearchNames $Script:SearchNames `
        -FieldName 'TargetUserName' `
        -QueryLabel '4771 DC exact account match' `
        -MaxEvents $MaxEvents `
        -RemoteCredential $Credential `
        -UseExactXPath)
    $filtered4771 = [System.Collections.Generic.List[object]]::new()
    $sampleNames = [System.Collections.Generic.List[string]]::new()
    foreach ($evt in $events4771) {
        $evtFields = Get-EventFieldBag -Event $evt
        $targetUserName = $evtFields['TargetUserName']
        if ($sampleNames.Count -lt 3) {
            [void]$sampleNames.Add([string]$targetUserName)
        }
        if (Test-AccountMatch $targetUserName $AccountName) {
            [void]$filtered4771.Add([PSCustomObject]@{
                Event      = $evt
                TimeCreated = $evt.TimeCreated
                Fields     = $evtFields
            })
        }
    }
    if ($events4771.Count -gt 0 -and $filtered4771.Count -eq 0) {
        Write-Verbose "4771 filter: 0 matches for '$AccountName' out of $($events4771.Count) events. Sample TargetUserName values: $($sampleNames -join ', ')"
    }
    foreach ($evtMatch in $filtered4771) {
        $evt = $evtMatch.Event
        $evtFields = $evtMatch.Fields
        $kerbCode = Format-NtStatus $evtFields['Status']
        $entry = [PSCustomObject]@{
            TimeCreated      = $evt.TimeCreated
            DomainController = $DC
            Account          = $evtFields['TargetUserName']
            ClientAddress    = ($evtFields['IpAddress'] -replace '::ffff:', '')
            FailureCode      = $kerbCode
            FailureCodeMeaning = if ($KerberosFailureLookup[$kerbCode]) { $KerberosFailureLookup[$kerbCode] } else { 'Unknown' }
            ServiceName      = $evtFields['ServiceName']
            TicketOptions     = Format-NtStatus $evtFields['TicketOptions']
        }
        [void]$Script:Findings.KerberosFailures.Add($entry)
    }

    # --- 4625: Failed logons on the DC itself ---
    Write-Info "Failed logons (4625) on $DC ..."
    $events4625 = @(Get-AccountScopedEvents -ComputerName $DC `
        -EventId 4625 `
        -SearchStart $SearchStart `
        -SearchEnd $SearchEnd `
        -SearchNames $Script:SearchNames `
        -FieldName 'TargetUserName' `
        -QueryLabel '4625 DC exact account match' `
        -MaxEvents $MaxEvents `
        -RemoteCredential $Credential `
        -UseExactXPath)
    $filtered4625 = [System.Collections.Generic.List[object]]::new()
    foreach ($evt in $events4625) {
        $evtFields = Get-EventFieldBag -Event $evt
        if (Test-AccountMatch $evtFields['TargetUserName'] $AccountName) {
            [void]$filtered4625.Add([PSCustomObject]@{
                Event      = $evt
                TimeCreated = $evt.TimeCreated
                Fields     = $evtFields
            })
        }
    }
    foreach ($evtMatch in $filtered4625) {
        $evt = $evtMatch.Event
        $evtFields = $evtMatch.Fields
        $statusHex = Format-NtStatus $evtFields['Status']
        $subHex    = Format-NtStatus $evtFields['SubStatus']
        $entry = [PSCustomObject]@{
            TimeCreated       = $evt.TimeCreated
            DomainController  = $DC
            Account           = $evtFields['TargetUserName']
            LogonType         = $evtFields['LogonType']
            LogonTypeName     = (Resolve-LogonType $evtFields['LogonType'])
            ProcessName       = $evtFields['ProcessName']
            AuthPackage       = $evtFields['AuthenticationPackageName']
            SourceIP          = $evtFields['IpAddress']
            SourcePort        = $evtFields['IpPort']
            Status            = $statusHex
            StatusMeaning     = if ($statusHex) {
                                    if ($SubStatusLookup[$statusHex]) { $SubStatusLookup[$statusHex] } else { 'Unknown' }
                                } else { $null }
            SubStatus         = $subHex
            SubStatusMeaning  = if ($subHex) {
                                    if ($SubStatusLookup[$subHex]) { $SubStatusLookup[$subHex] } else { 'Unknown' }
                                } else { $null }
            WorkstationName   = $evtFields['WorkstationName']
            LogonProcessName  = $evtFields['LogonProcessName']
            FailureReason     = $evtFields['FailureReason']
            FailureReasonText = (Resolve-FailureReason $evtFields['FailureReason'])
        }
        [void]$Script:Findings.DCFailedLogons.Add($entry)
    }
}

# Summary output for Phase 3
$totalNTLM = $Script:Findings.NTLMFailures.Count
$totalKerb = $Script:Findings.KerberosFailures.Count
$totalDC4625 = $Script:Findings.DCFailedLogons.Count
Write-Host ""
Write-Detail "NTLM failures (4776)"     "$totalNTLM event(s)"
Write-Detail "Kerberos failures (4771)"  "$totalKerb event(s)"
Write-Detail "DC failed logons (4625)"   "$totalDC4625 event(s)"

# Check for clock skew events (Kerberos 0x25)
$clockSkewEvents = @($Script:Findings.KerberosFailures |
    Where-Object { $_.FailureCode -eq '0x25' })
if ($clockSkewEvents.Count -gt 0) {
    Write-Host ""
    Write-Fail "CLOCK SKEW DETECTED: $($clockSkewEvents.Count) Kerberos failure(s) with code 0x25 (clock skew too great)"
    $skewSources = @($clockSkewEvents | ForEach-Object { $_.ClientAddress } | Sort-Object -Unique)
    Write-Warn "Affected source(s): $($skewSources -join ', ')"
    Write-Warn "The clock on these machine(s) differs from the DC by more than $($Script:MaxClockSkewMin) minutes."
    Write-Warn "This causes Kerberos pre-authentication to fail, which can trigger account lockout."
    Write-Warn "Fix: Verify NTP configuration on the source machine(s) with: w32tm /query /status"
    Write-Warn "     Check the delta with: w32tm /stripchart /computer:$($PDC) /samples:3"
}

# Check for clock skew in NTSTATUS codes (0xC0000133 in 4625 events)
$clockSkew4625 = @($Script:Findings.DCFailedLogons |
    Where-Object { $_.SubStatus -eq '0xC0000133' -or $_.Status -eq '0xC0000133' })
if ($clockSkew4625.Count -gt 0 -and $clockSkewEvents.Count -eq 0) {
    Write-Host ""
    Write-Fail "CLOCK SKEW DETECTED: $($clockSkew4625.Count) failed logon(s) with status 0xC0000133 (clock skew too great)"
    Write-Warn "Fix: Verify NTP configuration on the source machine(s) with: w32tm /query /status"
}

# Show a quick breakdown of logon types seen in DC 4625 events
if ($totalDC4625 -gt 0) {
    Write-Host ""
    Write-Host "    DC 4625 breakdown by logon type:" -ForegroundColor White
    $Script:Findings.DCFailedLogons |
        Group-Object -Property LogonTypeName |
        Sort-Object -Property Count -Descending |
        ForEach-Object {
            $srcIPs = @($_.Group | ForEach-Object { $_.SourceIP } |
                Where-Object { $_ -and $_ -ne '-' -and $_ -ne '' } | Sort-Object -Unique)
            Write-Host "      $($_.Count)x " -ForegroundColor Yellow -NoNewline
            Write-Host "$($_.Name)" -ForegroundColor White -NoNewline
            if ($srcIPs.Count -gt 0) {
                Write-Host "  from " -ForegroundColor Gray -NoNewline
                Write-Host "$($srcIPs -join ', ')" -ForegroundColor Green
            } else {
                Write-Host "  (local)" -ForegroundColor DarkGray
            }
        }

    # Show failure status breakdown -- use SubStatus, fall back to Status, then FailureReason
    Write-Host ""
    Write-Host "    DC 4625 breakdown by failure reason:" -ForegroundColor White
    $Script:Findings.DCFailedLogons |
        ForEach-Object {
            $best = if (Test-HasNonZeroNtStatus $_.SubStatus) {
                $_.SubStatus
            } elseif (Test-HasNonZeroNtStatus $_.Status) {
                $_.Status
            } elseif ($_.FailureReason -and $_.FailureReason -ne '-' -and $_.FailureReason -ne '') {
                $_.FailureReason
            } else {
                '[missing]'
            }
            [PSCustomObject]@{ BestStatus = $best }
        } |
        Group-Object -Property BestStatus |
        Sort-Object -Property Count -Descending |
        ForEach-Object {
            # Try NTSTATUS lookup first, then FailureReason lookup
            $resolved = $_.Name
            $ntstatus = Resolve-SubStatus $_.Name
            if ($ntstatus -ne $_.Name -and $ntstatus -notmatch '^0x0$') {
                $resolved = $ntstatus
            } else {
                $frLookup = Resolve-FailureReason $_.Name
                if ($frLookup -ne $_.Name) { $resolved = $frLookup }
            }
            Write-Host "      $($_.Count)x " -ForegroundColor Yellow -NoNewline
            Write-Host "$resolved" -ForegroundColor White
        }

    # Show logon process names surfaced by 4625 events (e.g. NtLmSsp, Advapi)
    $logonProcesses = @($Script:Findings.DCFailedLogons |
        ForEach-Object { if ($_.LogonProcessName) { $_.LogonProcessName.Trim() } } |
        Where-Object { $_ -and $_ -ne '-' -and $_ -ne '' } |
        Sort-Object -Unique)
    if ($logonProcesses.Count -gt 0) {
        Write-Host ""
        $logonProcessDisplayNames = @($logonProcesses | ForEach-Object {
            Get-FriendlyLogonProcessDisplayName -LogonProcessName $_
        })
        Write-Host "    Logon process(es): " -ForegroundColor White -NoNewline
        Write-Host "$($logonProcessDisplayNames -join ', ')" -ForegroundColor DarkCyan -NoNewline
        $protocols = @()
        if ($logonProcesses -contains 'NtLmSsp')  { $protocols += 'NTLM' }
        if ($logonProcesses -match 'krbtgt')      { $protocols += 'Kerberos' }
        if ($logonProcesses -match 'Advapi')      { $protocols += 'Local service/batch logon' }
        if ($protocols.Count -gt 0) {
            Write-Host "  ($($protocols -join ' + '))" -ForegroundColor Gray
        } else {
            Write-Host "" # newline
        }
    }
}

Stop-OpTimer  # Phase 3: DC auth failure queries

# Collect additional source machines from NTLM and Kerberos events
$SourcesFromNTLM = @($Script:Findings.NTLMFailures |
    Where-Object { $_.SourceWorkstation -and $_.SourceWorkstation -ne '' -and $_.SourceWorkstation -ne '-' } |
    Select-Object -ExpandProperty SourceWorkstation -Unique)

$SourcesFromKerb = @($Script:Findings.KerberosFailures |
    Where-Object { $_.ClientAddress -and $_.ClientAddress -ne '' -and $_.ClientAddress -ne '-' } |
    Select-Object -ExpandProperty ClientAddress -Unique)

$SourcesFrom4625 = @($Script:Findings.DCFailedLogons |
    Where-Object { $_.SourceIP -and $_.SourceIP -ne '' -and $_.SourceIP -ne '-' } |
    Select-Object -ExpandProperty SourceIP -Unique)

# Merge all source machines into a single deduplicated list
$AllSources = @(@($SourcesFrom4740) + @($SourcesFromNTLM) + @($SourcesFromKerb) + @($SourcesFrom4625) |
    Where-Object { $_ -and $_ -ne '' -and $_ -ne '-' } |
    Sort-Object -Unique)

Write-Verbose "Source collection: 4740=$($SourcesFrom4740.Count) NTLM=$($SourcesFromNTLM.Count) Kerb=$($SourcesFromKerb.Count) 4625=$($SourcesFrom4625.Count) -> merged=$($AllSources.Count)"

# Deduplicate localhost variants and build canonical source aliases.
# ::1, 127.0.0.1, the DC short name, and the DC FQDN all point to the same
# machine. Also merge hostname/IP identities when DNS or paired-event evidence
# shows they refer to the same source.
$dcShortName = ($PDC -split '\.')[0]
$localhostAliases = @('::1', '127.0.0.1', 'localhost',
    $dcShortName, $PDC, $env:COMPUTERNAME,
    "$env:COMPUTERNAME.$env:USERDNSDOMAIN") |
    ForEach-Object { $_.ToLower() } |
    Sort-Object -Unique
$Script:LocalhostAliases = $localhostAliases
$Script:CanonicalLocalSource = $dcShortName

Initialize-SourceAliasMap -SourceNames $AllSources
$Script:SourceCredentialOverrides = ConvertTo-SourceCredentialOverrideMap -InputMap $SourceCredentialMap

$ResolvedSources = @($AllSources |
    ForEach-Object { Resolve-CanonicalSourceName $_ } |
    Where-Object { $_ -and $_ -ne '' -and $_ -ne '-' } |
    Sort-Object -Unique)

if ($ResolvedSources.Count -lt $AllSources.Count) {
    $collapsed = $AllSources.Count - $ResolvedSources.Count
    Write-Info "Collapsed $collapsed source alias(es) into canonical source identities"
}

$Script:Findings.SourceMachines = $ResolvedSources
foreach ($src in $ResolvedSources) {
    [void](Get-SourceEvidenceEntry -SourceName $src -Create)
}
foreach ($lockoutEvent in $Script:Findings.LockoutEvents) {
    if ([string]::IsNullOrWhiteSpace($lockoutEvent.CallerComputer)) { continue }
    $evidenceEntry = Get-SourceEvidenceEntry -SourceName $lockoutEvent.CallerComputer -Create
    if ($evidenceEntry) {
        $evidenceEntry.Primary4740Hits++
        Update-SourceEvidenceMode -SourceName $evidenceEntry.SourceName
    }
}

Write-Host ""
if ($ResolvedSources.Count -gt 0) {
    Write-Success "Identified $($ResolvedSources.Count) unique source machine(s):"
    foreach ($src in $ResolvedSources) {
        $label = $src
        if (Test-IsLocalComputer $src) {
            $label = "$src  (this DC)"
        }
        Write-Host "      -> $label" -ForegroundColor Green
    }
} else {
    Write-Warn "No source machines could be identified from DC event logs."
    Write-Warn "Check audit policies (see Phase 7) and increase -HoursBack."
}

# Pre-probe source machines for connectivity (unless -ProbeAllSources is set)
if ($ResolvedSources.Count -gt 0 -and -not $ProbeAllSources) {
    Start-OpTimer "Pre-probe source connectivity"
    Write-Verbose "Pre-probing $($ResolvedSources.Count) source machine(s) for TCP 5985/135..."
    Invoke-SourcePreProbe -Sources $ResolvedSources
    Stop-OpTimer
    # Show summary
    $reachable = @($Script:SourceAccessCache.Values | Where-Object { $_.Reachable })
    $unreachable = @($Script:SourceAccessCache.Values | Where-Object { -not $_.Reachable })
    if ($unreachable.Count -gt 0) {
        Write-Verbose "Pre-probe summary: $($reachable.Count) reachable, $($unreachable.Count) unreachable"
    }
}


# ============================================================================
#  PHASE 4 -- DRILL INTO SOURCE MACHINES (4625, 4648, 4624)
# ============================================================================

Write-Phase "4/7" "Investigating source machines for process-level detail"
$Script:CurrentEventPropPhase = 'Phase 4'

foreach ($SourceMachine in $ResolvedSources) {

    Start-OpTimer "Phase 4: $SourceMachine"
    $phase4Evidence = Get-SourceEvidenceEntry -SourceName $SourceMachine -Create
    $sourceProcessFound = $false
    $sourceEventsCollected = $false
    $sourceCredentialRoute = Get-SourceCredentialRoute -SourceName $SourceMachine `
        -GlobalCredential $Credential `
        -DefaultSourceCredential $SourceCredential `
        -SourceCredentialOverrides $Script:SourceCredentialOverrides
    $sourceRemoteCredential = $sourceCredentialRoute.Credential

    # Display label with annotation for localhost / local DC
    $sourceLabel = $SourceMachine
    if (Test-IsLocalComputer $SourceMachine) {
        $sourceLabel = "$SourceMachine  (this DC)"
    }

    Write-Host ""
    Write-Host "    -- $sourceLabel --" -ForegroundColor Cyan
    if ($sourceCredentialRoute.CredentialUserName) {
        Write-Verbose "Source credential route for ${SourceMachine}: $($sourceCredentialRoute.RouteLabel) [$($sourceCredentialRoute.CredentialUserName)]"
    } else {
        Write-Verbose "Source credential route for ${SourceMachine}: $($sourceCredentialRoute.RouteLabel)"
    }

    # Connectivity check
    if (-not (Test-RemoteAccess -ComputerName $SourceMachine -RemoteCredential $sourceRemoteCredential)) {
        Write-Fail "Cannot reach $SourceMachine -- skipping (offline or blocked by firewall)"
        Stop-OpTimer
        continue
    }

    # --- Time skew check ---
    # Proactively compare the source machine's clock to the DC.
    # Clock drift > MaxClockSkew causes Kerberos failures (0x25).
    $remoteName4Cmd = $SourceMachine
    if (Test-IsLocalComputer $SourceMachine) { $remoteName4Cmd = $env:COMPUTERNAME }

    $timeCheckDone = $false
    $winRmSessionUsable = $false
    $invokeCommandState = Get-SourceAccessCapabilityState -SourceName $SourceMachine -Capability 'InvokeCommand'
    # Method 1: Invoke-Command (requires WinRM)
    if (($Script:RemoteAccessMethod -eq 'WinRM' -or $Script:RemoteAccessMethod -eq 'Local') -and
        -not ($invokeCommandState.Known -and $invokeCommandState.Usable -eq $false)) {
        try {
            $remoteTimeParams = @{ ComputerName = $remoteName4Cmd; ErrorAction = 'Stop' }
            if ($sourceRemoteCredential) { $remoteTimeParams['Credential'] = $sourceRemoteCredential }

            $remoteTime = Invoke-Command @remoteTimeParams -ScriptBlock { Get-Date }
            $winRmSessionUsable = $true
            if (-not (Test-IsLocalComputer $SourceMachine)) {
                Set-SourceAccessCapabilityState -SourceName $SourceMachine -Capability 'InvokeCommand' -Usable $true
            }
            $localTime  = Get-Date
            $deltaSeconds = [math]::Abs(($localTime - $remoteTime).TotalSeconds)
            $deltaMinutes = [math]::Round($deltaSeconds / 60, 1)
            $maxSkewSeconds = $Script:MaxClockSkewMin * 60
            $timeCheckDone = $true

            if ($deltaSeconds -gt $maxSkewSeconds) {
                Write-Fail "CLOCK SKEW: $SourceMachine is $deltaMinutes min offset from this DC (max allowed: $($Script:MaxClockSkewMin) min)"
                Write-Warn "This will cause Kerberos authentication failures. Fix NTP on $SourceMachine."
                Write-Warn "Check with: w32tm /stripchart /computer:$PDC /samples:3"
            } elseif ($deltaSeconds -gt ($maxSkewSeconds * 0.6)) {
                Write-Warn "Clock drift warning: $SourceMachine is $deltaMinutes min offset (max: $($Script:MaxClockSkewMin) min)"
                Write-Warn "Not yet at failure threshold, but trending. Verify NTP: w32tm /query /status"
            } else {
                Write-Verbose "Time delta for $SourceMachine : ${deltaSeconds}s (within $($Script:MaxClockSkewMin) min tolerance)"
            }
        } catch {
            if (-not (Test-IsLocalComputer $SourceMachine) -and (Test-IsTransportBlockingErrorMessage $_.Exception.Message)) {
                Set-SourceAccessCapabilityState -SourceName $SourceMachine -Capability 'InvokeCommand' -Usable $false -FailureReason $_.Exception.Message
            }
            Write-Verbose "Could not check time via WinRM on ${SourceMachine}: $($_.Exception.Message)"
        }
    } elseif ($invokeCommandState.Known -and $invokeCommandState.Usable -eq $false) {
        Write-Verbose "Skipping time check via WinRM on ${SourceMachine}: Invoke-Command access already failed earlier in this run. $($invokeCommandState.FailureReason)"
    }
    # Method 2: w32tm /stripchart (works over RPC, no WinRM needed)
    $rpcForTime = $ProbeAllSources -or -not $Script:SourceAccessCache.ContainsKey($SourceMachine) -or $Script:SourceAccessCache[$SourceMachine].RPC
    if (-not $timeCheckDone -and -not (Test-IsLocalComputer $SourceMachine) -and $rpcForTime) {
        try {
            $w32tmOutput = & w32tm /stripchart /computer:$remoteName4Cmd /samples:1 /dataonly 2>&1
            # Output format: "HH:MM:SS, +/-NN.NNNNNNNs"
            $timeLine = $w32tmOutput | Where-Object { $_ -match '[+-]\d+\.\d+s' } | Select-Object -First 1
            if ($timeLine -match '([+-]\d+\.\d+)s') {
                $deltaSeconds = [math]::Abs([double]$Matches[1])
                $deltaMinutes = [math]::Round($deltaSeconds / 60, 1)
                $maxSkewSeconds = $Script:MaxClockSkewMin * 60
                $timeCheckDone = $true

                if ($deltaSeconds -gt $maxSkewSeconds) {
                    Write-Fail "CLOCK SKEW: $SourceMachine is $deltaMinutes min offset from this DC (max allowed: $($Script:MaxClockSkewMin) min)"
                    Write-Warn "This will cause Kerberos authentication failures. Fix NTP on $SourceMachine."
                    Write-Warn "Check with: w32tm /stripchart /computer:$PDC /samples:3"
                } elseif ($deltaSeconds -gt ($maxSkewSeconds * 0.6)) {
                    Write-Warn "Clock drift warning: $SourceMachine is $deltaMinutes min offset (max: $($Script:MaxClockSkewMin) min)"
                    Write-Warn "Not yet at failure threshold, but trending. Verify NTP: w32tm /query /status"
                } else {
                    Write-Verbose "Time delta for $SourceMachine (via w32tm): ${deltaSeconds}s (within $($Script:MaxClockSkewMin) min tolerance)"
                }
            }
        } catch {
            Write-Verbose "Could not check time via w32tm on ${SourceMachine}: $($_.Exception.Message)"
        }
    }

    # --- 4625: Failed logons on the source machine ---
    # Get-WinEvent uses RPC (TCP 135). Skip if pre-probe shows RPC is closed.
    $canQueryEvents = $true
    $useWinRmXmlEventQueries = $false
    if (-not $ProbeAllSources -and $Script:SourceAccessCache.ContainsKey($SourceMachine)) {
        $cached = $Script:SourceAccessCache[$SourceMachine]
        $rpcEventState = Get-SourceAccessCapabilityState -SourceName $SourceMachine -Capability 'RpcEventQuery'
        $invokeCommandState = Get-SourceAccessCapabilityState -SourceName $SourceMachine -Capability 'InvokeCommand'
        if (($rpcEventState.Known -and $rpcEventState.Usable -eq $false) -and
            $cached.WinRM -and
            ($winRmSessionUsable -or ($invokeCommandState.Usable -ne $false))) {
            $useWinRmXmlEventQueries = $true
            Write-Info "RPC event access failed on $SourceMachine earlier in this run -- using WinRM XML fallback for event log queries"
        } elseif (-not $cached.RPC -and $cached.Method -ne 'Local') {
            if ($cached.WinRM -and $winRmSessionUsable) {
                $useWinRmXmlEventQueries = $true
                Write-Info "RPC/TCP 135 closed on $SourceMachine -- using WinRM XML fallback for event log queries"
            } elseif ($cached.WinRM -and ($invokeCommandState.Usable -ne $false)) {
                $useWinRmXmlEventQueries = $true
                Write-Info "RPC/TCP 135 closed on $SourceMachine -- using WinRM XML fallback for event log queries"
            } elseif ($cached.WinRM) {
                $canQueryEvents = $false
                Write-Info "Skipping event log queries on $SourceMachine (RPC/TCP 135 closed and WinRM session access failed)"
            } else {
                $canQueryEvents = $false
                Write-Info "Skipping event log queries on $SourceMachine (RPC/TCP 135 closed -- Get-WinEvent requires RPC)"
            }
        }
    }

    $isDC = $false
    foreach ($dcHost in $DCsToSearch) {
        if ($SourceMachine -eq $dcHost -or $SourceMachine -eq ($dcHost -split '\.')[0]) {
            $isDC = $true
            break
        }
    }

    if ($canQueryEvents) {
        $phase4Evidence.Phase4QuerySucceeded = $true
        if ($isDC) {
            Write-Info "Failed logons (4625) on $SourceMachine ... skipped (already collected from DC in Phase 3)"
        } else {
            Write-Info "Failed logons (4625) on $SourceMachine ..."
            $events4625 = @(Get-AccountScopedEvents -ComputerName $SourceMachine `
                -EventId 4625 `
                -SearchStart $SearchStart `
                -SearchEnd $SearchEnd `
                -SearchNames $Script:SearchNames `
                -FieldName 'TargetUserName' `
                -QueryLabel '4625 source-side exact account match' `
                -MaxEvents $MaxEvents `
                -RemoteCredential $sourceRemoteCredential `
                -UseWinRmXml:$useWinRmXmlEventQueries `
                -UseExactXPath)
            $filtered4625 = [System.Collections.Generic.List[object]]::new()
            foreach ($evt in $events4625) {
                $evtFields = Get-EventFieldBag -Event $evt
                if (Test-AccountMatch $evtFields['TargetUserName'] $AccountName) {
                    [void]$filtered4625.Add([PSCustomObject]@{
                        Event      = $evt
                        TimeCreated = $evt.TimeCreated
                        Fields     = $evtFields
                    })
                }
            }
            if ($filtered4625.Count -gt 0) {
                $sourceEventsCollected = $true
            }

            foreach ($evtMatch in $filtered4625) {
                $evt = $evtMatch.Event
                $evtFields = $evtMatch.Fields
                $statusHex = Format-NtStatus $evtFields['Status']
                $subHex    = Format-NtStatus $evtFields['SubStatus']
                # Use SubStatus if populated, otherwise fall back to Status
                $displayHex = if (Test-HasNonZeroNtStatus $subHex) { $subHex } else { $statusHex }
                $entry = [PSCustomObject]@{
                    TimeCreated       = $evt.TimeCreated
                    SourceMachine     = $SourceMachine
                    Account           = $evtFields['TargetUserName']
                    LogonType         = $evtFields['LogonType']
                    LogonTypeName     = (Resolve-LogonType $evtFields['LogonType'])
                    ProcessId         = $evtFields['ProcessId']
                    ProcessName       = $evtFields['ProcessName']
                    AuthPackage       = $evtFields['AuthenticationPackageName']
                    LmPackage         = $evtFields['LmPackageName']
                    SourceIP          = $evtFields['IpAddress']
                    Status            = $statusHex
                    StatusMeaning     = if ($statusHex) {
                                            if ($SubStatusLookup[$statusHex]) { $SubStatusLookup[$statusHex] } else { 'Unknown' }
                                        } else { $null }
                    SubStatus         = $subHex
                    SubStatusMeaning  = if ($subHex) {
                                            if ($SubStatusLookup[$subHex]) { $SubStatusLookup[$subHex] } else { 'Unknown' }
                                        } else { $null }
                    LogonProcessName  = $evtFields['LogonProcessName']
                    WorkstationName   = $evtFields['WorkstationName']
                }
                [void]$Script:Findings.SourceFailedLogons.Add($entry)
                if ($entry.ProcessName -and $entry.ProcessName -ne '-' -and $entry.ProcessName -ne '') {
                    $sourceProcessFound = $true
                }

                # Console output -- show whichever status code is more informative
                $processDisplay = Get-FriendlyProcessDisplayName -ProcessName $entry.ProcessName -ShowFullProcessPath:$ShowFullProcessPath -Fallback '(not populated)'
                $logonProcessDisplay = Get-FriendlyLogonProcessDisplayName -LogonProcessName $entry.LogonProcessName
                Write-Host "      " -NoNewline
                Write-Host "$((Convert-TzTime $evt.TimeCreated).ToString('yyyy-MM-dd HH:mm:ss'))" -ForegroundColor White -NoNewline
                Write-Host "  Type=" -ForegroundColor Gray -NoNewline
                Write-Host "$(Resolve-LogonType $entry.LogonType)" -ForegroundColor Yellow -NoNewline
                Write-Host "  Proc=" -ForegroundColor Gray -NoNewline
                Write-Host "$processDisplay" -ForegroundColor Magenta -NoNewline
                Write-Host "  Auth=" -ForegroundColor Gray -NoNewline
                Write-Host "$($entry.AuthPackage)" -ForegroundColor DarkCyan -NoNewline
                if ($logonProcessDisplay) {
                    Write-Host "  LogonProcess=" -ForegroundColor Gray -NoNewline
                    Write-Host "$logonProcessDisplay" -ForegroundColor White -NoNewline
                }
                Write-Host "  Status=" -ForegroundColor Gray -NoNewline
                Write-Host "$(Resolve-SubStatus $displayHex)" -ForegroundColor Red
            }

            if ($filtered4625.Count -eq 0) {
                Write-Info "No 4625 events for $AccountName on $SourceMachine"
            } else {
                Write-Detail "Failed logons found" "$($filtered4625.Count)"
            }
        }

    # --- 4648: Explicit credential logons ---
    Write-Info "Explicit credential logons (4648) on $SourceMachine ..."
    $events4648 = @(Get-AccountScopedEvents -ComputerName $SourceMachine `
        -EventId 4648 `
        -SearchStart $SearchStart `
        -SearchEnd $SearchEnd `
        -SearchNames $Script:SearchNames `
        -FieldName 'TargetUserName' `
        -QueryLabel '4648 source-side exact account match' `
        -MaxEvents $MaxEvents `
        -RemoteCredential $sourceRemoteCredential `
        -UseWinRmXml:$useWinRmXmlEventQueries `
        -UseExactXPath)
    $filtered4648 = [System.Collections.Generic.List[object]]::new()
    foreach ($evt in $events4648) {
        $evtFields = Get-EventFieldBag -Event $evt
        if (Test-AccountMatch $evtFields['TargetUserName'] $AccountName) {
            [void]$filtered4648.Add([PSCustomObject]@{
                Event      = $evt
                TimeCreated = $evt.TimeCreated
                Fields     = $evtFields
            })
        }
    }
    if ($filtered4648.Count -gt 0) {
        $sourceEventsCollected = $true
    }

    $correlationEvents4648 = @()
    $correlationEventKeys4648 = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $correlationEventsWithoutKey4648 = [System.Collections.Generic.List[object]]::new()
    $relevantFailureTimes = [System.Collections.Generic.List[datetime]]::new()
    $map4688 = @{}
    $map4624 = @{}
    $liveProcessSnapshotMap = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $historicalLineageCache = @{}
    $liveLineageCache = @{}
    $processCreationLookupMaxEvents = 500
    $matched4688CommandLineCount = 0
    $matched4688ParentCount = 0
    $matchedLiveSnapshotParentCount = 0

    if ($filtered4648.Count -gt 0) {
        $correlationWindowSec = 10
        $isSourceLocalForCorrelation = Test-IsLocalComputer $SourceMachine

        foreach ($failure in @($Script:Findings.SourceFailedLogons)) {
            if ($failure.PSObject.Properties['SourceMachine'] -and
                $failure.SourceMachine -and
                ((Test-SourceNameMatch $failure.SourceMachine $SourceMachine) -or
                 ($isSourceLocalForCorrelation -and (Test-IsLocalComputer $failure.SourceMachine)))) {
                [void]$relevantFailureTimes.Add($failure.TimeCreated)
            }
        }
        foreach ($failure in @($Script:Findings.DCFailedLogons)) {
            $matchesSource = $false
            if ($failure.PSObject.Properties['WorkstationName'] -and
                $failure.WorkstationName -and
                (Test-SourceNameMatch $failure.WorkstationName $SourceMachine)) {
                $matchesSource = $true
            } elseif ($failure.PSObject.Properties['SourceIP'] -and
                      $failure.SourceIP -and
                      ((Test-SourceNameMatch $failure.SourceIP $SourceMachine) -or
                       ($isSourceLocalForCorrelation -and (Test-IsLocalComputer $failure.SourceIP)))) {
                $matchesSource = $true
            }
            if ($matchesSource) {
                [void]$relevantFailureTimes.Add($failure.TimeCreated)
            }
        }
        foreach ($failure in @($Script:Findings.NTLMFailures)) {
            if ($failure.PSObject.Properties['SourceWorkstation'] -and
                $failure.SourceWorkstation -and
                ((Test-SourceNameMatch $failure.SourceWorkstation $SourceMachine) -or
                 ($isSourceLocalForCorrelation -and (Test-IsLocalComputer $failure.SourceWorkstation)))) {
                [void]$relevantFailureTimes.Add($failure.TimeCreated)
            }
        }
        foreach ($failure in @($Script:Findings.KerberosFailures)) {
            if ($failure.PSObject.Properties['ClientAddress'] -and
                $failure.ClientAddress -and
                ((Test-SourceNameMatch $failure.ClientAddress $SourceMachine) -or
                 ($isSourceLocalForCorrelation -and (Test-IsLocalComputer $failure.ClientAddress)))) {
                [void]$relevantFailureTimes.Add($failure.TimeCreated)
            }
        }

        if ($relevantFailureTimes.Count -gt 0) {
            # Use a sorted sliding window instead of scanning every failure time
            # for every 4648 event. This preserves the same +/- window semantics
            # while avoiding quadratic slowdown on high-volume sources.
            $sortedFailureTimes = @($relevantFailureTimes | Sort-Object -Unique)
            $sortedCredEvents = @($filtered4648 | Sort-Object TimeCreated)
            $failureIndex = 0
            $matchedCredEvents = [System.Collections.Generic.List[object]]::new()

            foreach ($credEvtMatch in $sortedCredEvents) {
                $credEvt = $credEvtMatch.Event
                if (-not ($credEvt.PSObject.Properties['TimeCreated']) -or -not $credEvt.TimeCreated) {
                    continue
                }

                $windowStart = $credEvt.TimeCreated.AddSeconds(-$correlationWindowSec)
                $windowEnd = $credEvt.TimeCreated.AddSeconds($correlationWindowSec)

                while ($failureIndex -lt $sortedFailureTimes.Count -and $sortedFailureTimes[$failureIndex] -lt $windowStart) {
                    $failureIndex++
                }

                if ($failureIndex -lt $sortedFailureTimes.Count -and $sortedFailureTimes[$failureIndex] -le $windowEnd) {
                    [void]$matchedCredEvents.Add($credEvtMatch)
                }
            }

            $correlationEvents4648 = @($matchedCredEvents)
        } else {
            $correlationEvents4648 = @($filtered4648)
        }

        foreach ($correlatedEvtMatch in $correlationEvents4648) {
            $correlatedEvt = $correlatedEvtMatch.Event
            $correlatedEvtKey = Get-UniqueEventRecordKey $correlatedEvt
            if ($correlatedEvtKey) {
                [void]$correlationEventKeys4648.Add($correlatedEvtKey)
            } else {
                [void]$correlationEventsWithoutKey4648.Add($correlatedEvtMatch)
            }
        }

        if ($correlationEvents4648.Count -lt $filtered4648.Count) {
            Write-Verbose "Phase 4: limiting 4688/4624 enrichment to $($correlationEvents4648.Count) of $($filtered4648.Count) explicit credential events that align with known failures on $SourceMachine"
        }

        $eventsForEnrichment = @(
            if ($relevantFailureTimes.Count -gt 0) {
                $correlationEvents4648
            } else {
                $filtered4648
            }
        )

        if ($eventsForEnrichment.Count -gt 0) {
            $minTime = ($eventsForEnrichment | Measure-Object -Property TimeCreated -Minimum).Minimum.AddMinutes(-60)
            $processCreationTargets = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::OrdinalIgnoreCase)
            $processCreationPidTargets = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::OrdinalIgnoreCase)
            foreach ($enrichmentEvtMatch in $eventsForEnrichment) {
                $enrichmentEvt = $enrichmentEvtMatch.Event
                $enrichmentEvtFields = $enrichmentEvtMatch.Fields
                $targetProcId = $enrichmentEvtFields['ProcessId']
                $targetProcName = $enrichmentEvtFields['ProcessName']
                if (-not $targetProcId -or $targetProcId -eq '-' -or $targetProcId -eq '0x0') { continue }
                if ([string]::IsNullOrWhiteSpace($targetProcName) -or $targetProcName -eq '-') { continue }
                if (-not $enrichmentEvt.TimeCreated) { continue }

                $targetKey = "$targetProcId`n$targetProcName"
                if (-not $processCreationTargets.ContainsKey($targetKey)) {
                    $processCreationTargets[$targetKey] = [PSCustomObject]@{
                        ProcessId   = $targetProcId
                        ProcessName = $targetProcName
                        LatestSeen  = $enrichmentEvt.TimeCreated
                    }
                } elseif ($enrichmentEvt.TimeCreated -gt $processCreationTargets[$targetKey].LatestSeen) {
                    $processCreationTargets[$targetKey].LatestSeen = $enrichmentEvt.TimeCreated
                }

                if (-not $processCreationPidTargets.ContainsKey($targetProcId)) {
                    $processCreationPidTargets[$targetProcId] = [PSCustomObject]@{
                        ProcessId  = $targetProcId
                        LatestSeen = $enrichmentEvt.TimeCreated
                    }
                } elseif ($enrichmentEvt.TimeCreated -gt $processCreationPidTargets[$targetProcId].LatestSeen) {
                    $processCreationPidTargets[$targetProcId].LatestSeen = $enrichmentEvt.TimeCreated
                }
            }

            if ($processCreationPidTargets.Count -gt 0) {
                $historical4688Transport = Get-Historical4688CorrelationTransportDecision -SourceName $SourceMachine -UseWinRmXml:$useWinRmXmlEventQueries
                if ($historical4688Transport.Skip) {
                    $queryCount = $processCreationPidTargets.Count
                    $queryWord = if ($queryCount -eq 1) { 'query' } else { 'queries' }
                    Write-Verbose "Phase 4: skipping $queryCount historical 4688 prior-creation candidate $queryWord on $SourceMachine because $($historical4688Transport.Message)"
                } else {
                Write-Verbose "Correlating $($processCreationPidTargets.Count) unique ProcessIds with prior 4688 creation candidates..."
                foreach ($creationPidTarget in $processCreationPidTargets.Values) {
                    $events4688 = @(Get-RemoteWinEvent -ComputerName $SourceMachine -RemoteCredential $sourceRemoteCredential -MaxEvents $processCreationLookupMaxEvents -UseWinRmXml:$useWinRmXmlEventQueries -FilterHashtable @{
                        LogName = 'Security'
                        Id      = 4688
                        EndTime = $creationPidTarget.LatestSeen
                        Data    = @($creationPidTarget.ProcessId)
                    } -QueryDescription "4688 prior creation candidates PID=$($creationPidTarget.ProcessId)")
                    foreach ($e88 in @($events4688 | Sort-Object TimeCreated)) {
                        $e88Fields = Get-EventFieldBag -Event $e88
                        $newProcId = $e88Fields['NewProcessId']
                        $newProcName = $e88Fields['NewProcessName']
                        if (-not $newProcId -or [string]::IsNullOrWhiteSpace($newProcName) -or $newProcName -eq '-') { continue }

                        $targetKey = "$newProcId`n$newProcName"
                        if (-not $processCreationTargets.ContainsKey($targetKey)) { continue }
                        if (-not $e88.TimeCreated -or $e88.TimeCreated -gt $processCreationTargets[$targetKey].LatestSeen) { continue }

                        if (-not $map4688.ContainsKey($targetKey)) {
                            $map4688[$targetKey] = [System.Collections.Generic.List[object]]::new()
                        }
                        [void]$map4688[$targetKey].Add([PSCustomObject]@{
                            TimeCreated       = $e88.TimeCreated
                            CommandLine       = $e88Fields['CommandLine']
                            ParentProcessName = $e88Fields['ParentProcessName']
                            ParentProcessId   = $e88Fields['ProcessId']
                        })
                    }
                }
                }
            }

            if ($winRmSessionUsable) {
                $snapshotPaths = @(Get-DistinctCaseInsensitiveStrings @($eventsForEnrichment |
                    ForEach-Object { $_.Fields['ProcessName'] } |
                    Where-Object { $_ -and $_ -ne '-' }))
                if ($snapshotPaths.Count -gt 0) {
                    Write-Verbose "Phase 4: capturing live process ancestry for $($snapshotPaths.Count) executable path(s) on $SourceMachine"
                    $liveProcessSnapshots = @(Get-LiveProcessSnapshotByPath -ComputerName $SourceMachine -Credential $sourceRemoteCredential -ProcessPaths $snapshotPaths)
                    foreach ($snapshotGroup in @($liveProcessSnapshots | Group-Object ProcessPath)) {
                        $snapshotRows = @($snapshotGroup.Group)
                        if ($snapshotRows.Count -eq 0) { continue }

                        $distinctParentNames = @(Get-DistinctCaseInsensitiveStrings @($snapshotRows | ForEach-Object { $_.ParentProcessName }))
                        if ($distinctParentNames.Count -ne 1) { continue }

                        $distinctParentIds = @($snapshotRows |
                            ForEach-Object { $_.ParentProcessId } |
                            Where-Object { $null -ne $_ } |
                            Sort-Object -Unique)

                        $liveProcessSnapshotMap[$snapshotGroup.Name] = [PSCustomObject]@{
                            ParentProcessName = $distinctParentNames[0]
                            ParentProcessId   = if ($snapshotRows.Count -eq 1 -and $distinctParentIds.Count -eq 1) { $distinctParentIds[0] } else { $null }
                            LiveProcessCount  = $snapshotRows.Count
                        }
                    }
                }
            }
            
            $uniqueGuids = @($eventsForEnrichment | ForEach-Object { $_.Fields['LogonGuid'] } | Where-Object { $_ -and $_ -ne '{00000000-0000-0000-0000-000000000000}' } | Sort-Object -Unique)
            if ($uniqueGuids.Count -gt 0) {
                Write-Verbose "Correlating $($uniqueGuids.Count) unique LogonGuids with 4624 events..."
                for ($i = 0; $i -lt $uniqueGuids.Count; $i += 50) {
                    $batch = @($uniqueGuids | Select-Object -Skip $i -First 50)
                    $events4624 = @(Get-RemoteWinEvent -ComputerName $SourceMachine -RemoteCredential $sourceRemoteCredential -MaxEvents $MaxEvents -UseWinRmXml:$useWinRmXmlEventQueries -FilterHashtable @{
                        LogName = 'Security'
                        Id = 4624
                        StartTime = $minTime
                        EndTime = $SearchEnd
                        Data = $batch
                    })
                    foreach ($e24 in $events4624) {
                        $e24Fields = Get-EventFieldBag -Event $e24
                        $guid = $e24Fields['LogonGuid']
                        if ($guid -and -not $map4624.ContainsKey($guid)) {
                            $ip = $e24Fields['IpAddress']
                            $lt = $e24Fields['LogonType']
                            if ($ip -and $ip -ne '-') {
                                $map4624[$guid] = "Type $lt from $ip"
                            } else {
                                $map4624[$guid] = "Type $lt (local)"
                            }
                        }
                    }
                }
            }
        } elseif ($relevantFailureTimes.Count -gt 0) {
            Write-Verbose "Phase 4: no explicit credential events aligned with known failures on $SourceMachine; skipping 4688/4624 enrichment"
        }
    }

    foreach ($evtMatch in $filtered4648) {
        $evt = $evtMatch.Event
        $evtFields = $evtMatch.Fields
        $procId = $evtFields['ProcessId']
        $guid = $evtFields['LogonGuid']
        $procName = $evtFields['ProcessName']
        $originalProcName = $procName
        $evtRecordKey = Get-UniqueEventRecordKey $evt
        $credIsFailureCorrelated = if ($relevantFailureTimes.Count -eq 0) {
            $true
        } elseif ($evtRecordKey) {
            $correlationEventKeys4648.Contains($evtRecordKey)
        } else {
            $correlationEventsWithoutKey4648 -contains $evtMatch
        }
        
        $cmdLine = $null
        $parentProcessName = $null
        $parentProcessId = $null
        $parentEvidenceType = $null
        $parentEvidenceDetail = $null
        $historicalParentReferenceTime = $null
        $processLineageDisplay = $null
        $processLineageEvidenceMode = $null
        $processLineageStopReason = $null
        $processCreationKey = if ($procId -and $originalProcName -and $originalProcName -ne '-') { "$procId`n$originalProcName" } else { $null }
        if ($processCreationKey -and $map4688.ContainsKey($processCreationKey)) {
            $candidate4688 = @($map4688[$processCreationKey] | Where-Object {
                $_.TimeCreated -and
                $_.TimeCreated -le $evt.TimeCreated -and
                ($_.CommandLine -or $_.ParentProcessName)
            } | Sort-Object @{
                Expression = { $_.TimeCreated }
                Descending = $true
            } | Select-Object -First 1)
            if ($candidate4688.Count -gt 0) {
                $cmdLine = $candidate4688[0].CommandLine
                $parentProcessName = $candidate4688[0].ParentProcessName
                $parentProcessId = $candidate4688[0].ParentProcessId
                if ($cmdLine -or $parentProcessName) {
                    $parentEvidenceType = 'Historical4688'
                    $parentEvidenceDetail = 'prior retained 4688 creation event'
                }
                if ($candidate4688[0].TimeCreated) {
                    $historicalParentReferenceTime = $candidate4688[0].TimeCreated.AddMilliseconds(-1)
                }
                if ($cmdLine) { $matched4688CommandLineCount++ }
                if ($parentProcessName) { $matched4688ParentCount++ }
            }
        }
        if (-not $parentProcessName -and $originalProcName -and $liveProcessSnapshotMap.ContainsKey($originalProcName)) {
            $liveSnapshot = $liveProcessSnapshotMap[$originalProcName]
            if ($liveSnapshot.ParentProcessName) {
                $parentProcessName = $liveSnapshot.ParentProcessName
                $parentProcessId = $liveSnapshot.ParentProcessId
                $parentEvidenceType = 'LiveProcessSnapshot'
                $parentEvidenceDetail = if ($liveSnapshot.LiveProcessCount -gt 1) {
                    "$($liveSnapshot.LiveProcessCount) current matching processes share the same parent"
                } else {
                    'single current matching process snapshot'
                }
                $matchedLiveSnapshotParentCount++
            }
        }

        if ($DeepProcessLineage -and $credIsFailureCorrelated -and $parentProcessName -and $parentProcessName -ne '-') {
            $normalizedChildProcessName = if ($originalProcName -and $originalProcName -ne '-') {
                Get-NormalizedProcessDisplayName -ProcessName $originalProcName -ShowFullProcessPath:$ShowFullProcessPath
            } else {
                $null
            }
            $normalizedImmediateParentName = Get-NormalizedProcessDisplayName -ProcessName $parentProcessName -ShowFullProcessPath:$ShowFullProcessPath

            if ($normalizedChildProcessName -and $normalizedImmediateParentName) {
                if ($parentEvidenceType -eq 'Historical4688') {
                    $historicalChain = [System.Collections.Generic.List[string]]::new()
                    [void]$historicalChain.Add($normalizedChildProcessName)
                    [void]$historicalChain.Add($normalizedImmediateParentName)

                    $remainingHistoricalHops = [math]::Max($LineageMaxDepth - 1, 0)
                    $boundaryProcessName = $parentProcessName
                    $historicalResult = $null
                    if ($remainingHistoricalHops -gt 0 -and
                        -not [string]::IsNullOrWhiteSpace($parentProcessId) -and
                        $historicalParentReferenceTime) {
                        $historicalCacheKey = "$parentProcessId`n$parentProcessName`n$($historicalParentReferenceTime.ToUniversalTime().Ticks)`n$remainingHistoricalHops"
                        if (-not $historicalLineageCache.ContainsKey($historicalCacheKey)) {
                            $historicalLineageCache[$historicalCacheKey] = Get-Historical4688LineageChain `
                                -ComputerName $SourceMachine `
                                -RemoteCredential $sourceRemoteCredential `
                                -UseWinRmXml:$useWinRmXmlEventQueries `
                                -SeedProcessId $parentProcessId `
                                -SeedProcessName $parentProcessName `
                                -ReferenceTime $historicalParentReferenceTime `
                                -MaxDepth $remainingHistoricalHops
                        }
                        $historicalResult = $historicalLineageCache[$historicalCacheKey]
                        foreach ($lineageRow in @($historicalResult.Rows)) {
                            if ($lineageRow.ParentProcessName -and $lineageRow.ParentProcessName -ne '-') {
                                [void]$historicalChain.Add((Get-NormalizedProcessDisplayName -ProcessName $lineageRow.ParentProcessName -ShowFullProcessPath:$ShowFullProcessPath))
                            }
                        }
                        if ($historicalResult.BoundaryProcessName) {
                            $boundaryProcessName = $historicalResult.BoundaryProcessName
                        }
                        if ($historicalResult.StopReason) {
                            $processLineageStopReason = $historicalResult.StopReason
                        }
                    }

                    $processLineageDisplay = Format-ProcessLineageDisplay -HistoricalChain @($historicalChain)
                    $appendedLiveSuffix = $false
                    $remainingLiveHops = [math]::Max($LineageMaxDepth - ($historicalChain.Count - 1), 0)
                    if ($winRmSessionUsable -and $remainingLiveHops -gt 0 -and -not [string]::IsNullOrWhiteSpace($boundaryProcessName)) {
                        $liveCacheKey = "$boundaryProcessName`n$remainingLiveHops"
                        if (-not $liveLineageCache.ContainsKey($liveCacheKey)) {
                            $liveLineageCache[$liveCacheKey] = Get-LiveProcessLineageChain `
                                -ComputerName $SourceMachine `
                                -Credential $sourceRemoteCredential `
                                -SeedProcessName $boundaryProcessName `
                                -MaxDepth $remainingLiveHops
                        }
                        $liveResult = $liveLineageCache[$liveCacheKey]
                        $liveChain = @($liveResult.Rows | ForEach-Object {
                                Get-NormalizedProcessDisplayName -ProcessName $_.ProcessName -ShowFullProcessPath:$ShowFullProcessPath
                            })
                        $mergedLineageDisplay = Format-ProcessLineageDisplay -HistoricalChain @($historicalChain) -LiveChain $liveChain
                        if ($mergedLineageDisplay) {
                            $historyTail = $historicalChain[$historicalChain.Count - 1]
                            if ($liveChain.Count -gt 1 -and $liveChain[0] -ieq $historyTail) {
                                $processLineageDisplay = $mergedLineageDisplay
                                $appendedLiveSuffix = $true
                                if ($liveResult.StopReason) {
                                    $processLineageStopReason = $liveResult.StopReason
                                }
                            }
                        } elseif (-not $processLineageStopReason -and $liveResult.StopReason) {
                            $processLineageStopReason = $liveResult.StopReason
                        }
                    }

                    if ($processLineageDisplay) {
                        $processLineageEvidenceMode = if ($appendedLiveSuffix) {
                            'Historical4688->LiveProcessSnapshot'
                        } else {
                            'Historical4688'
                        }
                    } elseif (-not $processLineageStopReason) {
                        $processLineageStopReason = 'ImmediateParentOnly'
                    }
                } elseif ($parentEvidenceType -eq 'LiveProcessSnapshot' -and $originalProcName -and $originalProcName -ne '-') {
                    $liveCacheKey = "$originalProcName`n$LineageMaxDepth"
                    if (-not $liveLineageCache.ContainsKey($liveCacheKey)) {
                        $liveLineageCache[$liveCacheKey] = Get-LiveProcessLineageChain `
                            -ComputerName $SourceMachine `
                            -Credential $sourceRemoteCredential `
                            -SeedProcessName $originalProcName `
                            -MaxDepth $LineageMaxDepth
                    }
                    $liveResult = $liveLineageCache[$liveCacheKey]
                    $liveChain = @($liveResult.Rows | ForEach-Object {
                            Get-NormalizedProcessDisplayName -ProcessName $_.ProcessName -ShowFullProcessPath:$ShowFullProcessPath
                        })
                    $processLineageDisplay = Format-ProcessLineageDisplay -LiveChain $liveChain
                    if ($processLineageDisplay) {
                        $processLineageEvidenceMode = 'LiveProcessSnapshot'
                    }
                    if ($liveResult.StopReason) {
                        $processLineageStopReason = $liveResult.StopReason
                    } elseif (-not $processLineageDisplay) {
                        $processLineageStopReason = 'ImmediateParentOnly'
                    }
                }
            }
        }

        $origin  = if ($guid -and $map4624.ContainsKey($guid)) { $map4624[$guid] } else { $null }
        
        if ($cmdLine -and $cmdLine -ne '') {
            $procName = "$procName $cmdLine"
        }

        $entry = [PSCustomObject]@{
            TimeCreated      = $evt.TimeCreated
            SourceMachine    = $SourceMachine
            AccountUsed      = $evtFields['TargetUserName']
            AccountRunningAs = $evtFields['SubjectUserName']
            TargetServer     = $evtFields['TargetServerName']
            ProcessName      = $procName
            ParentProcessName = $parentProcessName
            ParentProcessId  = $parentProcessId
            ParentEvidenceType = $parentEvidenceType
            ParentEvidenceDetail = $parentEvidenceDetail
            ProcessLineageDisplay = $processLineageDisplay
            ProcessLineageEvidenceMode = $processLineageEvidenceMode
            ProcessLineageStopReason = $processLineageStopReason
            ProcessId        = $procId
            LogonOrigin      = $origin
            FailureCorrelated = [bool]$credIsFailureCorrelated
        }
        [void]$Script:Findings.ExplicitCredLogons.Add($entry)
        if ($entry.ProcessName -and $entry.ProcessName -ne '-' -and $entry.ProcessName -ne '' -and $entry.FailureCorrelated) {
            $sourceProcessFound = $true
        }
    }
    if ($map4688.Count -gt 0) {
        Write-Verbose "Phase 4: 4688 prior-creation enrichment matched command line for $matched4688CommandLineCount and historical parent process for $matched4688ParentCount of $($filtered4648.Count) explicit credential events on $SourceMachine"
    }
    if ($matchedLiveSnapshotParentCount -gt 0) {
        Write-Verbose "Phase 4: live process ancestry snapshot matched parent process for $matchedLiveSnapshotParentCount explicit credential events on $SourceMachine"
    }
    if ($filtered4648.Count -gt 0) {
        Write-Detail "Explicit credential logons (4648)" "$($filtered4648.Count)"
    }

    # --- 4624: Successful logons (baseline, if requested) ---
    if ($IncludeSuccessEvents) {
        Write-Info "Successful logons (4624) on $SourceMachine ..."
        $events4624 = @(Get-RemoteWinEvent -ComputerName $SourceMachine -RemoteCredential $sourceRemoteCredential -MaxEvents $MaxEvents -UseWinRmXml:$useWinRmXmlEventQueries -FilterHashtable @{
            LogName   = 'Security'
            Id        = 4624
            StartTime = $SearchStart
            EndTime   = $SearchEnd
            Data      = $Script:SearchNames
        })
        $filtered4624 = [System.Collections.Generic.List[object]]::new()
        foreach ($evt in $events4624) {
            $evtFields = Get-EventFieldBag -Event $evt
            if (Test-AccountMatch $evtFields['TargetUserName'] $AccountName) {
                [void]$filtered4624.Add([PSCustomObject]@{
                    Event      = $evt
                    TimeCreated = $evt.TimeCreated
                    Fields     = $evtFields
                })
            }
        }
        foreach ($evtMatch in $filtered4624) {
            $evt = $evtMatch.Event
            $evtFields = $evtMatch.Fields
            $entry = [PSCustomObject]@{
                TimeCreated   = $evt.TimeCreated
                SourceMachine = $SourceMachine
                Account       = $evtFields['TargetUserName']
                LogonType     = $evtFields['LogonType']
                LogonTypeName = (Resolve-LogonType $evtFields['LogonType'])
                ProcessName   = $evtFields['ProcessName']
                AuthPackage   = $evtFields['AuthenticationPackageName']
                SourceIP      = $evtFields['IpAddress']
            }
            [void]$Script:Findings.SourceSuccessLogons.Add($entry)
        }
        if ($filtered4624.Count -gt 0) {
            $sourceEventsCollected = $true
            Write-Detail "Successful logons (4624)" "$($filtered4624.Count)"
        }
    }
        $phase4Evidence.SourceEventsCollected = $sourceEventsCollected
        $phase4Evidence.SourceProcessIdentified = [bool]($phase4Evidence.SourceProcessIdentified -or $sourceProcessFound)
        Update-SourceEvidenceMode -SourceName $phase4Evidence.SourceName
    } # end if ($canQueryEvents)
    Stop-OpTimer
}


# ============================================================================
#  PHASE 5 -- ENUMERATE COMPONENTS ON SOURCE MACHINES
# ============================================================================

Write-Phase "5/7" "Enumerating services, tasks, IIS pools, and credentials on source machines"

foreach ($SourceMachine in $ResolvedSources) {

    Start-OpTimer "Phase 5: $SourceMachine"
    $phase5Evidence = Get-SourceEvidenceEntry -SourceName $SourceMachine -Create
    $taskArtifactsFound = $false
    $serviceArtifactsFound = $false
    $iisArtifactsFound = $false
    $credArtifactsFound = $false
    $sourceCredentialRoute = Get-SourceCredentialRoute -SourceName $SourceMachine `
        -GlobalCredential $Credential `
        -DefaultSourceCredential $SourceCredential `
        -SourceCredentialOverrides $Script:SourceCredentialOverrides
    $sourceRemoteCredential = $sourceCredentialRoute.Credential

    # Display label with annotation for localhost / local DC
    $sourceLabel = $SourceMachine
    if (Test-IsLocalComputer $SourceMachine) {
        $sourceLabel = "$SourceMachine  (this DC)"
    }

    Write-Host ""
    Write-Host "    -- $sourceLabel --" -ForegroundColor Cyan
    if ($sourceCredentialRoute.CredentialUserName) {
        Write-Verbose "Source credential route for ${SourceMachine}: $($sourceCredentialRoute.RouteLabel) [$($sourceCredentialRoute.CredentialUserName)]"
    } else {
        Write-Verbose "Source credential route for ${SourceMachine}: $($sourceCredentialRoute.RouteLabel)"
    }

    if (-not (Test-RemoteAccess -ComputerName $SourceMachine -RemoteCredential $sourceRemoteCredential)) {
        Write-Fail "Cannot reach $SourceMachine -- skipping"
        Stop-OpTimer
        continue
    }

    $invokeCommandState = Get-SourceAccessCapabilityState -SourceName $SourceMachine -Capability 'InvokeCommand'

    # --- Scheduled Tasks ---
    Write-Info "Scheduled tasks running as $AccountName ..."
    $tasksQueried = $false   # Did any query method succeed (even with 0 results)?
    $iisQueried = $false
    $credQueried = $false
    # Normalize localhost addresses
    $remoteName = $SourceMachine
    if (Test-IsLocalComputer $remoteName) {
        $remoteName = $env:COMPUTERNAME
    }

    # Method 1: Invoke-Command (WinRM) -- richest output
    if (($Script:RemoteAccessMethod -eq 'WinRM' -or $Script:RemoteAccessMethod -eq 'Local') -and
        -not ($invokeCommandState.Known -and $invokeCommandState.Usable -eq $false)) {
        try {
            $remoteParams = @{ ComputerName = $remoteName; ErrorAction = 'Stop' }
            if ($sourceRemoteCredential) { $remoteParams['Credential'] = $sourceRemoteCredential }

            $tasks = Invoke-Command @remoteParams -ScriptBlock {
                param($Acct)
                Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object {
                    $_.Principal.UserId -and $_.Principal.UserId -like "*$Acct*"
                } | ForEach-Object {
                    [PSCustomObject]@{
                        TaskName  = $_.TaskName
                        TaskPath  = $_.TaskPath
                        State     = $_.State.ToString()
                        RunAs     = $_.Principal.UserId
                        LogonType = $_.Principal.LogonType.ToString()
                        LastRun   = (Get-ScheduledTaskInfo -TaskName $_.TaskName -TaskPath $_.TaskPath -ErrorAction SilentlyContinue).LastRunTime
                        NextRun   = (Get-ScheduledTaskInfo -TaskName $_.TaskName -TaskPath $_.TaskPath -ErrorAction SilentlyContinue).NextRunTime
                        LastResult = (Get-ScheduledTaskInfo -TaskName $_.TaskName -TaskPath $_.TaskPath -ErrorAction SilentlyContinue).LastTaskResult
                    }
                }
            } -ArgumentList $AccountName

            foreach ($task in $tasks) {
                $task | Add-Member -NotePropertyName SourceMachine -NotePropertyValue $SourceMachine -Force
                [void]$Script:Findings.ScheduledTasks.Add($task)
                $taskArtifactsFound = $true
                Write-Warn "FOUND TASK: $($task.TaskPath)$($task.TaskName)  State=$($task.State)  RunAs=$($task.RunAs)"
                if ($task.LastRun)  { Write-Detail "  Last run"  "$((Convert-TzTime $task.LastRun).ToString()) $Script:TzAbbrev" }
                if ($task.NextRun)  { Write-Detail "  Next run"  "$((Convert-TzTime $task.NextRun).ToString()) $Script:TzAbbrev" }
                if ($task.LastResult -and $task.LastResult -ne 0) {
                    Write-Fail "  Last result: $($task.LastResult) (non-zero = failure)"
                }
            }
            if (-not (Test-IsLocalComputer $SourceMachine)) {
                Set-SourceAccessCapabilityState -SourceName $SourceMachine -Capability 'InvokeCommand' -Usable $true
            }
            $tasksQueried = $true
            if (-not $tasks) { Write-Info "No scheduled tasks found running as $AccountName" }
        } catch {
            if (-not (Test-IsLocalComputer $SourceMachine) -and (Test-IsTransportBlockingErrorMessage $_.Exception.Message)) {
                Set-SourceAccessCapabilityState -SourceName $SourceMachine -Capability 'InvokeCommand' -Usable $false -FailureReason $_.Exception.Message
                $invokeCommandState = Get-SourceAccessCapabilityState -SourceName $SourceMachine -Capability 'InvokeCommand'
            }
            Write-Verbose "WinRM task query failed on ${SourceMachine}: $($_.Exception.Message)"
        }
    } elseif ($invokeCommandState.Known -and $invokeCommandState.Usable -eq $false) {
        Write-Verbose "Skipping WinRM task query on ${SourceMachine}: Invoke-Command access already failed earlier in this run. $($invokeCommandState.FailureReason)"
    }

    # Method 2: schtasks.exe /s (RPC/DCOM) -- fallback when WinRM is unavailable
    $rpcAvailable = $ProbeAllSources -or -not $Script:SourceAccessCache.ContainsKey($SourceMachine) -or $Script:SourceAccessCache[$SourceMachine].RPC
    if (-not $tasksQueried -and -not (Test-IsLocalComputer $SourceMachine) -and $rpcAvailable) {
        if (-not $sourceCredentialRoute.AllowsSchtasksRpcFallback) {
            Write-Warn "Scheduled task RPC fallback skipped on $SourceMachine because schtasks.exe /query /s cannot use the configured $($sourceCredentialRoute.RouteLabel) PSCredential ($($sourceCredentialRoute.CredentialUserName)) non-interactively. Enable WinRM on the host or run the script under a token that already has remote task access."
        } else {
        try {
            Write-Verbose "Trying schtasks.exe (RPC) for task enumeration on $SourceMachine"
            $schtasksOutput = & schtasks.exe /query /s $remoteName /fo CSV /v 2>&1
            if ($LASTEXITCODE -eq 0 -and $schtasksOutput) {
                $csvData = $schtasksOutput | ConvertFrom-Csv -ErrorAction SilentlyContinue
                $matchingTasks = @($csvData | Where-Object {
                    $_.'Run As User' -and $_.'Run As User' -like "*$AccountName*"
                })
                foreach ($csvTask in $matchingTasks) {
                    $task = [PSCustomObject]@{
                        TaskName      = $csvTask.TaskName
                        TaskPath      = ''
                        State         = $csvTask.Status
                        RunAs         = $csvTask.'Run As User'
                        LogonType     = 'N/A (via schtasks)'
                        LastRun       = $csvTask.'Last Run Time'
                        NextRun       = $csvTask.'Next Run Time'
                        LastResult    = $csvTask.'Last Result'
                        SourceMachine = $SourceMachine
                    }
                    [void]$Script:Findings.ScheduledTasks.Add($task)
                    $taskArtifactsFound = $true
                    Write-Warn "FOUND TASK (via RPC): $($task.TaskName)  State=$($task.State)  RunAs=$($task.RunAs)"
                }
                $tasksQueried = $true
                if ($matchingTasks.Count -eq 0) { Write-Info "No scheduled tasks found running as $AccountName" }
            } else {
                Write-Verbose "schtasks.exe returned exit code $LASTEXITCODE on $SourceMachine"
            }
        } catch {
            Write-Verbose "schtasks.exe query failed on ${SourceMachine}: $($_.Exception.Message)"
        }
        }
    }
    if (-not $tasksQueried) {
        Write-Warn "Could not enumerate scheduled tasks on $SourceMachine (query failed -- check access/connectivity)"
    }

    # --- Windows Services ---
    Write-Info "Windows services running as $AccountName ..."
    $servicesFound = $false
    # Method 1: Get-CimInstance (prefers WinRM/WS-Man, modern)
    if (($Script:RemoteAccessMethod -eq 'WinRM' -or $Script:RemoteAccessMethod -eq 'Local') -and
        -not ($invokeCommandState.Known -and $invokeCommandState.Usable -eq $false)) {
        $cimSession = $null
        try {
            $cimParams = @{ ClassName = 'Win32_Service'; ComputerName = $remoteName; ErrorAction = 'Stop' }
            if ($sourceRemoteCredential) {
                $cimSession = New-CimSession -ComputerName $remoteName -Credential $sourceRemoteCredential -ErrorAction Stop
                $cimParams = @{ ClassName = 'Win32_Service'; CimSession = $cimSession; ErrorAction = 'Stop' }
            }
            $services = Get-CimInstance @cimParams |
                Where-Object { $_.StartName -and $_.StartName -like "*$AccountName*" }
            $servicesFound = $true
            if (-not (Test-IsLocalComputer $SourceMachine)) {
                Set-SourceAccessCapabilityState -SourceName $SourceMachine -Capability 'InvokeCommand' -Usable $true
            }
            if ($cimSession) { Remove-CimSession $cimSession -ErrorAction SilentlyContinue }
        } catch {
            if (-not (Test-IsLocalComputer $SourceMachine) -and (Test-IsTransportBlockingErrorMessage $_.Exception.Message)) {
                Set-SourceAccessCapabilityState -SourceName $SourceMachine -Capability 'InvokeCommand' -Usable $false -FailureReason $_.Exception.Message
                $invokeCommandState = Get-SourceAccessCapabilityState -SourceName $SourceMachine -Capability 'InvokeCommand'
            }
            Write-Verbose "CIM service query failed on ${SourceMachine}: $($_.Exception.Message)"
            if ($cimSession) { Remove-CimSession $cimSession -ErrorAction SilentlyContinue }
        }
    } elseif ($invokeCommandState.Known -and $invokeCommandState.Usable -eq $false) {
        Write-Verbose "Skipping CIM service query on ${SourceMachine}: Invoke-Command/WS-Man access already failed earlier in this run. $($invokeCommandState.FailureReason)"
    }
    # Method 2: Get-WmiObject (DCOM/RPC, legacy -- works without WinRM)
    if (-not $servicesFound -and $rpcAvailable) {
        try {
            $wmiParams = @{
                Class        = 'Win32_Service'
                ComputerName = $remoteName
                ErrorAction  = 'Stop'
            }
            if ($sourceRemoteCredential -and -not (Test-IsLocalComputer $SourceMachine)) {
                $wmiParams['Credential'] = $sourceRemoteCredential
            }
            $services = Get-WmiObject @wmiParams |
                Where-Object { $_.StartName -and $_.StartName -like "*$AccountName*" }
            $servicesFound = $true
            if ($services) { Write-Verbose "Services enumerated via WMI/DCOM (WinRM unavailable)" }
        } catch {
            Write-Warn "Could not enumerate services on ${SourceMachine} (query failed -- check access/connectivity)"
        }
    }
    if ($servicesFound) {
        foreach ($svc in $services) {
            $entry = [PSCustomObject]@{
                SourceMachine = $SourceMachine
                ServiceName   = $svc.Name
                DisplayName   = $svc.DisplayName
                StartName     = $svc.StartName
                State         = $svc.State
                StartMode     = $svc.StartMode
                PathName      = $svc.PathName
            }
            [void]$Script:Findings.Services.Add($entry)
            $serviceArtifactsFound = $true
            Write-Warn "FOUND SERVICE: $($svc.DisplayName)  State=$($svc.State)  StartMode=$($svc.StartMode)"
        }
        if (-not $services) { Write-Info "No services found running as $AccountName" }
    }

    # --- IIS Application Pools (WinRM only -- no DCOM equivalent) ---
    Write-Info "IIS application pools running as $AccountName ..."
    if (($Script:RemoteAccessMethod -eq 'WinRM' -or $Script:RemoteAccessMethod -eq 'Local') -and
        -not ($invokeCommandState.Known -and $invokeCommandState.Usable -eq $false)) {
        $remoteParams = @{ ComputerName = $remoteName; ErrorAction = 'Stop' }
        if ($sourceRemoteCredential) { $remoteParams['Credential'] = $sourceRemoteCredential }
        try {
            $pools = Invoke-Command @remoteParams -ScriptBlock {
                param($Acct)
                if (Get-Module -ListAvailable -Name WebAdministration -ErrorAction SilentlyContinue) {
                    Import-Module WebAdministration -ErrorAction SilentlyContinue
                    Get-ChildItem IIS:\AppPools -ErrorAction SilentlyContinue | Where-Object {
                        $_.processModel.userName -like "*$Acct*"
                    } | ForEach-Object {
                        [PSCustomObject]@{
                            Name     = $_.Name
                            State    = $_.State
                            Identity = $_.processModel.userName
                            Runtime  = $_.managedRuntimeVersion
                        }
                    }
                }
            } -ArgumentList $AccountName

            foreach ($pool in $pools) {
                $pool | Add-Member -NotePropertyName SourceMachine -NotePropertyValue $SourceMachine -Force
                [void]$Script:Findings.IISAppPools.Add($pool)
                $iisArtifactsFound = $true
                Write-Warn "FOUND APP POOL: $($pool.Name)  State=$($pool.State)  Identity=$($pool.Identity)"
            }
            if (-not (Test-IsLocalComputer $SourceMachine)) {
                Set-SourceAccessCapabilityState -SourceName $SourceMachine -Capability 'InvokeCommand' -Usable $true
            }
            $iisQueried = $true
            if (-not $pools) { Write-Info "No IIS app pools found (IIS may not be installed)" }
        } catch {
            if (-not (Test-IsLocalComputer $SourceMachine) -and (Test-IsTransportBlockingErrorMessage $_.Exception.Message)) {
                Set-SourceAccessCapabilityState -SourceName $SourceMachine -Capability 'InvokeCommand' -Usable $false -FailureReason $_.Exception.Message
                $invokeCommandState = Get-SourceAccessCapabilityState -SourceName $SourceMachine -Capability 'InvokeCommand'
            }
            Write-Info "Could not check IIS on ${SourceMachine} (likely not installed)"
        }
    } elseif ($invokeCommandState.Known -and $invokeCommandState.Usable -eq $false) {
        Write-Info "IIS check skipped (WinRM session access already failed earlier in this run)"
    } else {
        Write-Info "IIS check skipped (requires WinRM -- not available on $SourceMachine)"
    }

    # --- Credential Manager (WinRM only -- no DCOM equivalent) ---
    Write-Info "Credential Manager entries for $AccountName ..."
    if (($Script:RemoteAccessMethod -eq 'WinRM' -or $Script:RemoteAccessMethod -eq 'Local') -and
        -not ($invokeCommandState.Known -and $invokeCommandState.Usable -eq $false)) {
        $remoteParams = @{ ComputerName = $remoteName; ErrorAction = 'Stop' }
        if ($sourceRemoteCredential) { $remoteParams['Credential'] = $sourceRemoteCredential }
        try {
            $creds = Invoke-Command @remoteParams -ScriptBlock {
                param($Acct)
                $output = cmdkey /list 2>&1
                $currentTarget = $null
                $currentType   = $null
                $currentUser   = $null
                $results       = @()

                foreach ($line in $output) {
                    if ($line -match 'Target:\s*(.+)') {
                        if ($currentTarget -and $currentUser -like "*$Acct*") {
                            $results += [PSCustomObject]@{
                                Target   = $currentTarget.Trim()
                                Type     = $currentType
                                User     = $currentUser
                            }
                        }
                        $currentTarget = $Matches[1]
                        $currentType   = $null
                        $currentUser   = $null
                    } elseif ($line -match 'Type:\s*(.+)') {
                        $currentType = $Matches[1].Trim()
                    } elseif ($line -match 'User:\s*(.+)') {
                        $currentUser = $Matches[1].Trim()
                    }
                }
                # Don't forget the last entry
                if ($currentTarget -and $currentUser -like "*$Acct*") {
                    $results += [PSCustomObject]@{
                        Target   = $currentTarget.Trim()
                        Type     = $currentType
                        User     = $currentUser
                    }
                }
                $results
            } -ArgumentList $AccountName

            foreach ($cred in $creds) {
                $cred | Add-Member -NotePropertyName SourceMachine -NotePropertyValue $SourceMachine -Force
                [void]$Script:Findings.CredentialEntries.Add($cred)
                $credArtifactsFound = $true
                Write-Warn "FOUND CREDENTIAL: Target=$($cred.Target)  User=$($cred.User)"
            }
            if (-not (Test-IsLocalComputer $SourceMachine)) {
                Set-SourceAccessCapabilityState -SourceName $SourceMachine -Capability 'InvokeCommand' -Usable $true
            }
            $credQueried = $true
            if (-not $creds) { Write-Info "No Credential Manager entries found" }
        } catch {
            if (-not (Test-IsLocalComputer $SourceMachine) -and (Test-IsTransportBlockingErrorMessage $_.Exception.Message)) {
                Set-SourceAccessCapabilityState -SourceName $SourceMachine -Capability 'InvokeCommand' -Usable $false -FailureReason $_.Exception.Message
                $invokeCommandState = Get-SourceAccessCapabilityState -SourceName $SourceMachine -Capability 'InvokeCommand'
            }
            Write-Warn "Could not check Credential Manager on ${SourceMachine} (query failed -- check access/connectivity)"
        }
    } elseif ($invokeCommandState.Known -and $invokeCommandState.Usable -eq $false) {
        Write-Info "Credential Manager check skipped (WinRM session access already failed earlier in this run)"
    } else {
        Write-Info "Credential Manager check skipped (requires WinRM -- not available on $SourceMachine)"
    }
    $phase5Evidence.Phase5QuerySucceeded = [bool]($tasksQueried -or $servicesFound -or $iisQueried -or $credQueried)
    $phase5Evidence.Phase5ArtifactsCollected = [bool]($taskArtifactsFound -or $serviceArtifactsFound -or $iisArtifactsFound -or $credArtifactsFound)
    Update-SourceEvidenceMode -SourceName $phase5Evidence.SourceName
    Stop-OpTimer
}


# ============================================================================
#  LOCKOUT TIMELINE ANALYSIS
# ============================================================================
#  For each lockout event, separate the failed logons that CAUSED the lockout
#  from those that are merely CONSEQUENCES of it (attempts after the account
#  was already locked). Injects explicitly correlated process names from Phase 4.

if ($Script:Findings.LockoutEvents.Count -gt 0) {

    Write-Banner "LOCKOUT TIMELINE ANALYSIS" "Yellow"

    $timelineAnalysis = Get-LockoutTimelineAnalysisData `
        -Findings $Script:Findings `
        -SearchStart $SearchStart `
        -LockoutObservationWindowMin $Script:LockoutObservationWindowMin `
        -LockoutThreshold $Script:LockoutThreshold

    $timelineEntries = @($timelineAnalysis.TimelineEntries)
    $Script:Findings.LockoutTimeline.Clear()
    foreach ($timelineEntry in $timelineEntries) {
        [void]$Script:Findings.LockoutTimeline.Add($timelineEntry)
    }

    $Script:Findings.NetlogonEvidence.Clear()
    $netlogonEvidenceByLockoutTicks = @{}
    if ($CollectNetlogon) {
        $netlogonEvidenceEntries = @(Get-NetlogonEvidenceData `
                -AccountName $AccountName `
                -TimelineEntries $timelineEntries `
                -DefaultDomainController $PDC)
        foreach ($netlogonEvidenceEntry in @($netlogonEvidenceEntries)) {
            [void]$Script:Findings.NetlogonEvidence.Add($netlogonEvidenceEntry)
            $netlogonEvidenceByLockoutTicks[[string]([datetime]$netlogonEvidenceEntry.LockoutTime).Ticks] = $netlogonEvidenceEntry
        }
        $usefulNetlogonCorroborationCount = @($netlogonEvidenceEntries | Where-Object { $_.Verdict -eq 'USEFUL_CORROBORATION' }).Count
        Write-Verbose "Netlogon corroboration: $usefulNetlogonCorroborationCount useful lockout(s) out of $($netlogonEvidenceEntries.Count) collected"
    }

    Write-Verbose "Timeline analysis: $($timelineAnalysis.AllFailureCount) total failure events, $($timelineEntries.Count) lockout events"

    foreach ($timelineEntry in $timelineEntries) {
        $lockoutTime = $timelineEntry.LockoutTime
        $lockoutSource = $timelineEntry.CallerComputer
        $lockoutDomainController = if ($timelineEntry.PSObject.Properties['DomainController']) { $timelineEntry.DomainController } else { $null }
        $obsWindow = $timelineEntry.ObservationWindow
        $threshold = $timelineEntry.Threshold
        $refinedCausal = @($timelineEntry.CausalEvents)
        $reclassifiedConsequenceEvents = @($timelineEntry.ReclassifiedConsequenceEvents)
        $postLockoutConsequenceEvents = @($timelineEntry.PostLockoutConsequenceEvents)
        $refinedConsequence = @($timelineEntry.ConsequenceEvents)
        $reclassified = $timelineEntry.ReclassifiedConsequenceCount
        $priorAttempts = @($timelineEntry.PriorAttempts)
        $attemptMetrics = $timelineEntry.AttemptMetrics
        $netlogonEvidenceEntry = if ($CollectNetlogon -and $netlogonEvidenceByLockoutTicks.ContainsKey([string]([datetime]$lockoutTime).Ticks)) {
            $netlogonEvidenceByLockoutTicks[[string]([datetime]$lockoutTime).Ticks]
        } else {
            $null
        }

        Write-Host ""
        Write-Host "  Lockout at: " -ForegroundColor White -NoNewline
        Write-Host "$((Convert-TzTime $lockoutTime).ToString('yyyy-MM-dd HH:mm:ss')) $Script:TzAbbrev" -ForegroundColor Red -NoNewline
        if ($lockoutSource) {
            Write-Host "  (CallerComputer: $lockoutSource)" -ForegroundColor Gray
        } else {
            Write-Host "  (CallerComputer: unknown)" -ForegroundColor DarkGray
        }
        Write-Host "  Observation window: $obsWindow min  |  Threshold: $threshold attempts" -ForegroundColor DarkGray
        Write-Host ""

        if ($reclassified -gt 0) {
            Write-Verbose "Lockout $((Convert-TzTime $lockoutTime).ToString('HH:mm:ss')): $($refinedCausal.Count + $reclassifiedConsequenceEvents.Count) events in window -> $($refinedCausal.Count) observed pre-lockout bad-password events + $reclassified reclassified as consequences (locked-out status) | $($postLockoutConsequenceEvents.Count) true post-lockout -> $($refinedConsequence.Count) total consequences"
        } else {
            Write-Verbose "Lockout $((Convert-TzTime $lockoutTime).ToString('HH:mm:ss')): observedPreLockout=$($refinedCausal.Count) consequence=$($refinedConsequence.Count) (post-lockout=$($postLockoutConsequenceEvents.Count))"
        }

        # Display the observed pre-lockout bad-password set.
        $causalWord = if ($refinedCausal.Count -eq 1) { 'event' } else { 'events' }
        Write-Host "  OBSERVED PRE-LOCKOUT BAD-PASSWORD EVENTS ($($refinedCausal.Count) $causalWord in the observation window):" -ForegroundColor Yellow
        if ($refinedCausal.Count -gt 0) {
            Write-Host ""
            # Group by source for cleaner display
            $causalBySource = $refinedCausal | Group-Object -Property @{
                Expression = { Resolve-CanonicalSourceName $_.Source }
            }

            foreach ($srcGroup in $causalBySource) {
                $srcName = Resolve-DisplaySourceName $srcGroup.Name
                $events  = @($srcGroup.Group | Sort-Object TimeCreated)
                Write-Host "    From: $srcName  ($($events.Count) event(s))" -ForegroundColor Green

                foreach ($evt in $events) {
                    $timeStr = Format-EventTime $evt.TimeCreated
                    Write-Host "      " -NoNewline
                    Write-Host "$timeStr" -ForegroundColor White -NoNewline
                    Write-Host "  $($evt.LogonType)" -ForegroundColor Yellow -NoNewline
                    # Show non-default Kerberos service context only when it adds
                    # value; the common krbtgt/... SPN is low-value clutter for
                    # high-level lockout-source attribution.
                    if ($evt.EventSource -eq 'DC 4771' -and $evt.PSObject.Properties['ServiceName'] -and $evt.ServiceName) {
                        if ($evt.ServiceName -notmatch '^(?i)krbtgt/') {
                            Write-Host "  Service=$($evt.ServiceName)" -ForegroundColor Magenta -NoNewline
                        }
                    } elseif ($evt.ProcessName -and $evt.ProcessName -ne '-' -and $evt.ProcessName -ne '') {
                        $procText = Get-NormalizedProcessDisplayName -ProcessName $evt.ProcessName -ShowFullProcessPath:$ShowFullProcessPath
                        if ($evt.SubjectUser) { $procText += " [as $($evt.SubjectUser)]" }
                        Write-Host "  Proc=$procText" -ForegroundColor Magenta -NoNewline
                    }
                    if (Test-HasNonZeroNtStatus $evt.StatusCode) {
                        Write-Host "  $($evt.StatusText)" -ForegroundColor DarkCyan -NoNewline
                    } elseif ($evt.FailureReason -and $evt.FailureReason -ne '' -and $evt.FailureReason -ne '-') {
                        Write-Host "  $($evt.FailureReason)" -ForegroundColor DarkCyan -NoNewline
                    }
                    if ($evt.PSObject.Properties['DomainController'] -and $evt.DomainController -and $evt.DomainController -ne '-') {
                        Write-Host "  DC=$($evt.DomainController)" -ForegroundColor DarkGray -NoNewline
                    }
                    Write-Host "  [$($evt.EventSource)]" -ForegroundColor DarkGray
                }
            }

            # Timeline summary
            if ($refinedCausal.Count -ge 2) {
                $firstCausal = $attemptMetrics.FirstEventTime
                $lastCausal  = $attemptMetrics.LastEventTime
                $spanSeconds = $attemptMetrics.SpanSeconds
                $pairedCount = $attemptMetrics.PairedCount
                $uniqueAttempts = $attemptMetrics.UniqueAttempts
                Write-Host ""
                Write-Host "    Time span: " -ForegroundColor Gray -NoNewline
                Write-Host "$((Convert-TzTime $firstCausal).ToString('yyyy-MM-dd HH:mm:ss')) -> $((Convert-TzTime $lastCausal).ToString('yyyy-MM-dd HH:mm:ss'))" -ForegroundColor White -NoNewline
                Write-Host " ($spanSeconds seconds)" -ForegroundColor DarkGray
                if ($threshold -gt 0) {
                    Write-Host "    Rate: " -ForegroundColor Gray -NoNewline
                    Write-Host "$uniqueAttempts unique failures in $spanSeconds seconds ($($refinedCausal.Count) raw event(s)" -ForegroundColor White -NoNewline
                    if ($pairedCount -gt 0) {
                        Write-Host ", $pairedCount paired 4776+4625 duplicate(s))" -ForegroundColor White -NoNewline
                    } else {
                        Write-Host ")" -ForegroundColor White -NoNewline
                    }
                    if ($uniqueAttempts -ge $threshold) {
                        Write-Host " (meets $threshold-attempt lockout threshold)" -ForegroundColor Red
                    } else {
                        Write-Host " (below $threshold-attempt threshold)" -ForegroundColor Yellow
                        # Provide specific reasons why events might be missing
                        $reasons = @()
                        if (-not $SearchAllDCs) { $reasons += 'auth may have hit another DC (try -SearchAllDCs)' }
                        $reasons += 'events may have rolled off the Security log'
                        $reasons += 'some auth protocols do not always generate matching events'
                        Write-Host "    Possible reasons: $($reasons -join '; ')" -ForegroundColor DarkGray
                    }
                }

                Write-Host "    Note: " -ForegroundColor Gray -NoNewline
                Write-Host "This is the full observed bad-password set inside the $obsWindow-minute window before the 4740 lockout event; it is not reduced to a minimal threshold-crossing subset." -ForegroundColor DarkGray

                if ($threshold -gt 0 -and (($refinedCausal.Count -gt $threshold) -or ($uniqueAttempts -gt $threshold))) {
                    Write-Host "    Note: " -ForegroundColor Gray -NoNewline
                    Write-Host "Observed counts can exceed the $threshold-attempt policy when multiple bad-password events are logged before the 4740 lockout record is written or when the same auth activity is represented by more than one failure event." -ForegroundColor DarkGray
                }

                if ($pairedCount -gt 0) {
                    Write-Host "    Note: " -ForegroundColor Gray -NoNewline
                    Write-Host "$pairedCount event(s) are 4776+4625 pairs (same auth attempt logged twice). Unique attempts: ~$uniqueAttempts" -ForegroundColor DarkGray
                }
            }
        } else {
            Write-Host "    (no observed pre-lockout bad-password events found in the $obsWindow-minute observation window)" -ForegroundColor DarkGray
            if ($lockoutSource) {
                Write-Host ""
                Write-Host "    However, CallerComputer '$lockoutSource' was identified in the 4740 event." -ForegroundColor Yellow
                Write-Host "    This machine sent the bad-password attempts that triggered the lockout," -ForegroundColor DarkGray
                Write-Host "    but the corresponding 4625/4771/4776 events were not found on this DC." -ForegroundColor DarkGray
                Write-Host "    Possible reasons:" -ForegroundColor DarkGray
                Write-Host "      - The auth was forwarded from another DC (check all DCs with -SearchAllDCs)" -ForegroundColor DarkGray
                Write-Host "      - Events rolled off the Security log before this script ran" -ForegroundColor DarkGray
                Write-Host "      - The auth protocol did not generate 4625 events (e.g., pure Kerberos)" -ForegroundColor DarkGray
            } else {
                Write-Host "    This may mean: events have rolled off, audit policy was not yet" -ForegroundColor DarkGray
                Write-Host "    enabled, or the lockout was caused by Kerberos pre-auth which" -ForegroundColor DarkGray
                Write-Host "    does not always generate a corresponding 4625 event." -ForegroundColor DarkGray
            }
        }

        Write-Host ""

        if ($CollectNetlogon -and $netlogonEvidenceEntry) {
            $netlogonDisplayRecords = @(Get-NetlogonDisplayRecords -MatchedRecords $netlogonEvidenceEntry.MatchedRecords)
            $netlogonPatternSummary = Get-NetlogonPatternSummary `
                -MatchedRecords $netlogonEvidenceEntry.MatchedRecords `
                -LockoutTime $lockoutTime `
                -EvidenceHostOverlap $(if ($netlogonEvidenceEntry.PSObject.Properties['EvidenceHostOverlap']) { @($netlogonEvidenceEntry.EvidenceHostOverlap) } else { @() }) `
                -UniqueSources $(if ($netlogonEvidenceEntry.PSObject.Properties['UniqueSources']) { @($netlogonEvidenceEntry.UniqueSources) } else { @() }) `
                -UniqueViaHosts $(if ($netlogonEvidenceEntry.PSObject.Properties['UniqueViaHosts']) { @($netlogonEvidenceEntry.UniqueViaHosts) } else { @() })
            Write-Host "  NETLOGON HOST/TIME CORROBORATION (DC-only, corroboration only):" -ForegroundColor Yellow
            Write-Host "    DC: " -ForegroundColor Gray -NoNewline
            Write-Host "$(if ($netlogonEvidenceEntry.DomainController) { $netlogonEvidenceEntry.DomainController } else { $(if ($lockoutDomainController) { $lockoutDomainController } else { '(unknown)' }) })" -ForegroundColor White -NoNewline
            Write-Host "  |  Verdict: " -ForegroundColor Gray -NoNewline
            $verdictColor = switch ($netlogonEvidenceEntry.Verdict) {
                'USEFUL_CORROBORATION' { 'Green' }
                'FORMAT_UNCLEAR' { 'Yellow' }
                'NO_MATCH' { 'Yellow' }
                default { 'DarkGray' }
            }
            Write-Host "$($netlogonEvidenceEntry.Verdict)" -ForegroundColor $verdictColor
            Write-Host "    Host correlation: " -ForegroundColor Gray -NoNewline
            $hostCorrelationColor = switch ($netlogonPatternSummary.HostCorrelationStrength) {
                'HOST_OVERLAP' { 'Green' }
                'HOST_PRESENT_NO_OVERLAP' { 'Yellow' }
                'TIMING_ONLY' { 'Yellow' }
                default { 'DarkGray' }
            }
            Write-Host "$($netlogonPatternSummary.HostCorrelationStrength)" -ForegroundColor $hostCorrelationColor
            Write-Host "    Readable logs: $(if ($netlogonEvidenceEntry.ReadableLogs.Count -gt 0) { @($netlogonEvidenceEntry.ReadableLogs | ForEach-Object { Split-Path -Leaf $_ }) -join ', ' } else { '(none)' })" -ForegroundColor DarkGray
            Write-Host "    Netlogon source(s): $(if ($netlogonEvidenceEntry.UniqueSources.Count -gt 0) { $netlogonEvidenceEntry.UniqueSources -join ', ' } else { '(none)' })" -ForegroundColor DarkGray
            Write-Host "    Via host(s): $(if ($netlogonEvidenceEntry.UniqueViaHosts.Count -gt 0) { $netlogonEvidenceEntry.UniqueViaHosts -join ', ' } else { '(none)' })" -ForegroundColor DarkGray
            Write-Host "    Overlap with lockout evidence: $(if ($netlogonEvidenceEntry.EvidenceHostOverlap.Count -gt 0) { $netlogonEvidenceEntry.EvidenceHostOverlap -join ', ' } else { '(none)' })" -ForegroundColor DarkGray
            Write-Host "    Return summary: bad-password=$($netlogonPatternSummary.BadPasswordReturnCount), success=$($netlogonPatternSummary.SuccessReturnCount), locked-out=$($netlogonPatternSummary.LockedOutReturnCount), other-nonzero=$($netlogonPatternSummary.OtherFailureReturnCount), entered-suppressed=$($netlogonPatternSummary.EnteredRecordCount)" -ForegroundColor DarkGray
            if ($null -ne $netlogonPatternSummary.FirstBadPasswordReturnTime -and $null -ne $netlogonPatternSummary.LastBadPasswordReturnTime) {
                $deltaSecondsText = if ($null -ne $netlogonPatternSummary.SecondsFromLastBadPasswordReturnToLockout) {
                    "$($netlogonPatternSummary.SecondsFromLastBadPasswordReturnToLockout) second(s) before 4740"
                } else {
                    'delta unavailable'
                }
                Write-Host "    Bad-password return span: $((Format-EventTime $netlogonPatternSummary.FirstBadPasswordReturnTime)) -> $((Format-EventTime $netlogonPatternSummary.LastBadPasswordReturnTime))  |  Last bad-password return: $deltaSecondsText" -ForegroundColor DarkGray
            }
            $badPasswordViaNote = switch ($netlogonPatternSummary.BadPasswordViaMode) {
                'CONSISTENT_VIA_HOST' { "Via=$($netlogonPatternSummary.BadPasswordViaHosts -join ', ') on all bad-password returns" }
                'MULTIPLE_VIA_HOSTS' { "multiple Via hosts across all bad-password returns ($($netlogonPatternSummary.BadPasswordViaHosts -join ', '))" }
                'MIXED_DIRECT_AND_VIA' { 'mixed direct and Via-host bad-password returns' }
                'DIRECT_ONLY' { 'direct-source bad-password returns only (no Via host)' }
                default { '' }
            }
            if (-not [string]::IsNullOrWhiteSpace($badPasswordViaNote)) {
                Write-Host "    Bad-password return path: $badPasswordViaNote" -ForegroundColor DarkGray
            }
            if ($netlogonPatternSummary.SuccessReturnCount -gt 0) {
                $successContext = if ($netlogonPatternSummary.SuccessBetweenBadPasswords) {
                    'including between bad-password returns'
                } else {
                    'within the same observation window'
                }
                Write-Host "    Note: In-window Netlogon success returns are also present ($($netlogonPatternSummary.SuccessReturnCount) total), $successContext; this section corroborates host/time activity but does not model the lockout counter. Success rows are summarized here and omitted from the default row list below." -ForegroundColor DarkGray
            }
            if ($netlogonDisplayRecords.Count -gt 0) {
                Write-Host ""
                foreach ($record in @($netlogonDisplayRecords)) {
                    $timeStr = Format-EventTime $record.TimeCreated
                    $fileLabel = if ($record.LineNumber -gt 0) {
                        "$(Split-Path -Leaf $record.SourcePath):$($record.LineNumber)"
                    } else {
                        Split-Path -Leaf $record.SourcePath
                    }
                    Write-Host "      " -NoNewline
                    Write-Host "$timeStr" -ForegroundColor White -NoNewline
                    Write-Host "  $(if ($record.ReturnCode) { "Returns $($record.ReturnCode)" } else { $record.ResultType })" -ForegroundColor Yellow -NoNewline
                    Write-Host "  Source=$($record.SourceHost)" -ForegroundColor Green -NoNewline
                    if ($record.ViaHost) {
                        Write-Host "  Via=$($record.ViaHost)" -ForegroundColor DarkGreen -NoNewline
                    }
                    Write-Host "  [$fileLabel]" -ForegroundColor DarkGray
                }
            } elseif ($netlogonPatternSummary.SuccessReturnCount -gt 0) {
                Write-Host "    (matched Netlogon rows were success-only; default operator output summarizes success returns above and shows only non-success returns below)" -ForegroundColor DarkGray
            } elseif ($netlogonEvidenceEntry.MatchedRecords.Count -gt 0) {
                Write-Host "    (matched Netlogon rows were Entered-only; default operator output shows Returns rows only)" -ForegroundColor DarkGray
            } else {
                Write-Host "    (no matched Netlogon SamLogon lines found inside the requested time band)" -ForegroundColor DarkGray
            }
            if ($netlogonEvidenceEntry.ReadErrors.Count -gt 0) {
                foreach ($readError in @($netlogonEvidenceEntry.ReadErrors)) {
                    Write-Host "    Read note: $readError" -ForegroundColor DarkGray
                }
            }
            Write-Host "    Note: " -ForegroundColor Gray -NoNewline
            Write-Host "$($netlogonEvidenceEntry.Interpretation)" -ForegroundColor DarkGray
            Write-Host ""
        }

        # Show earlier attempts outside the observation window (pattern context).
        if ($priorAttempts.Count -gt 0) {
            $priorBySrc = $priorAttempts | Group-Object -Property @{
                Expression = { Resolve-CanonicalSourceName $_.Source }
            }
            $evtWord = if ($priorAttempts.Count -eq 1) { 'event' } else { 'events' }
            Write-Host "  EARLIER ATTEMPTS ($($priorAttempts.Count) $evtWord before the observation window):" -ForegroundColor DarkGray
            foreach ($srcGroup in $priorBySrc) {
                $events = @($srcGroup.Group)
                $first  = ($events | Sort-Object TimeCreated | Select-Object -First 1).TimeCreated
                $last   = ($events | Sort-Object TimeCreated | Select-Object -Last 1).TimeCreated
                $srcDisplay = Resolve-DisplaySourceName $srcGroup.Name
                Write-Host "    $($events.Count)x from $srcDisplay" -ForegroundColor DarkGray -NoNewline
                Write-Host "  ($((Convert-TzTime $first).ToString('yyyy-MM-dd HH:mm:ss')) -> $((Convert-TzTime $last).ToString('yyyy-MM-dd HH:mm:ss')))" -ForegroundColor DarkGray
            }
            Write-Host "    (these did not accumulate to the lockout threshold within a single" -ForegroundColor DarkGray
            Write-Host "     observation window, but show a pattern of recurring bad-password attempts)" -ForegroundColor DarkGray
            Write-Host ""
        }

        # Display consequence summary (not every event, just a count)
        if ($reclassifiedConsequenceEvents.Count -gt 0) {
            $consWord = if ($reclassifiedConsequenceEvents.Count -eq 1) { 'event' } else { 'events' }
            Write-Host "  RECLASSIFIED WITHIN-WINDOW EVENTS ($($reclassifiedConsequenceEvents.Count) $consWord -- consequences, not causes):" -ForegroundColor DarkGray
            $consequenceBySrc = $reclassifiedConsequenceEvents | Group-Object -Property @{
                Expression = { Resolve-CanonicalSourceName $_.Source }
            }
            foreach ($srcGroup in $consequenceBySrc) {
                $events = @($srcGroup.Group)
                $first  = ($events | Sort-Object TimeCreated | Select-Object -First 1).TimeCreated
                $last   = ($events | Sort-Object TimeCreated | Select-Object -Last 1).TimeCreated
                $srcDisplay = Resolve-DisplaySourceName $srcGroup.Name
                Write-Host "    $($events.Count)x from $srcDisplay" -ForegroundColor DarkGray -NoNewline
                Write-Host "  ($((Convert-TzTime $first).ToString('yyyy-MM-dd HH:mm:ss')) -> $((Convert-TzTime $last).ToString('yyyy-MM-dd HH:mm:ss')))" -ForegroundColor DarkGray
            }
        }

        if ($postLockoutConsequenceEvents.Count -gt 0) {
            $consWord = if ($postLockoutConsequenceEvents.Count -eq 1) { 'event' } else { 'events' }
            Write-Host "  POST-LOCKOUT EVENTS ($($postLockoutConsequenceEvents.Count) $consWord after the lockout -- consequences, not causes):" -ForegroundColor DarkGray
            $consequenceBySrc = $postLockoutConsequenceEvents | Group-Object -Property @{
                Expression = { Resolve-CanonicalSourceName $_.Source }
            }
            foreach ($srcGroup in $consequenceBySrc) {
                $events = @($srcGroup.Group)
                $first  = ($events | Sort-Object TimeCreated | Select-Object -First 1).TimeCreated
                $last   = ($events | Sort-Object TimeCreated | Select-Object -Last 1).TimeCreated
                $srcDisplay = Resolve-DisplaySourceName $srcGroup.Name
                Write-Host "    $($events.Count)x from $srcDisplay" -ForegroundColor DarkGray -NoNewline
                Write-Host "  ($((Convert-TzTime $first).ToString('yyyy-MM-dd HH:mm:ss')) -> $((Convert-TzTime $last).ToString('yyyy-MM-dd HH:mm:ss')))" -ForegroundColor DarkGray
            }
        }

        Write-Host ""
        Write-Host "  $('-' * 70)" -ForegroundColor DarkGray
    }
}


# ============================================================================
#  PHASE 6 -- ROOT CAUSE ANALYSIS
# ============================================================================

Write-Phase "6/7" "Automated root-cause analysis"

$Script:Findings.RootCauseHints.Clear()

$rootCauseAnalysis = Get-RootCauseAnalysisData `
    -Findings $Script:Findings `
    -AccountName $AccountName `
    -PdcComputerName $PDC `
    -DomainDistinguishedName $Domain.DistinguishedName `
    -MaxClockSkewMin $Script:MaxClockSkewMin `
    -Rodcs @($Script:RODCs) `
    -RodcReplicationStatus @($Script:RODCReplicationStatus) `
    -TimezoneAbbreviation $Script:TzAbbrev `
    -ShowFullProcessPath:$ShowFullProcessPath

$srcCount = $rootCauseAnalysis.SourceFailedLogonCount
$dcCount  = $rootCauseAnalysis.DcFailedLogonCount
$usingFallback = $rootCauseAnalysis.UsingFallback
$equalNote = if ($srcCount -eq $dcCount -and $srcCount -gt 0) { ' (equal -- DC is likely also a source machine)' } else { '' }
Write-Verbose "Phase 6: Source-machine 4625 events=$srcCount, DC-side 4625 events=$dcCount$equalNote"

if ($srcCount -gt 0 -and -not $usingFallback) {
    Write-Verbose "Phase 6: Using source-machine 4625 events (preferred -- contains originating process names)"
} elseif ($dcCount -gt 0) {
    if ($srcCount -gt 0) {
        Write-Verbose "Phase 6: Using DC-side logons (DC has $dcCount vs source $srcCount)"
    } else {
        Write-Verbose "Phase 6: Using DC-side logons (no source-machine events available)"
    }
}

foreach ($hintEntry in @($rootCauseAnalysis.RootCauseHints)) {
    [void]$Script:Findings.RootCauseHints.Add($hintEntry)
}

# Explicit Credential Logons (4648) - The golden ticket for network logons
# 4625 Type 3 (Network) events do not store the process name on the destination DC.
# If we have 4648 events from the source machine, they reveal the exact process.
$explicitCredPatterns = @($rootCauseAnalysis.ExplicitCredPatterns)
$explicitCredCoverageWarnings = @($rootCauseAnalysis.ExplicitCredCoverageWarnings)
$failedLogonPatterns = @($rootCauseAnalysis.FailedLogonPatterns)

if ($explicitCredCoverageWarnings.Count -gt 0) {
    Write-Host ""
    foreach ($coverageWarning in $explicitCredCoverageWarnings) {
        Write-Warn $coverageWarning.Message
    }
}

if ($explicitCredPatterns.Count -gt 0) {
    Write-Host ""
    Write-Host "    Explicit Credential Patterns (4648) - Source Processes:" -ForegroundColor White
    Write-Host ""

    foreach ($pattern in $explicitCredPatterns) {
        $parentLabel = if ($pattern.ParentLabel) { $pattern.ParentLabel } else { 'Parent' }
        $origin = if ($pattern.LogonOrigin) { " (Origin: $($pattern.LogonOrigin))" } else { "" }

        Write-Host "      Count: " -ForegroundColor Gray -NoNewline
        Write-Host "$($pattern.Count)" -ForegroundColor Yellow -NoNewline
        Write-Host "  |  Process: " -ForegroundColor Gray -NoNewline
        Write-Host "$($pattern.ProcessName)" -ForegroundColor Magenta -NoNewline
        if ($pattern.ParentProcessName) {
            Write-Host "  |  ${parentLabel}: " -ForegroundColor Gray -NoNewline
            Write-Host "$($pattern.ParentProcessName)" -ForegroundColor DarkMagenta -NoNewline
        }
        Write-Host "  |  RunAs: " -ForegroundColor Gray -NoNewline
        Write-Host "$($pattern.AccountRunningAs)$origin" -ForegroundColor DarkCyan -NoNewline
        if ($pattern.PSObject.Properties['ProductContext'] -and $pattern.ProductContext) {
            Write-Host "  |  Product: " -ForegroundColor Gray -NoNewline
            Write-Host "$($pattern.ProductContext)" -ForegroundColor DarkYellow -NoNewline
        }
        Write-Host "  |  Source: " -ForegroundColor Gray -NoNewline
        Write-Host "$($pattern.SourceMachine)" -ForegroundColor Green -NoNewline
        Write-Host "  |  Target: " -ForegroundColor Gray -NoNewline
        Write-Host "$($pattern.TargetServer)" -ForegroundColor White
        if ($pattern.PSObject.Properties['ProcessLineageDisplay'] -and $pattern.ProcessLineageDisplay) {
            Write-Host "               Lineage: " -ForegroundColor Gray -NoNewline
            Write-Host "$($pattern.ProcessLineageDisplay)" -ForegroundColor DarkYellow
        }
        Write-Host ""
    }
}

if ($failedLogonPatterns.Count -gt 0) {
    Write-Host ""
    Write-Host "    Failed logon patterns (grouped by Type + Auth + Source):" -ForegroundColor White
    Write-Host ""

    foreach ($pattern in $failedLogonPatterns) {
        $sample = $pattern.Sample
        $sourceName = $pattern.SourceName

        Write-Host "      Count: " -ForegroundColor Gray -NoNewline
        Write-Host "$($pattern.Count)" -ForegroundColor Yellow -NoNewline
        Write-Host "  |  Type: " -ForegroundColor Gray -NoNewline
        Write-Host "$($sample.LogonTypeName)" -ForegroundColor White -NoNewline
        Write-Host "  |  Auth: " -ForegroundColor Gray -NoNewline
        Write-Host "$($sample.AuthPackage)" -ForegroundColor DarkCyan
        if (-not $usingFallback) {
            $procDisplay = Get-FriendlyProcessDisplayName -ProcessName $sample.ProcessName -ShowFullProcessPath:$ShowFullProcessPath -Fallback '(not populated)'
            $logonProcessDisplay = Get-FriendlyLogonProcessDisplayName -LogonProcessName $sample.LogonProcessName
            Write-Host "               Process: " -ForegroundColor Gray -NoNewline
            Write-Host "$procDisplay" -ForegroundColor Magenta -NoNewline
            if ($logonProcessDisplay) {
                Write-Host "  |  LogonProcess: " -ForegroundColor Gray -NoNewline
                Write-Host "$logonProcessDisplay" -ForegroundColor White
            } else {
                Write-Host ""
            }
        } elseif ($sample.ProcessName -or $sample.LogonProcessName) {
            $proc = Get-FriendlyProcessDisplayName -ProcessName $sample.ProcessName -ShowFullProcessPath:$ShowFullProcessPath -Fallback '(not populated)'
            $logonProc = Get-FriendlyLogonProcessDisplayName -LogonProcessName $sample.LogonProcessName
            Write-Host "               Process: " -ForegroundColor Gray -NoNewline
            Write-Host "$proc" -ForegroundColor Magenta -NoNewline
            if ($logonProc) {
                Write-Host "  |  LogonProcess: " -ForegroundColor Gray -NoNewline
                Write-Host "$logonProc" -ForegroundColor White
            } else {
                Write-Host ""
            }
        }
        Write-Host "               Source: " -ForegroundColor Gray -NoNewline
        Write-Host "$sourceName" -ForegroundColor Green
        Write-Host "               First: $((Convert-TzTime $pattern.FirstSeen).ToString('yyyy-MM-dd HH:mm:ss')) $Script:TzAbbrev  Last: $((Convert-TzTime $pattern.LastSeen).ToString('yyyy-MM-dd HH:mm:ss')) $Script:TzAbbrev" -ForegroundColor DarkGray
        Write-Host ""

        if ($pattern.HintEntry) {
            Write-Host "      -> " -NoNewline -ForegroundColor Red
            Write-Host $pattern.HintEntry.Hint -ForegroundColor Yellow
            Write-Host ""
        }
    }
}

# Final root-cause summary
if ($Script:Findings.RootCauseHints.Count -gt 0) {
    Write-Host ""
    Write-Banner "ROOT CAUSE SUMMARY" "Yellow"
    Write-Host ""
    $i = 1
    foreach ($rch in $Script:Findings.RootCauseHints) {
        Write-Host "  [$i] " -ForegroundColor Yellow -NoNewline
        Write-Host $rch.Hint -ForegroundColor White
        $detailLabel = switch -Wildcard ($rch.LogonType) {
            'Service'            { 'Service' }
            '5 - Service'        { 'Service' }
            'Batch*'             { 'Task' }
            '4 - Batch*'         { 'Task' }
            'IIS*'               { 'App Pool' }
            'Cached Credential'  { 'Target' }
            'Explicit*'          { 'Process' }
            default              { 'Process' }
        }
        $parentLabel = if ($rch.PSObject.Properties['ParentEvidenceType'] -and $rch.ParentEvidenceType -eq 'LiveProcessSnapshot') { 'Parent (live snapshot)' } else { 'Parent' }
        $parentDetail = if ($rch.PSObject.Properties['ParentProcessName'] -and $rch.ParentProcessName) { "  |  ${parentLabel}: $($rch.ParentProcessName)" } else { '' }
        Write-Host "      Machine: $($rch.SourceMachine)  |  Type: $($rch.LogonType)  |  ${detailLabel}: $($rch.ProcessName)$parentDetail  |  Count: $($rch.OccurrenceCount)" -ForegroundColor DarkGray
        if ($rch.PSObject.Properties['ProcessLineageDisplay'] -and $rch.ProcessLineageDisplay) {
            Write-Host "      Lineage: $($rch.ProcessLineageDisplay)" -ForegroundColor DarkYellow
        }
        Write-Host ""
        $i++
    }
} else {
    Write-Warn "No definitive root-cause hints could be generated."
    Write-Warn "Consider: increasing -HoursBack, using -SearchAllDCs, or verifying audit policies."
}


# ============================================================================
#  PHASE 7 -- AUDIT POLICY VERIFICATION
# ============================================================================

Invoke-LockoutLateLiveCollection -PdcComputerName $PDC `
    -DomainControllers $DCsToSearch `
    -ResolvedSources $ResolvedSources `
    -RemoteCredential $Credential `
    -DefaultSourceCredential $SourceCredential `
    -SourceCredentialOverrides $Script:SourceCredentialOverrides `
    -DiagnosticMode:$Diagnostic `
    -CollectRemediationCoverage:($RemediationMode -in @('Plan', 'Apply')) `
    -IncludeSuccessEventsFlag:$IncludeSuccessEvents

$analysisSnapshot = New-LockoutInvestigationSnapshot `
    -AccountName $AccountName `
    -CapturedAt $ScriptStart `
    -HoursBack $SearchWindowHours `
    -SearchStart $SearchStart `
    -SearchEnd $SearchEnd `
    -SearchWindowHours $SearchWindowHours `
    -SearchAllDCs:$SearchAllDCs `
    -IncludeSuccessEvents:$IncludeSuccessEvents `
    -Diagnostic:$Diagnostic `
    -CollectNetlogon:$CollectNetlogon `
    -DeepProcessLineage:$DeepProcessLineage `
    -LineageMaxDepth $LineageMaxDepth `
    -TargetDomain $TargetDomain `
    -RemediationMode $RemediationMode `
    -RemediationActions $EffectiveRemediationActions `
    -RemediationTargets $EffectiveRemediationTargets `
    -Domain $Domain `
    -ADUser $ADUser `
    -DomainControllersQueried $DCsToSearch `
    -ResolvedSources $ResolvedSources `
    -LockoutThreshold $Script:LockoutThreshold `
    -LockoutObservationWindowMin $Script:LockoutObservationWindowMin `
    -MaxClockSkewMin $Script:MaxClockSkewMin `
    -TimezoneAbbreviation $Script:TzAbbrev `
    -Rodcs $Script:RODCs `
    -RodcReplicationStatus $Script:RODCReplicationStatus `
    -Findings $Script:Findings `
    -SourceEvidenceEntries @($Script:SourceEvidence.Values) `
    -SourceAccessSummary (Get-SourceAccessSummaryRows -SourceAccessCache $Script:SourceAccessCache) `
    -Timings @($Script:Timings)

$analysisOutput = Invoke-LockoutAnalysisFromSnapshot `
    -Snapshot $analysisSnapshot `
    -ShowFullProcessPath:$ShowFullProcessPath

if ($RemediationMode -eq 'Apply') {
    $remediationApplyData = Invoke-RemediationApplyData `
        -InvocationContext $analysisSnapshot.InvocationContext `
        -Findings $Script:Findings `
        -DomainControllers $DCsToSearch `
        -ResolvedSources $ResolvedSources `
        -Credential $Credential `
        -DefaultSourceCredential $SourceCredential `
        -SourceCredentialOverrides $Script:SourceCredentialOverrides `
        -WhatIf:$WhatIfPreference

    Sync-RemediationVerificationState -Findings $Script:Findings | Out-Null
}

$elapsed = (Get-Date) - $ScriptStart
$reportFile = if ($OutputHTML) {
    Join-Path $OutputPath "LockoutReport_${AccountName}_${TimestampStr}.html"
} else {
    $null
}

$reportRenderData = Get-ReplaySafeRenderData `
    -Snapshot $analysisSnapshot `
    -AnalysisOutput $analysisOutput `
    -Elapsed $elapsed `
    -HtmlReportPath $reportFile `
    -GenerateHtmlContent:$OutputHTML

$reportFindings = $reportRenderData.Findings
$reportResolvedSources = @($reportRenderData.ResolvedSources)
$reportInvocation = $reportRenderData.InvocationContext
$reportAccountContext = $reportRenderData.AccountContext
$reportGeneratedAt = $reportRenderData.GeneratedAt
$reportTzAbbrev = $reportRenderData.TimezoneAbbreviation
$reportScriptVersion = $reportRenderData.ScriptVersion
$reportSourceMode = $reportRenderData.SourceMode
$reportReplayCapabilities = $reportRenderData.ReplayCapabilities
$reportLiveOnlyDiagnosticNotices = @($reportRenderData.LiveOnlyDiagnosticNotices)
$reportCorrelatedExplicitCredLogons = @($reportRenderData.CorrelatedExplicitCredLogons)
$reportConfidence = $reportRenderData.Confidence
$reportDiagnosticRecommendationData = $reportRenderData.DiagnosticRecommendationData
$reportRemediationPlanData = $reportRenderData.RemediationPlanData
$reportRemediationResultRows = @($reportFindings.RemediationResults)
$reportDiagnosticDisplayData = $reportRenderData.DiagnosticDisplayData
$reportDiag2DisplayData = $reportRenderData.Diag2DisplayData
$reportFinalSummaryData = $reportRenderData.FinalSummaryData
$html = $reportRenderData.HtmlContent


# ============================================================================
#  UNLOCK ACCOUNT (IF REQUESTED)
# ============================================================================

if ($UnlockAccount) {
    Write-Host ""
    if ($ADUser.LockedOut) {
        if ($PSCmdlet.ShouldProcess($AccountName, 'Unlock AD account')) {
            try {
                $unlockParams = @{ Identity = $AccountName; ErrorAction = 'Stop' }
                if ($TargetDomain) { $unlockParams['Server'] = $Domain.DNSRoot }
                if ($Credential)   { $unlockParams['Credential'] = $Credential }

                Unlock-ADAccount @unlockParams
                Write-Success "Account '$AccountName' has been UNLOCKED in $($Domain.DNSRoot)."
            } catch {
                Write-Fail "Failed to unlock account: $($_.Exception.Message)"
            }
        }
    } else {
        Write-Info "Account is not currently locked -- no unlock needed."
    }
}


# ============================================================================
#  HTML REPORT GENERATION
# ============================================================================

if ($OutputHTML) {
    Write-Host ""
    Write-Phase "RPT" "Generating HTML report"

    $html | Out-File -FilePath $reportFile -Encoding UTF8 -Force
    Write-Success "HTML report saved to: $reportFile"
}


# ============================================================================
#  FINAL SUMMARY
# ============================================================================

Write-Banner "INVESTIGATION COMPLETE" "Green"
Write-Host ""
foreach ($detail in @($reportFinalSummaryData.Details)) {
    Write-Detail $detail.Label $detail.Value $detail.Color
}

# Show timing breakdown in verbose mode
if ($Script:Timings.Count -gt 0) {
    $sortedTimings = $Script:Timings | Sort-Object Seconds -Descending
    # Exclude sub-operation timers (Get-WinEvent calls) from total since
    # they're already included in their parent phase timers
    $phaseLevelTimings = $sortedTimings | Where-Object { $_.Operation -notmatch '^Get-WinEvent ' }
    $totalTimed = ($phaseLevelTimings | Measure-Object -Property Seconds -Sum).Sum
    Write-Verbose ""
    Write-Verbose "=== OPERATION TIMING BREAKDOWN (sorted by duration) ==="
    Write-Verbose ("  {0,-65} {1,8}" -f 'Operation', 'Seconds')
    Write-Verbose ("  {0,-65} {1,8}" -f ('-' * 65), ('---'))
    foreach ($t in $sortedTimings) {
        $marker = if ($t.Seconds -ge 10) { ' <<<' } else { '' }
        $indent = if ($t.Operation -match '^Get-WinEvent ') { '  ' } else { '' }
        Write-Verbose ("  {0}{1,-63} {2,7:F1}s{3}" -f $indent, $t.Operation, $t.Seconds, $marker)
    }
    Write-Verbose ("  {0,-65} {1,8}" -f ('-' * 65), ('---'))
    Write-Verbose ("  {0,-65} {1,7:F1}s" -f 'Total (phase-level operations)', $totalTimed)
    Write-Verbose ("  {0,-65} {1,7:F1}s" -f 'Untracked overhead (parsing, analysis, display)', [math]::Round($elapsed.TotalSeconds - $totalTimed, 1))
    Write-Verbose ""
}
Write-EventPropRuntimeSummary

if ($reportFinalSummaryData.HtmlReportPath) {
    Write-Detail "HTML report" $reportFinalSummaryData.HtmlReportPath
}

Write-Host ""
Write-DataGapSummary -Findings $reportFindings

Write-Host ""

if ($reportFinalSummaryData.HasRootCauseHints) {
    Write-Host "  $($reportFinalSummaryData.RecommendationsTitle)" -ForegroundColor Yellow
    Write-Host ""
    $i = 1
    foreach ($rec in @($reportFinalSummaryData.Recommendations)) {
        Write-Host "    $i. $rec" -ForegroundColor White
        $i++
    }
    Write-Host ""
} else {
    Write-Host "  $($reportFinalSummaryData.RecommendationsTitle)" -ForegroundColor Yellow
    $i = 1
    foreach ($rec in @($reportFinalSummaryData.Recommendations)) {
        Write-Host "    $i. $rec" -ForegroundColor White
        $i++
    }
    Write-Host ""
}

if ($reportRemediationPlanData.Enabled) {
    Write-Host ""
    Write-RemediationPlanDisplay -PlanData $reportRemediationPlanData
}

if ($reportInvocation.RemediationMode -eq 'Apply' -and $reportRemediationResultRows.Count -gt 0) {
    Write-Host ""
    Write-RemediationResultsDisplay -Rows $reportRemediationResultRows
}


# ============================================================================
#  DIAGNOSTIC MODE
# ============================================================================

if ($Diagnostic) {

    Write-Banner "DIAGNOSTIC VALIDATION" "Magenta"

    # ------------------------------------------------------------------
    #  DIAG 1: Domain Lockout Policy
    # ------------------------------------------------------------------
    Write-Phase "DIAG 1/6" "Domain account lockout policy"

    $diag1LiveOnlyNotice = @($reportLiveOnlyDiagnosticNotices | Where-Object { $_.Section -eq 'DIAG 1' })
    if ($diag1LiveOnlyNotice.Count -gt 0) {
        foreach ($notice in $diag1LiveOnlyNotice) {
            Write-Info $notice.Message
        }
    } else {
    try {
        $defaultPolicyDN = ($Domain.DistinguishedName)
        $policyParams = @{
            Identity   = $defaultPolicyDN
            Properties = @('lockoutThreshold','lockoutDuration','lockOutObservationWindow')
            ErrorAction = 'Stop'
        }
        if ($TargetDomain) { $policyParams['Server'] = $Domain.DNSRoot }
        if ($Credential)   { $policyParams['Credential'] = $Credential }

        $gpo = Get-ADObject @policyParams

        $lockoutThreshold  = $gpo.lockoutThreshold
        $lockoutDuration   = $gpo.lockoutDuration
        $observationWindow = $gpo.lockOutObservationWindow

        # Convert AD duration values (stored as negative Int64 ticks) to minutes
        $durationMin = if ($lockoutDuration -and $lockoutDuration -ne 0) {
            [math]::Abs([int64]$lockoutDuration) / 600000000
        } else { 'Until admin unlocks (0)' }
        $observationMin = if ($observationWindow -and $observationWindow -ne 0) {
            [math]::Abs([int64]$observationWindow) / 600000000
        } else { 0 }

        Write-Detail "Lockout threshold"      "$lockoutThreshold bad attempts"
        Write-Detail "Lockout duration"        "$durationMin minutes"
        Write-Detail "Observation window"      "$observationMin minutes"
        Write-Detail "Bad password count seen" "$($ADUser.BadPwdCount)"

        if ($lockoutThreshold -eq 0) {
            Write-Warn "Lockout threshold is 0 -- account lockout is DISABLED in the default domain policy."
            Write-Warn "If lockouts are still happening, check Fine-Grained Password Policies (PSOs)."
        }

        # Check for Fine-Grained Password Policies (PSOs)
        try {
            $psoParams = @{ Filter = '*'; ErrorAction = 'Stop' }
            if ($TargetDomain) { $psoParams['Server'] = $Domain.DNSRoot }
            if ($Credential)   { $psoParams['Credential'] = $Credential }
            $fgppList = @(Get-ADFineGrainedPasswordPolicy @psoParams)
            if ($fgppList.Count -gt 0) {
                Write-Warn "$($fgppList.Count) Fine-Grained Password Policy (PSO) object(s) found:"
                foreach ($pso in $fgppList) {
                    Write-Host "      PSO: $($pso.Name)  Threshold=$($pso.LockoutThreshold)  Duration=$($pso.LockoutDuration)  Precedence=$($pso.Precedence)" -ForegroundColor DarkCyan
                }
                # Check if any PSO applies to this user
                try {
                    $resultantParams = @{ Identity = $AccountName; ErrorAction = 'Stop' }
                    if ($TargetDomain) { $resultantParams['Server'] = $Domain.DNSRoot }
                    if ($Credential)   { $resultantParams['Credential'] = $Credential }
                    $resultantPSO = Get-ADUserResultantPasswordPolicy @resultantParams
                    if ($resultantPSO) {
                        Write-Warn "PSO '$($resultantPSO.Name)' applies directly to $AccountName (overrides domain policy)"
                        Write-Detail "  PSO threshold" "$($resultantPSO.LockoutThreshold)"
                        Write-Detail "  PSO duration"  "$($resultantPSO.LockoutDuration)"
                    } else {
                        Write-Info "No PSO applies directly to $AccountName -- default domain policy is in effect."
                    }
                } catch {
                    Write-Info "Could not determine resultant PSO for $AccountName"
                }
            } else {
                Write-Info "No Fine-Grained Password Policies found -- default domain policy applies."
            }
        } catch {
            Write-Info "Could not enumerate FGPPs: $($_.Exception.Message)"
        }
    } catch {
        Write-Warn "Could not read domain lockout policy: $($_.Exception.Message)"
    }

    # RODC Password Replication summary
    if ($Script:RODCReplicationStatus.Count -gt 0) {
        Write-Host ""
        Write-Host "    RODC Password Replication Status for $AccountName :" -ForegroundColor White
        foreach ($rodcEntry in $Script:RODCReplicationStatus) {
            $icon = switch ($true) {
                $rodcEntry.InDeniedList   { '[DENIED]'; break }
                $rodcEntry.PasswordCached { '[CACHED]'; break }
                $rodcEntry.InAllowedList  { '[ALLOWED]'; break }
                default                   { '[DEFAULT]' }
            }
            $color = switch ($true) {
                $rodcEntry.InDeniedList   { 'DarkGray'; break }
                $rodcEntry.PasswordCached { 'Green'; break }
                $rodcEntry.InAllowedList  { 'Yellow'; break }
                default                   { 'Yellow' }
            }
            Write-Host "      $icon " -ForegroundColor $color -NoNewline
            Write-Host "$($rodcEntry.RODC): $($rodcEntry.Status)" -ForegroundColor White
        }

        # Explain implications
        $cachedRodcs = @($Script:RODCReplicationStatus | Where-Object { $_.PasswordCached })
        $deniedRodcs = @($Script:RODCReplicationStatus | Where-Object { $_.InDeniedList })
        if ($cachedRodcs.Count -gt 0) {
            Write-Host ""
            Write-Info "Password is cached on $($cachedRodcs.Count) RODC(s). If the password was recently"
            Write-Info "changed on a writable DC, these RODCs may serve stale credentials until"
            Write-Info "replication completes. Force with:"
            Write-Info "  repadmin /replsingle <RODC> $PDC $($Domain.DistinguishedName) /force"
        }
        if ($deniedRodcs.Count -gt 0 -and $cachedRodcs.Count -eq 0) {
            Write-Info "Password replication is denied on all RODCs. All authentication from"
            Write-Info "RODC sites is forwarded to writable DCs. This is normal for service accounts."
        }
    } elseif ($Script:RODCs.Count -eq 0) {
        Write-Info "No RODCs in this domain -- password replication check not applicable."
    }
    }

    # ------------------------------------------------------------------
    #  DIAG 2: Raw Event Dump (show property fields for validation)
    # ------------------------------------------------------------------
    Write-Phase "DIAG 2/6" "Raw event property dump (per-lockout causal events)"

    Write-DiagnosticRawDumpDisplay -DisplayData $reportDiag2DisplayData

    # ------------------------------------------------------------------
    #  DIAG 3: Source Machine Connectivity Detail
    # ------------------------------------------------------------------
    Start-OpTimer "DIAG 3: Connectivity diagnostics"
    Write-Phase "DIAG 3/6" "Source machine connectivity diagnostics"

    $diag3LiveOnlyNotice = @($reportLiveOnlyDiagnosticNotices | Where-Object { $_.Section -eq 'DIAG 3' })
    if ($diag3LiveOnlyNotice.Count -gt 0) {
        foreach ($notice in $diag3LiveOnlyNotice) {
            Write-Info $notice.Message
        }
    } else {
    foreach ($src in $reportResolvedSources) {
        Write-Host "    -- $src --" -ForegroundColor Cyan

        $canonicalName = Resolve-CanonicalSourceName $src
        $mergedAliases = @()
        if (-not [string]::IsNullOrWhiteSpace($canonicalName) -and
            $Script:CanonicalSourceAliases.ContainsKey($canonicalName)) {
            $mergedAliases = @($Script:CanonicalSourceAliases[$canonicalName] |
                Where-Object { $_ -and $_.Trim() -ne '' -and $_ -ine $canonicalName } |
                Sort-Object -Unique)
        }
        if ($mergedAliases.Count -gt 0) {
            Write-Info "Merged aliases seen in event data: $($mergedAliases -join ', ')"
        }

        $sourceCredentialRoute = Get-SourceCredentialRoute -SourceName $src `
            -GlobalCredential $Credential `
            -DefaultSourceCredential $SourceCredential `
            -SourceCredentialOverrides $Script:SourceCredentialOverrides
        $sourceRemoteCredential = $sourceCredentialRoute.Credential

        # Skip detailed connectivity tests for the local machine
        if (Test-IsLocalComputer $src) {
            Write-Success "This is the local machine / DC -- connectivity is implicit."
            Write-Host ""
            continue
        }

        # Use cached pre-probe results for port checks when available
        $hasCached = $Script:SourceAccessCache.ContainsKey($src)

        # DNS resolution (always live -- fast and provides IP details)
        try {
            $dns = [System.Net.Dns]::GetHostEntry($src)
            Write-Success "DNS resolves to: $($dns.HostName) ($($dns.AddressList -join ', '))"
        } catch {
            Write-Fail "DNS resolution failed: $($_.Exception.Message)"
        }

        # ICMP ping (always live -- fast)
        try {
            $ping = Test-Connection -ComputerName $src -Count 2 -Quiet -ErrorAction Stop
            if ($ping) {
                Write-Success "ICMP ping: reachable"
            } else {
                Write-Warn "ICMP ping: no response (may be blocked by firewall)"
            }
        } catch {
            Write-Fail "ICMP ping failed: $($_.Exception.Message)"
        }

        # WinRM (TCP 5985) -- use cached result if available
        if ($hasCached) {
            if ($Script:SourceAccessCache[$src].WinRM) {
                Write-Success "WinRM (TCP 5985): open"
            } else {
                Write-Fail "WinRM (TCP 5985): closed or filtered"
            }
        } else {
            try {
                $tcp5985 = New-Object System.Net.Sockets.TcpClient
                $connect5985 = $tcp5985.BeginConnect($src, 5985, $null, $null)
                $wait5985 = $connect5985.AsyncWaitHandle.WaitOne(3000, $false)
                if ($wait5985 -and $tcp5985.Connected) {
                    Write-Success "WinRM (TCP 5985): open"
                } else {
                    Write-Fail "WinRM (TCP 5985): closed or filtered"
                }
                $tcp5985.Close()
            } catch {
                Write-Fail "WinRM (TCP 5985): $($_.Exception.Message)"
            }
        }

        # RPC (TCP 135) -- use cached result if available
        if ($hasCached) {
            if ($Script:SourceAccessCache[$src].RPC) {
                Write-Success "RPC (TCP 135): open"
            } else {
                Write-Fail "RPC (TCP 135): closed or filtered"
            }
        } else {
            try {
                $tcp135 = New-Object System.Net.Sockets.TcpClient
                $connect135 = $tcp135.BeginConnect($src, 135, $null, $null)
                $wait135 = $connect135.AsyncWaitHandle.WaitOne(3000, $false)
                if ($wait135 -and $tcp135.Connected) {
                    Write-Success "RPC (TCP 135): open"
                } else {
                    Write-Fail "RPC (TCP 135): closed or filtered"
                }
                $tcp135.Close()
            } catch {
                Write-Fail "RPC (TCP 135): $($_.Exception.Message)"
            }
        }

        # WS-Man session usability -- prefer cached in-run results so DIAG 3
        # stays non-interactive when alternate PSCredentials are configured.
        $invokeCommandState = Get-SourceAccessCapabilityState -SourceName $src -Capability 'InvokeCommand'
        if ($hasCached -and -not $Script:SourceAccessCache[$src].WinRM) {
            Write-Fail "WS-Man session: skipped (WinRM port closed)"
        } elseif ($invokeCommandState.Known) {
            if ($invokeCommandState.Usable) {
                Write-Success "WS-Man session: previously succeeded in this run"
            } else {
                Write-Fail "WS-Man session: $($invokeCommandState.FailureReason)"
            }
        } elseif ($sourceCredentialRoute.UsesExplicitCredential) {
            Write-Warn "WS-Man session: live probe skipped to avoid interactive prompting with the configured $($sourceCredentialRoute.RouteLabel) PSCredential ($($sourceCredentialRoute.CredentialUserName))."
        } else {
            try {
                $wsManParams = Get-TestWsManParameters -ComputerName $src -Credential $sourceRemoteCredential
                $null = Test-WSMan @wsManParams
                Write-Success "WS-Man session: succeeded"
            } catch {
                Write-Fail "WS-Man session: $($_.Exception.Message)"
            }
        }

        Write-Host ""
    }

    if ($reportResolvedSources.Count -eq 0) {
        Write-Info "No source machines identified -- nothing to test."
    }
    }
    Stop-OpTimer  # DIAG 3

    # ------------------------------------------------------------------
    #  DIAG 4: Event Log Health
    # ------------------------------------------------------------------
    Write-Phase "DIAG 4/6" "Event log health and relevant event coverage"

    $diag4LiveOnlyNotice = @($reportLiveOnlyDiagnosticNotices | Where-Object { $_.Section -eq 'DIAG 4' })
    if ($diag4LiveOnlyNotice.Count -gt 0) {
        foreach ($notice in $diag4LiveOnlyNotice) {
            Write-Info $notice.Message
        }
    } else {
    try {
        $logHealthParams = @{ ComputerName = $PDC; ErrorAction = 'Stop' }
        if ($Credential) { $logHealthParams['Credential'] = $Credential }

        $logHealth = Invoke-Command @logHealthParams -ScriptBlock {
            $secLog = Get-WinEvent -ListLog 'Security' -ErrorAction Stop
            $oldestEvent = $null
            try {
                $oldest = Get-WinEvent -LogName Security -MaxEvents 1 -Oldest -ErrorAction Stop
                $oldestEvent = $oldest.TimeCreated
            } catch {}

            $newestEvent = $null
            try {
                $newest = Get-WinEvent -LogName Security -MaxEvents 1 -ErrorAction Stop
                $newestEvent = $newest.TimeCreated
            } catch {}

            [PSCustomObject]@{
                MaxSizeMB      = [math]::Round($secLog.MaximumSizeInBytes / 1MB, 1)
                CurrentSizeMB  = [math]::Round($secLog.FileSize / 1MB, 1)
                RecordCount    = $secLog.RecordCount
                IsEnabled      = $secLog.IsEnabled
                LogMode        = $secLog.LogMode.ToString()
                OldestEvent    = $oldestEvent
                NewestEvent    = $newestEvent
            }
        }

        Write-Detail "Security log max size"  "$($logHealth.MaxSizeMB) MB"
        Write-Detail "Security log used"      "$($logHealth.CurrentSizeMB) MB"
        Write-Detail "Record count"           "$($logHealth.RecordCount)"
        Write-Detail "Log mode"               "$($logHealth.LogMode)"
        Write-Detail "Oldest event"           "$(if ($logHealth.OldestEvent) { "$((Convert-TzTime $logHealth.OldestEvent).ToString('yyyy-MM-dd HH:mm:ss')) $Script:TzAbbrev" } else { 'Unknown' })"
        Write-Detail "Newest event"           "$(if ($logHealth.NewestEvent) { "$((Convert-TzTime $logHealth.NewestEvent).ToString('yyyy-MM-dd HH:mm:ss')) $Script:TzAbbrev" } else { 'Unknown' })"

        # Calculate retention
        if ($logHealth.OldestEvent -and $logHealth.NewestEvent) {
            $retentionHours = [math]::Round(($logHealth.NewestEvent - $logHealth.OldestEvent).TotalHours, 1)
            Write-Detail "Effective retention"  "$retentionHours hours ($([math]::Round($retentionHours / 24, 1)) days)"

            if ($retentionHours -lt $SearchWindowHours) {
                Write-Warn "Security log retention ($retentionHours hrs) is shorter than your search window ($Script:SearchWindowHoursText hrs)!"
                Write-Warn "Events may have rolled off. Increase the log size or search sooner after lockout."
            }

            if ($logHealth.MaxSizeMB -lt 256) {
                Write-Warn "Security log max size ($($logHealth.MaxSizeMB) MB) is below the recommended 256 MB."
                Write-Warn "Consider increasing: wevtutil sl Security /ms:268435456"
            }
        }
    } catch {
        Write-Warn "Could not check event log health: $($_.Exception.Message)"
    }

    $eventCoverageRows = @($reportFindings.EventCoverageStatus |
        Sort-Object -Property Role, ComputerName, EventId)
    if ($eventCoverageRows.Count -gt 0) {
        Write-Host ""
        Write-Info "Relevant event coverage by queried host and event type:"
        foreach ($coverageRow in $eventCoverageRows) {
            $coverageColor = switch ($coverageRow.Status) {
                'OK'               { 'Green' }
                'WINDOW_TRUNCATED' { 'Yellow' }
                'NO_EVENTS'        { 'Yellow' }
                default            { 'Red' }
            }
            $coverageHoursText = if ($null -ne $coverageRow.CoverageHours) { "$($coverageRow.CoverageHours) hrs" } else { 'n/a' }
            Write-Host "      [$($coverageRow.Status)] $($coverageRow.Role) | $($coverageRow.ComputerName) | $($coverageRow.EventId) $($coverageRow.EventName) | Oldest: $($coverageRow.OldestAvailable) | Coverage: $coverageHoursText | Via: $($coverageRow.Transport)" -ForegroundColor $coverageColor
            if ($coverageRow.Note) {
                Write-Host "          -> $($coverageRow.Note)" -ForegroundColor DarkGray
            }
        }

        $truncatedCoverageRows = @($eventCoverageRows | Where-Object { $_.Status -eq 'WINDOW_TRUNCATED' })
        $noEventCoverageRows = @($eventCoverageRows | Where-Object { $_.Status -eq 'NO_EVENTS' })
        $unavailableCoverageRows = @($eventCoverageRows | Where-Object { $_.Status -in @('UNAVAILABLE', 'QUERY_FAILED') })

        if ($truncatedCoverageRows.Count -gt 0) {
            Write-Warn "$($truncatedCoverageRows.Count) relevant host/event coverage check(s) start inside the requested $($Script:SearchWindowHoursText)-hour window."
            Write-Warn "Historical evidence before the listed oldest retained timestamps may be missing even when the host is reachable."
        }
        if ($noEventCoverageRows.Count -gt 0) {
            Write-Warn "$($noEventCoverageRows.Count) relevant host/event coverage check(s) found no retained events of that type."
        }
        if ($unavailableCoverageRows.Count -gt 0) {
            Write-Warn "$($unavailableCoverageRows.Count) relevant host/event coverage check(s) could not be assessed because the event-log transport was unavailable or the query failed."
        }
    }
    }

    # ------------------------------------------------------------------
    #  DIAG 5: NLA / RDP vs Network Logon Type Explanation
    # ------------------------------------------------------------------
    Write-Phase "DIAG 5/6" "Logon type analysis and known quirks"

    $dc4625Types = @($reportDiagnosticDisplayData.Diag5Groups)

    foreach ($typeGroup in $dc4625Types) {
        $lt = $typeGroup.LogonType
        $ltName = $typeGroup.LogonTypeName
        $count = $typeGroup.Count
        Write-Host "    $count event(s) with Logon Type $ltName" -ForegroundColor White

        foreach ($guidanceLine in @($typeGroup.Guidance)) {
            Write-Info $guidanceLine
        }
        Write-Host ""
    }

    if ($dc4625Types.Count -eq 0) {
        Write-Info "No DC 4625 events to analyze."
    }

    # ------------------------------------------------------------------
    #  DIAG 6: Confidence Score
    # ------------------------------------------------------------------
    Write-Phase "DIAG 6/6" "Investigation confidence assessment"

    $confidenceScore = $reportDiagnosticDisplayData.ConfidenceScore
    $confidenceMax = $reportDiagnosticDisplayData.ConfidenceMax
    $confidencePct = $reportDiagnosticDisplayData.ConfidencePct
    $confidenceLevel = $reportDiagnosticDisplayData.ConfidenceLevel
    $confidenceColor = $reportDiagnosticDisplayData.ConfidenceColor

    Write-Host ""
    Write-Host "    Confidence Score: " -ForegroundColor White -NoNewline
    Write-Host "$confidenceScore / $confidenceMax ($confidencePct%)" -ForegroundColor $confidenceColor -NoNewline
    Write-Host "  [$confidenceLevel]" -ForegroundColor $confidenceColor
    Write-Host ""

    foreach ($noteRow in @($reportDiagnosticDisplayData.ConfidenceNoteRows)) {
        Write-Host "    $($noteRow.Text)" -ForegroundColor $noteRow.Color
    }

    Write-Host ""

    # Provide targeted recommendations based on what's missing
    $diagRecommendations = @($reportDiagnosticDisplayData.Recommendations)
    $auditpolCommands = @($reportDiagnosticDisplayData.AuditPolicyCommands)

    if ($diagRecommendations.Count -gt 0) {
        Write-Host "    DIAGNOSTIC RECOMMENDATIONS:" -ForegroundColor Yellow
        Write-Host ""
        $i = 1
        foreach ($rec in $diagRecommendations) {
            Write-Host "    $i. $rec" -ForegroundColor White
            $i++
        }
        Write-Host ""

        # Only show auditpol commands if there are actually policies to change
        if ($auditpolCommands.Count -gt 0) {
            Write-Host "    Quick fix for audit policies (run on DC or via GPO):" -ForegroundColor Gray
            foreach ($cmd in $auditpolCommands) {
                Write-Host "      $cmd" -ForegroundColor DarkCyan
            }
            Write-Host ""
        }
    } else {
        Write-Success "No additional recommendations -- all diagnostic checks passed."
    }

    Write-Banner "DIAGNOSTIC COMPLETE" "Magenta"
}

Write-Host ""
