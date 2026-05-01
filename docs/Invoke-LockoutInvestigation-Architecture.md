# Technical Architecture Document

| Field | Value |
|---|---|
| Document Title | Active Directory Account Lockout Investigation Tool - Technical Architecture Document |
| Primary Script | `Invoke-LockoutInvestigation.ps1` |
| Script Version Surface | `3.0` |
| Document Scope | Current production script architecture and internal helper boundaries |
| Behavioral Source of Truth | `Invoke-LockoutInvestigation.ps1` |
| Supporting References | `docs/R-014_Replay_Design.md`, `docs/F-003_N-013_Remediation_Mode_Design.md`, runtime artifacts under `output/` |
| Last Reconciled | `2026-04-04` |

## Document Contract

- This document describes the current architecture of `Invoke-LockoutInvestigation.ps1`.
- When this document and the script disagree, the script is authoritative.
- Scope is the production script surface first. Standalone validators and design docs are secondary references, not part of the production script contract unless explicitly called out.
- The document is intentionally architecture-level. It explains the current helper ownership boundaries, phase flow, data contracts, transports, and supported behavior without pinning itself to fragile line-by-line implementation details.

***

## Architecture Overview

### Purpose

`Invoke-LockoutInvestigation.ps1` is a monolithic PowerShell 5.1 investigation script with helper-backed analysis, reporting, replay, remediation-planning, and limited remediation-apply subsystems. Its goal is to trace an account lockout from domain-controller evidence to source-host activity, enrich that evidence with process- and component-level context, separate likely lockout causes from lockout fallout, and present operator-facing root-cause guidance with explicit confidence and data-gap signaling.

The script is built around these principles:

- **Evidence first**: collect and normalize DC events, then source-host events, then component inventory, then derive higher-level interpretation.
- **StrictMode-safe state**: `Set-StrictMode -Version Latest` and `$ErrorActionPreference = 'Stop'` are global defaults; helper logic defensively checks mixed object shapes.
- **Single findings contract**: raw evidence, derived analysis, data gaps, remediation rows, and display inputs all flow through a shared ordered-hashtable findings model backed by `Generic.List[T]`.
- **Transport-aware resilience**: the script distinguishes RPC/DCOM event queries from WinRM-based remote execution and caches blocking capability failures so later phases do not keep retrying doomed paths.
- **Helper-backed derived analysis**: timeline, root-cause, confidence, remediation-plan, replay, and HTML generation are no longer pure inline logic; they rebuild from explicit inputs instead of ambient phase-local variables.
- **Honest uncertainty**: the script surfaces blind spots, coverage failures, and evidence limitations instead of silently assuming completeness.

### High-Level Flow

```mermaid
flowchart TD
    A["Startup and Context Resolution"] --> B["Phase 1\nPer-DC account status"]
    B --> C["Phase 2\n4740 lockout collection"]
    C --> D["Phase 3\nDC auth failures\n4776 / 4771 / 4625"]
    D --> E["Source identity normalization\nand pre-probe"]
    E --> F["Phase 4\nSource event collection\n4625 / 4648 / 4624 / 4688"]
    F --> G["Phase 5\nComponent enumeration\nTasks / Services / IIS / CredMan"]
    G --> H["Lockout timeline analysis"]
    H --> I["Phase 6\nRoot-cause analysis"]
    I --> J["Phase 7\nLate live coverage / audit collection"]
    J --> K["Snapshot packaging"]
    K --> L["Replay-safe analysis helpers"]
    L --> M["Optional remediation plan/apply"]
    M --> N["Final summary / HTML render bundle"]
    N --> O["Optional diagnostic output"]
```

### Current Product Boundary

The production script surface includes:

- investigation across AD, DC event logs, and relevant source hosts
- optional HTML output
- optional diagnostic mode
- optional account unlock
- optional deep lineage enrichment
- optional DC-only Netlogon corroboration
- supported remediation modes `Plan` and `Apply`

The production script surface does **not** currently include:

- public replay/save CLI parameters
- source-host Netlogon collection
- Netlogon-based process attribution
- Netlogon-based threshold-crossing proof
- a guaranteed literal reconstruction of the internal `badPwdCount` transition

Standalone support tooling under `tools/` can help interpret or validate behavior, but those scripts are not part of the supported operator contract of `Invoke-LockoutInvestigation.ps1`.

***

## Supported Operator Surface

### Core Investigation Parameters

| Parameter | Type | Default | Current Behavior |
|---|---|---:|---|
| `AccountName` | `string` | required | Accepts `sAMAccountName`, UPN, or `DOMAIN\user`. Startup logic normalizes the input, resolves the effective account/domain context, and preserves the original input for display. |
| `HoursBack` | `int` | `24` | Relative search window length in hours. Range `1..720`. Cannot be combined with explicit `-StartTime`. |
| `StartTime` | `datetime` | unset | Explicit window start. Requires `-EndTime`. |
| `EndTime` | `datetime` | now | Search window end. May anchor a historical `-HoursBack` window or close an explicit `-StartTime` / `-EndTime` range. |
| `SearchAllDCs` | `switch` | off | Expands DC event collection beyond the PDC Emulator. Phase 1 still queries all DCs for per-DC account status regardless. |
| `MaxEvents` | `int` | `50000` | Upper bound for each event-log query. Used by both DC and source-host event retrieval helpers. |

### Output and Analysis Parameters

| Parameter | Type | Default | Current Behavior |
|---|---|---:|---|
| `OutputHTML` | `switch` | off | Generates an HTML report via the helper-backed render path. Current filename format is `LockoutReport_<AccountName>_<yyyy-MM-dd_HH-mm-ss>.html`. |
| `OutputPath` | `string` | current directory | Directory for HTML output. Must already exist. |
| `Diagnostic` | `switch` | off | Enables the extended DIAG 1-6 output set and the additional host/event coverage probes. |
| `DisplayTimezone` | `string` | local timezone | Converts displayed timestamps via `Convert-TzTime`. |
| `VerboseTimestamps` | `switch` | off | Switches timeline event-line formatting from `HH:mm:ss` to full `yyyy-MM-dd HH:mm:ss`. |
| `ShowFullProcessPath` | `switch` | off | Uses full executable paths in applicable source-process and hint output instead of leaf filenames. |

### Connectivity and Credential Parameters

| Parameter | Type | Default | Current Behavior |
|---|---|---:|---|
| `Credential` | `PSCredential` | current security context | Used for AD queries, DC event queries, and remote operations unless a more specific source-host credential route applies. |
| `SourceCredential` | `PSCredential` | unset | Overrides `-Credential` for source-host operations only. |
| `SourceCredentialMap` | `hashtable` | unset | Per-source `PSCredential` overrides keyed by source alias, IP, or hostname. Keys are normalized through the canonical source-alias map after source discovery. |
| `ProbeAllSources` | `switch` | off | Disables the default TCP pre-probe gating and attempts all source-host operations regardless of pre-probed port availability. |
| `IncludeSuccessEvents` | `switch` | off | Collects source-host `4624` success events as optional baseline/reset context. |

### Optional Enrichment Parameters

| Parameter | Type | Default | Current Behavior |
|---|---|---:|---|
| `CollectNetlogon` | `switch` | off | Enables DC-only Netlogon host/time corroboration. Reads the locking DC's `netlogon.log` / `netlogon.bak`, derives a summary, and renders it as corroboration only. |
| `DeepProcessLineage` | `switch` | off | Enables bounded explicit-credential process lineage analysis beyond the immediate parent process. |
| `LineageMaxDepth` | `int` | `4` | Maximum parent hops when `-DeepProcessLineage` is enabled. Range `1..6`. Rejected at startup if supplied without `-DeepProcessLineage`. |

### Remediation Parameters

| Parameter | Type | Default | Current Behavior |
|---|---|---:|---|
| `RemediationMode` | `string` | `Off` | `Off`, `Plan`, or `Apply`. `Plan` derives supported prerequisite-fix rows. `Apply` executes only the supported local/WinRM-backed rows. |
| `RemediationActions` | `string[]` | all supported | Supported values: `DcAuditPolicy`, `SourceAuditPolicy`, `ProcessCommandLine`. Requires `-RemediationMode Plan|Apply`. |
| `RemediationTargets` | `string[]` | `AllRelevantHosts` | Supported values: `RelevantDCs`, `RelevantSources`, `AllRelevantHosts`. Requires `-RemediationMode Plan|Apply`. |
| `UnlockAccount` | `switch` | off | Calls `Unlock-ADAccount` at the end of the run if the account is currently locked. |

### Common PowerShell Behavior

The script is declared with `[CmdletBinding(SupportsShouldProcess)]`. That means `-WhatIf` and `-Confirm` apply to supported mutation paths, specifically:

- `-UnlockAccount`
- `-RemediationMode Apply`

There is **no** public replay/save parameter surface. Snapshot/replay entrypoints exist as internal helpers only.

***

## Core Runtime State and Data Contracts

### Global Runtime State

The script remains monolithic, but its architecture now depends on a small set of explicit global state structures:

| State Object | Role |
|---|---|
| `$Script:Findings` | Shared ordered-hashtable evidence and derived-results contract used by console output, HTML output, diagnostics, remediation, snapshot packaging, and replay-safe rendering. |
| `$Script:Timings` | Phase and operation timing rows. Used for verbose performance breakdowns and hotspot analysis. |
| `$Script:EventPropCache` | Event field-bag cache keyed by machine and record identity. Retained across Phases 2, 3, and 4. |
| `$Script:CurrentEventPropPhase` | Phase label used for phase-scoped `Get-EventProp` / `Get-EventFieldBag` runtime stats. |
| `$Script:SourceAccessCache` | Canonical-source connectivity cache capturing DNS, WinRM, RPC, reachability, and preferred method. |
| `$Script:SourceEvidence` | Per-source evidence ledger used by confidence and data-gap logic. |
| `$Script:SourceAliasMap` / `$Script:CanonicalSourceAliases` | Alias-to-canonical and canonical-to-alias mappings used to collapse IP/hostname/workstation variants into stable source identities. |
| `$Script:SourceCredentialOverrides` | Canonicalized per-source credential override map derived from `-SourceCredentialMap`. |
| `$Script:LocalhostAliases` / `$Script:CanonicalLocalSource` | Special-case localhost/DC alias collapse state. |

### Findings Contract

`$Script:Findings` is the central architecture contract. Every collection is a `Generic.List[T]` to avoid repeated array-copy costs.

| Findings Key | Category | Meaning |
|---|---|---|
| `AccountStatus` | Raw evidence | Per-DC account lockout and bad-password attributes from Phase 1. |
| `LockoutEvents` | Raw evidence | Phase 2 `4740` rows with lockout time, DC, and `CallerComputer`. |
| `NTLMFailures` | Raw evidence | Phase 3 `4776` rows. |
| `KerberosFailures` | Raw evidence | Phase 3 `4771` rows. |
| `DCFailedLogons` | Raw evidence | Phase 3 DC-side `4625` rows. |
| `SourceMachines` | Normalized context | Canonical source identity list after alias collapse. |
| `SourceFailedLogons` | Raw evidence | Phase 4 source-host `4625` rows. |
| `SourceSuccessLogons` | Raw evidence | Optional Phase 4 source-host `4624` rows when `-IncludeSuccessEvents` is enabled. |
| `ExplicitCredLogons` | Raw evidence + enrichment | Phase 4 source-host `4648` rows, optionally enriched with `4688` and lineage data. |
| `ScheduledTasks` | Inventory | Phase 5 scheduled-task rows. |
| `Services` | Inventory | Phase 5 Windows service rows. |
| `IISAppPools` | Inventory | Phase 5 IIS application-pool rows. |
| `CredentialEntries` | Inventory | Phase 5 Credential Manager rows. |
| `AuditPolicyStatus` | Late live coverage | Core Phase 7 PDC-centered audit-policy verification rows. |
| `EventCoverageStatus` | Late live coverage | DIAG/event-retention coverage rows per host/event type. |
| `HostAuditCoverageStatus` | Late live coverage | Best-effort host audit/GPO coverage rows used by diagnostics and remediation mode. |
| `DataGaps` | Derived ledger | Consolidated blind-spot ledger rebuilt from current evidence and coverage state. |
| `RootCauseHints` | Derived analysis | Phase 6 synthesized root-cause hint rows. |
| `LockoutTimeline` | Derived analysis | Timeline rows containing pre-lockout observed bad-password events, consequence buckets, and attempt metrics. |
| `NetlogonEvidence` | Derived corroboration | Optional DC-only Netlogon corroboration rows with raw matched records plus derived summary fields. |
| `RemediationPlan` | Derived remediation | Findings-driven plan rows for supported prerequisite fixes. |
| `RemediationResults` | Derived remediation | Durable apply-mode result rows. |
| `DiagnosticResults` | Reserved / legacy-compatible | Diagnostic collection slot retained in the shared contract even though most current DIAG output is helper-backed at render time. |

### Snapshot and Replay Contract

The script now has an **internal** snapshot/replay architecture:

- `New-LockoutInvestigationSnapshot` packages invocation context, account/domain context, findings, source evidence, source access summary, and timings into a single contract object.
- `Export-LockoutInvestigationSnapshot` and `Import-LockoutInvestigationSnapshot` persist and normalize that contract as CLIXML.
- Snapshot schema is currently internal `SchemaVersion 1.1`.
- Replay-safe analysis is handled by `Invoke-LockoutAnalysisFromSnapshot`.
- Replay-safe render bundling is handled by `Get-ReplaySafeRenderData`.
- Internal entrypoints `Invoke-LockoutReplayAnalysis` and `Invoke-LockoutReplayRender` exist, but the production script does **not** expose a public replay/save CLI.

Current replay-v1 boundaries are explicit:

- **Replay-safe outputs**: core investigation summary, `LockoutTimeline`, `RootCauseHints`, `DataGaps`, confidence, recommendations, HTML content, final summary, and DIAG 2 / DIAG 5 / DIAG 6 render data.
- **Live-only diagnostics**: DIAG 1, DIAG 3, and DIAG 4 remain explicitly live-only and are notice-based in replay mode.

***

## Execution Architecture

### Phase 0 - Startup, Context Resolution, and Guard Rails

The script starts with conceptual Phase 0 work before the numbered `1/7` phase banners begin:

- validates mutually exclusive time-window combinations
- enforces remediation and lineage parameter dependencies
- parses `AccountName` into the effective account/domain target
- resolves the domain, PDC Emulator, all DCs, and RODC context
- retrieves default-domain password policy values such as lockout threshold, observation window, and Kerberos max clock skew
- initializes caches, findings collections, timezone state, and source identity/credential routing scaffolding

Phase 0 is also where the script establishes the invariants that later helpers depend on:

- `HoursBack` / `StartTime` / `EndTime` become a normalized search window
- `RemediationActions` and `RemediationTargets` are normalized to effective arrays
- `LineageMaxDepth` is rejected unless deep lineage is enabled

### Phase 1 - Account Status Across All Domain Controllers

Phase 1 always queries every discovered DC for the target account's state using `Get-ADUser`, retrieving:

- `LockedOut`
- `BadPwdCount`
- `BadPasswordTime`
- `AccountLockoutTime`
- `PasswordLastSet`
- `LastLogonDate`

This phase populates `Findings.AccountStatus` and gives the operator a distributed account-state view. It is not the primary source-identification phase, but it provides critical context when the bad-password count or lockout state differs across DCs.

### Phase 2 - Lockout Event Collection (`4740`)

Phase 2 anchors the investigation with `4740` lockout events from the PDC Emulator by default, or from all DCs when `-SearchAllDCs` is enabled.

Important implementation details:

- Event retrieval uses `Get-AccountScopedEvents` and the common event-query pipeline.
- The raw XML schema quirk of `4740` is preserved: the rendered `CallerComputer` value comes from the XML field named `TargetDomainName`, not from a literal `CallerComputer` node.
- Collected rows populate `Findings.LockoutEvents` with `TimeCreated`, `DomainController`, `LockedAccount`, and `CallerComputer`.

Phase 2 also seeds the initial source-host candidate set from `CallerComputer`.

### Phase 3 - DC Authentication Failure Analysis (`4776`, `4771`, `4625`)

Phase 3 is the primary DC-side failure-correlation stage.

Current behavior:

- `4776` NTLM failures are queried with exact named-node XPath where possible and fall back to broad `EventData` filtering if necessary.
- `4771` Kerberos failures and DC-side `4625` failures use the shared `Get-AccountScopedEvents` helper with exact account-match XPath first and broad fallback second.
- All event normalization flows through the field-bag helpers rather than direct ad hoc XML/property reads.

Output of this phase:

- `Findings.NTLMFailures`
- `Findings.KerberosFailures`
- `Findings.DCFailedLogons`

Phase 3 also collects protocol, failure-reason, and logon-process context that later root-cause logic depends on. After DC evidence is collected, the script merges source candidates from:

- Phase 2 `CallerComputer`
- `4776` source workstation
- `4771` client address
- `4625` source IP / workstation data

### Source Identity Normalization and Pre-Probe

After Phase 3, source identities are normalized before source-host collection begins.

This subsystem:

- collapses local aliases such as `::1`, `127.0.0.1`, `localhost`, the DC short name, and the DC FQDN into one canonical local source
- merges workstation/IP/hostname aliases into canonical source identities
- records reverse alias mappings so operator output can still show raw aliases where useful
- normalizes any supplied `-SourceCredentialMap` through the canonical alias map
- pre-probes sources for DNS, WinRM, and RPC reachability unless `-ProbeAllSources` is set
- creates/updates per-source evidence rows and connectivity cache entries

The result is a canonical source list in `Findings.SourceMachines` plus reusable source-routing and access-state caches for later phases.

### Phase 4 - Source Event Collection and Process Enrichment

Phase 4 queries the relevant source hosts for higher-fidelity evidence:

- source-host `4625`
- source-host `4648`
- optional source-host `4624`
- source-host `4688` process-creation evidence for enrichment

This phase is where most process attribution happens.

Current architecture details:

- Event retrieval uses the same `Get-RemoteWinEvent` / `Get-AccountScopedEvents` stack as DC-side queries.
- RPC/DCOM is the default event-query path.
- WinRM XML fallback is used when RPC is blocked or when cached capability state already proves RPC is unusable for the remainder of the run.
- Blocking transport/auth failures are cached so later stages do not keep retrying the same unusable capability.
- `4648` explicit-credential rows are correlated to nearby failure evidence and then enriched with `4688` process data where available.
- Immediate parent-process evidence may come from retained `4688` history or a clearly labeled live snapshot fallback.

Phase 4 populates:

- `Findings.SourceFailedLogons`
- `Findings.SourceSuccessLogons` when enabled
- `Findings.ExplicitCredLogons`

### Deep Process Lineage (Optional)

`-DeepProcessLineage` extends Phase 4 explicit-credential attribution. It is **opt-in** and applies only to failure-correlated explicit-credential (`4648`) process analysis.

When enabled, the script may:

- walk bounded retained `4688` ancestry for the relevant seed process
- use a bounded live `Win32_Process` chain as an auxiliary continuation where historical retention ends
- format a compact lineage string for root-cause and HTML surfaces

This is an operator aid, not a new source of lockout-causality truth. The current implementation preserves the boundary between:

- direct evidence about the explicit-credential process itself
- auxiliary lineage context beyond the immediate process

### Phase 5 - Component Enumeration on Source Hosts

Phase 5 enumerates stale-credential candidates on reachable relevant sources:

- scheduled tasks
- Windows services
- IIS application pools
- Credential Manager entries

Current architecture characteristics:

- remote execution is local or WinRM-based
- source-host credential routing follows the canonicalized current-session / global / default-source / per-source override precedence
- some legacy-native fallback paths remain intentionally constrained, especially where alternate credentials would require unsafe plaintext password handling on native command lines

Phase 5 populates:

- `Findings.ScheduledTasks`
- `Findings.Services`
- `Findings.IISAppPools`
- `Findings.CredentialEntries`

### Lockout Timeline Analysis

The timeline stage is now helper-backed through `Get-LockoutTimelineAnalysisData`.

Its job is to rebuild `Findings.LockoutTimeline` from explicit findings input and current policy values.

The current model is:

- anchor on each collected `4740`
- compute the observation window using the effective domain lockout window
- gather the full in-window observed bad-password candidate set
- split events into:
  - observed pre-lockout bad-password set
  - within-window reclassified consequences
  - true post-lockout consequences
- carry forward prior attempts outside the lockout window for operator context
- compute deduplicated attempt metrics separately from raw event counts

Critical boundary:

- the timeline is an **observation-window model**
- it does **not** claim to reconstruct the literal internal `badPwdCount` threshold-crossing subset
- optional Netlogon evidence is evaluated against the same window but remains separate corroboration

### Netlogon Corroboration (Optional, DC-Only)

When `-CollectNetlogon` is enabled, the timeline stage also derives DC-only Netlogon corroboration through `Get-NetlogonEvidenceData`.

Current scope:

- reads `%windir%\debug\netlogon.log` and `%windir%\debug\netlogon.bak` on the relevant locking DC
- if the DC is remote from the execution host, the helper can read via the DC's `admin$` path when access allows
- keeps the full matched row set in `Findings.NetlogonEvidence`
- derives a summary via `Get-NetlogonPatternSummary`
- renders summary-first, with default row output limited to `Returns` rows

Important architectural boundary:

- Netlogon is **opt-in**
- Netlogon is **DC-only**
- Netlogon is **corroboration-only**
- it may strengthen host/time interpretation
- it does **not** change causal counts, process attribution, or threshold-crossing claims

### Phase 6 - Root-Cause Analysis and Hint Generation

Phase 6 is now centered on `Get-RootCauseAnalysisData`.

The helper:

- chooses the primary failed-logon evidence source (source-host `4625` preferred, DC-side fallback when source evidence is weaker)
- groups explicit-credential patterns from `4648`
- groups failed-logon patterns by source, logon type, auth package, process, and timing
- generates actionable hint rows for:
  - scheduled tasks
  - services
  - IIS application pools
  - cached credentials
  - clock skew
  - RODC forwarding / stale cache risk
  - lockout sources visible only via `4740`

Output becomes `Findings.RootCauseHints`.

Current architectural intent:

- hints are evidence-backed operator guidance, not proof obligations
- explicit-credential evidence is preferred for network-logon process attribution
- component inventory hints are marked `VERIFIED` or `UNVERIFIED` depending on whether matching authentication failures were actually observed

### Phase 7 - Late Live Coverage and Audit Policy Collection

Phase 7 is no longer just a small inline audit-policy check. It is now the late live collection boundary owned by `Invoke-LockoutLateLiveCollection`.

This subsystem collects:

- core PDC-centered audit policy rows (`Findings.AuditPolicyStatus`)
- relevant host/event retention coverage (`Findings.EventCoverageStatus`)
- relevant host audit/GPO coverage (`Findings.HostAuditCoverageStatus`)
- optional additional success-context data needed by later display logic
- rebuilt `DataGaps` state from current evidence and coverage

This matters architecturally because:

- replay-safe analysis cannot be treated as if all live collection ends after Phase 5
- remediation mode depends on the host coverage rows built here
- diagnostics and HTML reporting depend on these late coverage rows

### Snapshot Packaging, Replay-Safe Analysis, and Render Bundling

After the live collection phases complete, the main script packages the run into a snapshot and then uses helper-backed analysis/rendering even on the live path.

Current sequence:

1. `New-LockoutInvestigationSnapshot` packages findings plus context.
2. `Invoke-LockoutAnalysisFromSnapshot` rebuilds replay-safe derived state:
   - timeline
   - root-cause hints
   - confidence
   - diagnostic recommendations
   - remediation plan
3. `Get-ReplaySafeRenderData` builds the final render bundle:
   - final summary
   - DIAG 2 display data
   - DIAG 5/6 display data
   - HTML content when requested

The live path therefore already uses the same helper-backed render bundle that internal replay would use for supported surfaces.

### Remediation Planning and Apply

Remediation mode is now part of the supported production script surface.

Current supported actions:

- `DcAuditPolicy`
- `SourceAuditPolicy`
- `ProcessCommandLine`

Current supported target scopes:

- `RelevantDCs`
- `RelevantSources`
- `AllRelevantHosts`

Architecture:

- `Get-RemediationPlanData` derives plan rows from invocation context, host coverage state, and current findings.
- `Invoke-RemediationApplyData` executes only the supported actions through local or WinRM mutation.
- `Sync-RemediationVerificationState` rebuilds coverage/data-gap state so same-run reporting reflects the post-apply state honestly.
- Results are stored durably in `Findings.RemediationResults`.

The current contract does **not** include:

- domain GPO authoring
- log sizing / retention mutation
- arbitrary host remediation
- source-host actions beyond the supported audit-policy and process-command-line settings

### Final Summary, HTML Output, and Diagnostic Mode

Final reporting is built from the replay-safe render bundle, even on live runs.

Current behavior:

- final summary is derived through `Get-LockoutFinalSummaryData`
- DIAG 5/6 display state is derived through `Get-ReplaySafeDiagnosticDisplayData`
- DIAG 2 display state is derived through `Get-DiagnosticRawDumpDisplayData`
- HTML report content is derived through `Get-LockoutHtmlReportContent`

Current HTML characteristics:

- filename: `LockoutReport_<AccountName>_<yyyy-MM-dd_HH-mm-ss>.html`
- includes `Data Gaps` early in the report
- includes timeline, raw evidence, component inventory, audit coverage, optional remediation sections, and optional Netlogon sections
- uses summary-first Netlogon rendering with `Returns` rows only by default

Diagnostic mode currently contains six operator-visible sections:

- DIAG 1: lockout policy / FGPP
- DIAG 2: raw event dump and field interpretation
- DIAG 3: source connectivity diagnostics
- DIAG 4: event log health and retention coverage
- DIAG 5: logon-type analysis
- DIAG 6: confidence score and recommendations

DIAG 1, DIAG 3, and DIAG 4 are still live-only in the internal replay model.

***

## Cross-Cutting Subsystems

### Event Query and Normalization Stack

The event acquisition path is shared across the script.

#### `Get-RemoteWinEvent`

This wrapper is the script's unified event-query boundary. It:

- normalizes localhost references
- distinguishes RPC/DCOM event queries from WinRM XML fallback
- supports exact XPath queries and `FilterHashtable` queries
- optionally throws on query failure so callers can make explicit fallback decisions
- records per-query timing
- returns live event records for RPC queries and XML-backed wrapper records for WinRM fallback

#### `Get-AccountScopedEvents`

This helper is the preferred account-scoped query entrypoint.

It currently:

- prefers exact named-node XPath account matching
- falls back to broad `EventData` filtering when necessary
- can switch the fallback transport when a blocking failure proves the original transport is unusable
- short-circuits broad fallbacks when capability state already proves that no viable event-log transport remains

#### Field Extraction

Current field extraction is centered on `Get-EventFieldBag` and `Get-EventProp`.

Behavior:

- parse XML once per event
- cache the named field bag by stable event identity
- augment missing fields from `Properties[]` where necessary
- support XML-backed WinRM wrapper records and live event objects uniformly
- retain the cache across Phases 2, 3, and 4
- emit phase-scoped runtime summary information through `Write-EventPropRuntimeSummary`

The older architecture description that implied the event-property cache is cleared between phases is no longer correct.

### Source Identity, Connectivity, and Credential Routing

Source handling is a distinct subsystem rather than an incidental side effect of event collection.

Current responsibilities:

- canonicalize local and remote source aliases
- preserve alias-to-canonical mappings for display and correlation
- pre-probe connectivity to WinRM and RPC
- track blocking capability failures separately from simple reachability
- route credentials per source using the precedence:
  - local execution context
  - per-source override
  - default source credential
  - global credential
  - current session

This subsystem is why later phases can:

- stop retrying blocked transports
- maintain stable source identity across IP/hostname/workstation variants
- report credential-route labels honestly in remediation output

### Data Gap Ledger

`DataGaps` is the script's consolidated blind-spot model.

It is not a log of random warnings. It is a rebuilt ledger derived from:

- source access state
- event retention coverage
- audit-policy / host coverage
- explicit evidence shortages

This allows console output, HTML output, and confidence logic to reason about the same blind-spot state without re-probing the environment.

### Confidence and Recommendation Model

Confidence is no longer just an inline final-summary calculation.

Current architecture:

- `Get-InvestigationConfidence` scores evidence completeness
- `Get-DiagnosticRecommendationData` turns current findings and confidence state into DIAG 6 recommendations
- final summary and DIAG 6 render from explicit helper output

Important boundary:

- confidence communicates investigative completeness
- it does not convert partial evidence into proof
- Netlogon corroboration alone does not raise the script to process-attribution certainty

***

## Transport, Security, and Performance Model

### Transport Model

The script intentionally uses different transports for different problem domains.

| Area | Current Primary Path | Notes |
|---|---|---|
| AD discovery and account state | AD cmdlets over domain connectivity | Uses `Get-ADDomain`, `Get-ADUser`, password-policy reads, FGPP queries, and related AD lookups. |
| DC and source event queries | RPC/DCOM `Get-WinEvent` first | This is the default event-query path. |
| Remote event fallback | WinRM `Invoke-Command` + `ToXml()` | Used when RPC event queries are blocked or when cached capability state forces the switch. |
| Source inventory and remediation | Local execution or WinRM `Invoke-Command` | Phase 5, late Phase 7 host coverage, live process snapshots, and remediation apply use this path. |
| Netlogon corroboration | Local path or DC `admin$` read | Still DC-only by scope. |

Important architectural rule:

- WinRM availability does **not** mean `Get-WinEvent -ComputerName` is available.
- RPC/DCOM event queries and WinRM remote execution are separate capability tracks and are modeled that way in the script.

### Security Model

The script is privileged and intentionally reads sensitive authentication evidence.

Key points:

- credentials remain in memory only as `PSCredential` objects
- remote mutation is gated behind `SupportsShouldProcess`
- one source-host failure should not abort the whole investigation
- remote scriptblocks are fixed helper logic, not user-supplied arbitrary code

Minimum-privilege expectations vary by operation:

- AD reads: authenticated domain access
- DC Security log reads: Event Log Readers or equivalent delegation
- source-host event reads and component enumeration: local administrator or equivalent delegated access depending on the operation
- remediation apply and account unlock: elevated rights appropriate to the target mutation

### Performance Model

Current performance-sensitive areas are:

| Area | Current Behavior |
|---|---|
| DC event collection | Linear with DC count and query volume; exact account XPath reduces transfer volume. |
| Source-host collection | Linear with source count; pre-probe and blocked-capability caching reduce wasted network time. |
| Field extraction | Cache-retained across Phases 2/3/4; phase-scoped stats are surfaced in verbose output. |
| Phase 4 `4688` enrichment | Helper-backed, with conservative reuse of extracted field bags rather than repeated XML parsing. |
| Netlogon corroboration | Account-level parsed-line caching prevents repeated whole-log reparsing per lockout window. |
| HTML/report generation | Still a significant cost on wide windows because lockout/timeline/render volume scales with incident count. |

Known current reality:

- The event-property cache is retained across Phases 2/3/4.
- XML parse time is measurable but not currently the dominant runtime driver.
- High lockout counts mainly stress timeline assembly, output rendering, and large evidence surfaces.
- The script still processes source hosts sequentially; no general parallel execution model exists in the current design.

***

## Known Limitations and Non-Goals

### Architectural Limitations

- The script does **not** prove the literal internal `badPwdCount` threshold-crossing subset. It models the observed pre-lockout bad-password set within the effective observation window.
- Netlogon corroboration is not process attribution and not threshold proof.
- Source-host Netlogon collection is not currently supported.
- Replay/save is an internal architecture capability, not a public supported operator surface.
- Multi-host work remains sequential rather than parallelized.

### Evidence Limitations

- `4740` `CallerComputer` can still be blank for some authentication paths.
- Some protocols and application stacks do not generate a fully attributable source-host evidence trail.
- Historical `4688` retention may be insufficient for deep ancestry even when live process snapshots still show a current parent chain.
- RODC forwarding and password-cache behavior still require interpretation alongside current replication state.

### Current Environment-Specific Limitation

In the currently validated environment, the script still cannot verify source-host audit/GPO coverage on `ip-10-55-154-226.us-west-2.compute.internal` through a supported remote path. That limitation is surfaced honestly through host coverage and `DataGaps`; it is a documented limitation, not a hidden failure.

### Non-Goals for the Current Production Contract

The current script architecture does **not** attempt to provide:

- source-host Netlogon widening
- Netlogon-based process claims
- Netlogon-based confidence ceilings
- public machine-readable export APIs
- public replay/save CLI productization
- a last-minute fix for unsupported host-specific audit-policy visibility gaps

***

## Adjacent Documentation and Support Tooling

The following artifacts matter for maintenance, but they are not part of the production script contract:

| Artifact | Role |
|---|---|
| `docs/R-014_Replay_Design.md` | Design/history anchor for the replay-safe boundary and internal snapshot evolution. |
| `docs/F-003_N-013_Remediation_Mode_Design.md` | Design anchor for remediation-mode scope and boundaries. |
| `tools/Validate-NetlogonEvidence.ps1` | Validator for DC-only Netlogon feasibility and corroboration behavior. |
| `tools/Validate-LockoutThresholdReconstruction.ps1` | Standalone causality-analysis validator for threshold/reconstruction experiments; not production-script behavior. |

Use these tools and docs to interpret, validate, or extend the architecture. Do not treat them as silently supported parts of the main script unless a later design explicitly promotes them into the production contract.

***

## Conclusion

`Invoke-LockoutInvestigation.ps1` is still a monolithic PowerShell script, but it is no longer architecturally "all inline." The current implementation is best understood as a live collection pipeline feeding a shared findings contract, with helper-backed derived analysis, replay-safe rendering, optional Netlogon corroboration, optional deep lineage enrichment, and a bounded remediation subsystem.

The most important current architectural truths are:

- code, not docs, is the final behavioral authority
- the script uses a shared findings contract plus explicit caches and helper boundaries
- timeline analysis is observational, not literal `badPwdCount` reconstruction
- Netlogon is opt-in, DC-only, and corroboration-only
- replay exists internally but is not a public product surface
- remediation mode is real and supported, but bounded
- late Phase 7 live collection is part of the architecture and cannot be hand-waved away as if the boundary ended after Phase 5

This document should be treated as the current architectural reference for maintenance and further design work on `Invoke-LockoutInvestigation.ps1`.
