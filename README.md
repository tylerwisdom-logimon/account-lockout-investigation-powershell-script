# Account Lockout Investigation PowerShell Script

PowerShell tooling for investigating Active Directory account lockouts across domain-controller evidence, source-host events, and common stale-credential locations.

## Contents

- `Invoke-LockoutInvestigation.ps1`: main investigation script.
- `docs/Invoke-LockoutInvestigation-Architecture.md`: technical architecture and behavior guide.

## Usage

Run the script from an elevated PowerShell session in an Active Directory environment:

```powershell
.\Invoke-LockoutInvestigation.ps1 -AccountName user.name -HoursBack 24
```

Use `Get-Help .\Invoke-LockoutInvestigation.ps1 -Full` for the full parameter surface.
