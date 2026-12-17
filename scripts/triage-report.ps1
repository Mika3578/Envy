#Requires -Version 5.1
<#
.SYNOPSIS
  Read-only triage report for open Envy issues (Agent 5 / Priority B).

.DESCRIPTION
  Uses `gh` to sample open issues/PRs and writes four groups to
  `.local/scratchpad/triage_report.md` (gitignored). Prepared close/comment
  commands are listed but NEVER executed by this script.

.NOTES
  Maintainer confirmation is required before any `gh issue close` / comment.
#>
[CmdletBinding()]
param(
	[string]$Repo = 'Mika3578/Envy',
	[int]$IssueLimit = 200,
	[int]$PrLimit = 100,
	[string]$OutFile = ''
)

$ErrorActionPreference = 'Stop'

function Require-Gh {
	if (-not (Get-Command gh -ErrorAction SilentlyContinue)) {
		throw 'gh CLI is required'
	}
}

Require-Gh

$root = Resolve-Path (Join-Path $PSScriptRoot '..')
$scratch = Join-Path $root '.local/scratchpad'
if (-not (Test-Path $scratch)) {
	New-Item -ItemType Directory -Path $scratch -Force | Out-Null
}
if (-not $OutFile) {
	$OutFile = Join-Path $scratch 'triage_report.md'
}

$issuesJson = gh issue list --repo $Repo --state open --limit $IssueLimit --json number,title,labels,updatedAt
$prsJson = gh pr list --repo $Repo --state open --limit $PrLimit --json number,title,isDraft,url,headRefName
$issues = $issuesJson | ConvertFrom-Json
$prs = $prsJson | ConvertFrom-Json

function Get-LabelNames($item) {
	@($item.labels | ForEach-Object { $_.name })
}

$proposeClose = @()
$inProgress = @()
$triageOpen = @()
$other = @()

foreach ($iss in $issues) {
	$labs = Get-LabelNames $iss
	$entry = [pscustomobject]@{
		number = $iss.number
		title = $iss.title
		labels = $labs
		updatedAt = $iss.updatedAt
	}
	if ($labs -contains 'status: triage-already-fixed' -or
		$labs -contains 'duplicate' -or
		$labs -contains 'wontfix' -or
		$labs -contains 'invalid') {
		$proposeClose += $entry
		continue
	}
	if ($labs -contains 'status: triage-in-progress') {
		$inProgress += $entry
	}
	elseif ($labs -contains 'status: triage-open') {
		$triageOpen += $entry
	}
	else {
		$other += $entry
	}
}

$p0 = @($issues | Where-Object { (Get-LabelNames $_) -contains 'priority: P0' })

$sb = New-Object System.Text.StringBuilder
[void]$sb.AppendLine('# Envy triage report')
[void]$sb.AppendLine('')
[void]$sb.AppendLine(("Generated: {0} (local) from live gh on {1}." -f (Get-Date -Format 'yyyy-MM-dd'), $Repo))
[void]$sb.AppendLine(("Open issues sampled: {0} (limit {1}). Open PRs: {2} (limit {3})." -f $issues.Count, $IssueLimit, $prs.Count, $PrLimit))
[void]$sb.AppendLine('')
[void]$sb.AppendLine('Four groups (Agent 5 / Priority B). **No close/comment commands were executed.**')
[void]$sb.AppendLine('')
[void]$sb.AppendLine('## Group 1 — Propose close (maintainer OK required)')
[void]$sb.AppendLine('')
if ($proposeClose.Count -eq 0) {
	[void]$sb.AppendLine('_No issues labeled `status: triage-already-fixed`, `duplicate`, `wontfix`, or `invalid` in this sample._')
}
else {
	foreach ($e in ($proposeClose | Sort-Object number)) {
		[void]$sb.AppendLine(("- #{0}: {1} — labels: {2}" -f $e.number, $e.title, ($e.labels -join ', ')))
	}
}
[void]$sb.AppendLine('')
[void]$sb.AppendLine('### Prepared commands (DO NOT RUN without maintainer OK)')
[void]$sb.AppendLine('')
[void]$sb.AppendLine('```bash')
if ($proposeClose.Count -eq 0) {
	[void]$sb.AppendLine('# (none)')
}
else {
	foreach ($e in ($proposeClose | Sort-Object number)) {
		[void]$sb.AppendLine(("gh issue close {0} --repo {1} --comment 'Closing as already-fixed/duplicate per triage report; reopen if still reproducible on develop.'" -f $e.number, $Repo))
		[void]$sb.AppendLine(("gh issue comment {0} --repo {1} --body 'Triage: proposed close from scripts/triage-report.ps1 grouping. Maintainer confirmation required before close.'" -f $e.number, $Repo))
	}
}
[void]$sb.AppendLine('```')
[void]$sb.AppendLine('')
[void]$sb.AppendLine('## Group 2 — Keep open (triage-in-progress)')
[void]$sb.AppendLine('')
foreach ($e in ($inProgress | Sort-Object number | Select-Object -First 60)) {
	[void]$sb.AppendLine(("- #{0}: {1}" -f $e.number, $e.title))
}
if ($inProgress.Count -gt 60) {
	[void]$sb.AppendLine(('- … +{0} more' -f ($inProgress.Count - 60)))
}
[void]$sb.AppendLine('')
[void]$sb.AppendLine('## Group 3 — Keep open (`status: triage-open` backlog)')
[void]$sb.AppendLine('')
foreach ($e in ($triageOpen | Sort-Object number | Select-Object -First 80)) {
	$prio = @($e.labels | Where-Object { $_ -like 'priority:*' }) -join ', '
	[void]$sb.AppendLine(("- #{0}: {1} [{2}]" -f $e.number, $e.title, $prio))
}
if ($triageOpen.Count -gt 80) {
	[void]$sb.AppendLine(('- … +{0} more' -f ($triageOpen.Count - 80)))
}
[void]$sb.AppendLine('')
[void]$sb.AppendLine('## Group 4 — Label / docs reconcile notes')
[void]$sb.AppendLine('')
[void]$sb.AppendLine('- Prefer open Draft #708 / #723 for live taxonomy documentation and automation; do not invent parallel labels.')
[void]$sb.AppendLine('- Architecture seam trackers: #91, #161, #177.')
[void]$sb.AppendLine(('- Other open without triage-* status in this sample: {0}' -f $other.Count))
[void]$sb.AppendLine('')
[void]$sb.AppendLine('## P0 snapshot')
[void]$sb.AppendLine('')
foreach ($i in $p0) {
	[void]$sb.AppendLine(("- #{0}: {1}" -f $i.number, $i.title))
}
[void]$sb.AppendLine('')

Set-Content -Path $OutFile -Value $sb.ToString() -Encoding utf8
Write-Host "Wrote $OutFile"
Write-Host ("Counts: propose-close={0} in-progress={1} triage-open={2} other={3} p0={4}" -f `
	$proposeClose.Count, $inProgress.Count, $triageOpen.Count, $other.Count, $p0.Count)
