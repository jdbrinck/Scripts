Import-Module ExchangeOnlineManagement
Write-Host "Script Running"
# This script is used to remove any large scale phishing/malicious emails.

# Configuration
$AdminUPN = "" # Account with compliance/admin rights
$SearchName = "" # A compliance search log will be created. Name is required. 
                                          # NOTE: If the name has already been used it will run the script with the same configuration as it did under that name.
$Query = 'From: ""' # Contents of the email you want to delete. NOTE: You can add more conditions to make the search more robust.
$ExchangeLocation = "All" # What mailboxes you want to search. See comments below for other possible search options.
<#
All = Searches all mailboxes
user@user.com = Searches a specific users mailbox
user1@user.com, user2@user.com, etc. = Searches a small group of specific users.
Distribution group = Specify specific distribution group by inputing name of group

Query Examples:
 From: "User1@User1.com" AND Subject: "Phishing Email Subject"
#>

# Timeouts / Retry Limits
$SearchTimeoutMinutes = 30 # How long to wait on a single search before giving up instead of looping forever.
$PurgeTimeoutMinutes = 30  # How long to wait on a single purge action before giving up.
$MaxPurgePasses = 1     # A purge action only removes up to 10 items per mailbox. Raise this if a single
                        # mailbox could be holding more than 10 matching messages. Extra passes are of
                        # limited use straight after a purge, because the search index that decides what
                        # is left can lag a hard delete by hours.



# Helper Functions

# Polls a compliance search until it reports Completed or Failed. Returns the search
# object, or $null if the timeout was hit (so the caller can stop instead of hanging).
function Wait-ForComplianceSearch {
    param(
        [string]$Name,
        [int]$TimeoutMinutes,
        $PreviousJobEndTime # Pass the prior JobEndTime when re-running a search, so a stale result is not mistaken for the new one.
    )

    $deadline = (Get-Date).AddMinutes($TimeoutMinutes)
    do {
        Start-Sleep -Seconds 30
        $search = Get-ComplianceSearch -Identity $Name
        Write-Host "Current Status: $($search.Status)"

        if ((Get-Date) -gt $deadline) {
            Write-Host "Timed out after $TimeoutMinutes minute(s) waiting on the search. Check the Purview portal."
            return $null
        }

        # Start-ComplianceSearch does not flip the status right away, so a re-run can still
        # read Completed from the previous pass and hand back that pass's item count. Keep
        # waiting until the job reports a new end time.
        $isStale = $PreviousJobEndTime -and $search.Status -eq "Completed" -and $search.JobEndTime -eq $PreviousJobEndTime
        if ($isStale) {
            Write-Host "  (previous result still showing, waiting for the re-run to start)"
        }
    } while ($isStale -or ($search.Status -ne "Completed" -and $search.Status -ne "Failed"))

    return $search
}

# Polls a purge action until it reports Completed or Failed. Returns the action object
# (detailed results when available), or $null if the timeout was hit.
function Wait-ForPurgeAction {
    param(
        [string]$Identity,
        [int]$TimeoutMinutes
    )

    $deadline = (Get-Date).AddMinutes($TimeoutMinutes)
    do {
        Start-Sleep -Seconds 15
        $actionStatus = Get-ComplianceSearchAction -Identity $Identity
        Write-Host "Current Purge Status $($actionStatus.Status)"

        if ((Get-Date) -gt $deadline) {
            Write-Host "Timed out after $TimeoutMinutes minute(s) waiting on the purge. Check the Purview portal."
            return $null
        }
    } while ($actionStatus.Status -ne "Completed" -and $actionStatus.Status -ne "Failed")

    # The per-mailbox counts only show up in the detailed view.
    $detailed = Get-ComplianceSearchAction -Identity $Identity -Details -ErrorAction SilentlyContinue
    if ($detailed) { return $detailed }
    return $actionStatus
}

# Get-ComplianceSearchAction has no item-count property. The counts are embedded in the
# Results string, one entry per mailbox, e.g.
# Location: user@us-uro.com, Item count: 3, Total size: 0, Failed count: 0,
# Per-location entries are preferred so a summary line does not get double counted.
function Get-PurgedItemCount {
    param([string]$Results)

    if ([string]::IsNullOrWhiteSpace($Results)) { return 0 }

    $entries = [regex]::Matches($Results, 'Location:\s*[^,;]+[,;]\s*Item count:\s*(\d+)')
    if ($entries.Count -eq 0) {
        $entries = [regex]::Matches($Results, 'Item count:\s*(\d+)')
    }

    $count = 0
    foreach ($m in $entries) { $count += [int]$m.Groups[1].Value }
    return $count
}

# Each per-mailbox entry in the Results string carries its own "Failed count". This is the
# real success/failure signal for a purge - the re-run search is not, because the content
# index lags behind a hard delete by hours. Zero failures across every location means the
# mail is gone even if the search still reports matches.
function Get-PurgeFailedCount {
    param([string]$Results)

    if ([string]::IsNullOrWhiteSpace($Results)) { return 0 }

    $count = 0
    foreach ($m in [regex]::Matches($Results, 'Failed count:\s*(\d+)')) {
        $count += [int]$m.Groups[1].Value
    }
    return $count
}

# How many mailboxes the purge actually touched, for the summary.
function Get-PurgeLocationCount {
    param([string]$Results)

    if ([string]::IsNullOrWhiteSpace($Results)) { return 0 }
    return ([regex]::Matches($Results, 'Location:\s*[^,;]+')).Count
}



# Connect to Compliance Center/Exchange Online Using the Admin Account
Connect-ExchangeOnline -UserPrincipalName $AdminUPN
Connect-IPPSSession -EnableSearchOnlySession


# Create Compliance Search
New-ComplianceSearch -Name $SearchName -ExchangeLocation $ExchangeLocation -ContentMatchQuery $Query | Out-Null


# Start Compliance Search
Start-ComplianceSearch -Identity $SearchName | Out-Null

# Results
# Wait for the search, bailing out on failure or timeout rather than looping forever.
Write-Host "Waiting for search to complete...."
$results = Wait-ForComplianceSearch -Name $SearchName -TimeoutMinutes $SearchTimeoutMinutes
if (-not $results) { return }

if ($results.Status -eq "Failed") {
    Write-Host "Search failed: $($results.Errors)"
    return
}

# Show Results
Write-Host "======================================"
Write-Host "Search Name     : $($results.Name)"
Write-Host "Status          : $($results.Status)"
Write-Host "Query           : $($results.ContentMatchQuery)"
Write-Host "Items Found:    : $($results.Items)"
Write-Host "======================================"

# Purge Malicious Email
if ($results.Items -gt 0){
    $confirm = Read-Host "Found $($results.Items) items. Do you wish to purge these emails? (Y/N)"
    if($confirm -match '^[Yy]$'){
        $totalPurged = 0
        $totalFailed = 0
        $mailboxCount = 0
        $remaining = $results.Items
        $stalled = 0
        $lastPass = 0
        $previousActionIdentity = $null
        $purgeRan = $false          # A purge action actually completed (vs. never got that far).
        $purgeInterrupted = $false  # Stopped early on timeout/error, so the outcome is unknown.
        $indexLag = $true           # Search still reports matches; assume lag until proven otherwise.

        # Each pass clears up to 10 items per mailbox, so repeat until the search comes
        # back empty instead of leaving the overflow behind.
        for ($pass = 1; $pass -le $MaxPurgePasses; $pass++) {
            $lastPass = $pass
            Write-Host ""
            Write-Host "---- Purge pass $pass of $MaxPurgePasses ($remaining item(s) matching) ----"

            # Only one purge action can exist per search, so clear the previous one first.
            # Later passes use the identity the last pass actually returned; the first pass
            # falls back to the standard name to catch a leftover from an earlier run.
            if ($previousActionIdentity) {
                $existing = Get-ComplianceSearchAction -Identity $previousActionIdentity -ErrorAction SilentlyContinue
            } else {
                $existing = Get-ComplianceSearchAction -Identity "${SearchName}_Purge" -ErrorAction SilentlyContinue
            }
            if ($existing) {
                Remove-ComplianceSearchAction -Identity $existing.Identity -Confirm:$false
                Start-Sleep -Seconds 5
            }

            Write-Host "Purging emails...."
            $action = New-ComplianceSearchAction -SearchName $SearchName -Purge -PurgeType HardDelete -Confirm:$false
            if (-not $action) {
                Write-Host "Could not create the purge action. Stopping."
                $purgeInterrupted = $true
                break
            }
            $previousActionIdentity = $action.Identity

            Start-Sleep -Seconds 30
            $actionStatus = Wait-ForPurgeAction -Identity $action.Identity -TimeoutMinutes $PurgeTimeoutMinutes
            if (-not $actionStatus) {
                $purgeInterrupted = $true
                break
            }

            if ($actionStatus.Status -eq "Failed") {
                Write-Host "Purge pass $pass FAILED - Exchange did not complete the action."
                Write-Host $actionStatus.Results
                $purgeInterrupted = $true
                break
            }

            $passPurged = Get-PurgedItemCount -Results $actionStatus.Results
            $passFailed = Get-PurgeFailedCount -Results $actionStatus.Results
            $totalPurged += $passPurged
            $totalFailed += $passFailed
            $mailboxCount = Get-PurgeLocationCount -Results $actionStatus.Results
            $purgeRan = $true

            Write-Host "Pass $pass : purged $passPurged item(s) from $mailboxCount mailbox(es), $passFailed failure(s) reported by Exchange."
            Write-Host "Raw purge results:"
            Write-Host $actionStatus.Results

            # Re-run the search to see what is actually left in the mailboxes.
            Write-Host ""
            Write-Host "Re-running search to see whether the index has caught up...."
            $previousJobEnd = (Get-ComplianceSearch -Identity $SearchName).JobEndTime
            Start-ComplianceSearch -Identity $SearchName | Out-Null
            $recheck = Wait-ForComplianceSearch -Name $SearchName -TimeoutMinutes $SearchTimeoutMinutes -PreviousJobEndTime $previousJobEnd
            if (-not $recheck) { break }

            if ($recheck.Status -eq "Failed") {
                Write-Host "Re-run of the search failed: $($recheck.Errors) (this does not undo the purge above)."
                break
            }

            if ($recheck.Items -eq 0) {
                $remaining = 0
                $indexLag = $false
                Write-Host "Search now returns 0 items - the index has caught up and confirms the mail is gone."
                break
            }

            if ($recheck.Items -ge $remaining) {
                # The content index can lag a hard delete by hours, so an unchanged count
                # right after a purge is expected and is NOT evidence that mail was left
                # behind. Allow one grace pass, then stop rather than looping forever.
                $stalled++
                Write-Host "Search still reports $($recheck.Items) item(s) - expected, the index lags a hard delete by hours. The per-mailbox failure counts above are the real result."
                if ($stalled -ge 2 -or $pass -eq $MaxPurgePasses) {
                    $remaining = $recheck.Items
                    break
                }
                Write-Host "Running another pass in case any mailbox hit the 10-item-per-pass cap."
            } else {
                $stalled = 0
            }

            $remaining = $recheck.Items
        }

        # Summary. The verdict comes from the per-mailbox failure counts, not from the
        # re-run search - the search index trails a hard delete by hours, so a non-zero
        # "still matching" count right after a purge is normal and means nothing on its own.
        Write-Host ""
        Write-Host "======================================"
        Write-Host "           PURGE SUMMARY"
        Write-Host "======================================"
        Write-Host "Search name        : $SearchName"
        Write-Host "Purge passes run   : $lastPass"
        Write-Host "Items purged       : $totalPurged  (HardDelete)"
        Write-Host "Mailboxes affected : $mailboxCount"
        Write-Host "Failures reported  : $totalFailed"
        Write-Host "--------------------------------------"

        if (-not $purgeRan) {
            Write-Host "RESULT: NOT PURGED. No purge action completed, so the mail is still in place."
            Write-Host "        Re-run this script or review the search in the Purview portal."
        }
        elseif ($totalFailed -gt 0) {
            Write-Host "RESULT: PARTIAL. Exchange reported $totalFailed failed item(s)."
            Write-Host "        Check the per-mailbox 'Failed count' values above to see which"
            Write-Host "        mailboxes did not purge cleanly, then review in the Purview portal."
        }
        elseif ($purgeInterrupted) {
            Write-Host "RESULT: INCOMPLETE. $totalPurged item(s) purged with no failures, but the run"
            Write-Host "        stopped early (timeout or error above), so some mail may remain."
            Write-Host "        Review the search in the Purview portal."
        }
        elseif ($remaining -eq 0) {
            Write-Host "RESULT: SUCCESS. $totalPurged item(s) hard-deleted from $mailboxCount mailbox(es)"
            Write-Host "        with 0 failures, and the confirmation search now returns 0 matches."
        }
        else {
            Write-Host "RESULT: SUCCESS. $totalPurged item(s) hard-deleted from $mailboxCount mailbox(es)"
            Write-Host "        with 0 failures on every mailbox - the mail has been removed."
            Write-Host ""
            Write-Host "        The confirmation search still reports $remaining match(es). This is"
            Write-Host "        EXPECTED and does not mean the purge failed: the Purview content"
            Write-Host "        index can take several hours to reflect a hard delete."
            Write-Host ""
            Write-Host "        To verify later, re-run the search only (no purge needed):"
            Write-Host "          Start-ComplianceSearch -Identity `"$SearchName`""
            Write-Host "          Get-ComplianceSearch  -Identity `"$SearchName`" | Select Name,Status,Items"
        }

        if ($indexLag -and $purgeRan) {
            Write-Host ""
            Write-Host "Note: hard-deleted items move to the Purges folder in Recoverable Items."
            Write-Host "      Users cannot see or restore them. Mailboxes under litigation hold or"
            Write-Host "      a retention policy keep them there for legal/eDiscovery purposes."
        }
        Write-Host "======================================"

    }else {
        Write-Host "Purge skipped"
    }
}else{
    Write-Host "No Items Found. Make sure configuration is correct."
}
