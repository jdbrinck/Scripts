Import-Module ExchangeOnlineManagement

#This script is used to remove any large scale phishing/malicious emails.

#-----Configuration----
$AdminUPN = "" # Account with compliance/admin rights
$SearchName = "" # A compliance search log will be created. Name is required. Note: If name has already been used it will run the script with the same configuration as it did under that name. 
$Query = 'From: ""' # Contents of the email you want to delete. NOTE: You can add more conditions to make the search more robust. 
$ExchangeLocation = "" # What mailboxes you want to search. See comments below for other possible search options.
<#
All = Searches all mailboxes
user@user.com = Searches a specific users mailbox
user1@user.com, user2@user.com, etc. = Searches a small group of specific users. 
Distribution group = Specify specific distribution group by inputing name of group 

Query Examples:
 From: "User1@User1.com" AND Subject: "Phishing Email Subject"
#>



#----Connect to Compliance Center/Exchange Online Using the Admin Account----
Connect-ExchangeOnline -UserPrincipalName $AdminUPN
Connect-IPPSSession


#----Create Compliance Search----
New-ComplianceSearch -Name $SearchName -ExchangeLocation $ExchangeLocation -ContentMatchQuery $Query


#----Start Compliance Search----
Start-ComplianceSearch -Identity $SearchName

#----Results----
# Loop until search is completed
Write-Host "Waiting for search to complete...."
do {
    Start-Sleep -Seconds 30
    $status = (Get-ComplianceSearch -Identity $SearchName).Status
    Write-Host "Current Status: $status"
}while ($status -ne "Completed")

#----Show Results----
$results = Get-ComplianceSearch -Identity $SearchName
Write-Host "======================================"
Write-Host "Search Name     : $($results.Name)"
Write-Host "Status          : $($results.Status)"
Write-Host "Query           : $($results.ContentMatchQuery)"
Write-Host "Items Found:    : $($results.Items)"
Write-Host "======================================"

#----Purge Malicious Email----
if ($results.Items -gt 0){
    $confirm = Read-Host "Found $($results.Items) items. Do you wish to purge these emails? (Y/N)"
    if($confirm -match '^[Yy]$'){
        Write-Host "Purging emails...."
        $action = New-ComplianceSearchAction -SearchName $SearchName -Purge -PurgeType HardDelete

        # Check purge status
        Start-Sleep -Seconds 30

        # Keep track of action status until completed or failed. 
        do{
            $actionStatus = Get-ComplianceSearchAction -Identity $action.Identity
            Write-Host "Current Purge Status $($actionStatus.Status)"
            Start-Sleep -Seconds 15
        } while($actionStatus.Status -ne "Completed" -and $actionStatus.Status -ne "Failed")

        if($actionStatus.Status -eq "Completed"){
            Write-Host "Purge completed successfully. $($actionStatus.ItemsPurged) items were purged"
        } else {
            Write-Host "Purge failed"
        }


    }else {
        Write-Host "Purge skipped"
    }
}else{
    Write-Host "No Items Found. Make sure configuration is correct."
}