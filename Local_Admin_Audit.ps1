# ==============================================================
# LNH DOMAIN - CENTRALIZED LOCAL ADMINISTRATORS AUDIT
# Method  : ADSI (WinNT Provider)
# Input   : TXT Computer List
# Output  : Excel Compatible CSV
# WinRM   : Not Required
# Action  : Audit Only
# ==============================================================

# ---------------- CONFIGURATION ----------------

$ComputerFile = "D:\Host file\comlist.txt"
$OutputFolder = "D:\Host file\LocalAdminAudit"
$OutputFile = Join-Path $OutputFolder "Local_Admin_Audit.csv"
$ErrorFile = Join-Path $OutputFolder "Scan_Failures.csv"

# ---------------- INITIALIZATION ----------------

New-Item -Path $OutputFolder -ItemType Directory -Force | Out-Null

if (!(Test-Path $ComputerFile)) {
    throw "Computer list file not found: $ComputerFile"
}

$Computers = @(
    Get-Content $ComputerFile |
    ForEach-Object { $_.Trim() } |
    Where-Object { $_ -ne "" -and $_ -notmatch "^#" } |
    Sort-Object -Unique
)

$Results = New-Object System.Collections.Generic.List[object]
$Failures = New-Object System.Collections.Generic.List[object]

$Total = $Computers.Count
$Counter = 0

# ---------------- SCAN COMPUTERS ----------------

foreach ($Computer in $Computers) {

    $Counter++

    Write-Progress `
        -Activity "LNH Local Administrator Audit" `
        -Status "Scanning $Computer ($Counter of $Total)" `
        -PercentComplete (($Counter / $Total) * 100)

    Write-Host "`nScanning: $Computer" -ForegroundColor Cyan

    try {

        # Connect to remote local Administrators group
        $Group = [ADSI]"WinNT://$Computer/Administrators,group"

        # Retrieve group members
        $Members = @($Group.psbase.Invoke("Members"))

        $Found = 0

        foreach ($Member in $Members) {

            # Retrieve member properties
            $Name = $Member.GetType().InvokeMember(
                "Name", "GetProperty", $null, $Member, $null
            )

            $Class = $Member.GetType().InvokeMember(
                "Class", "GetProperty", $null, $Member, $null
            )

            $Path = $Member.GetType().InvokeMember(
                "ADsPath", "GetProperty", $null, $Member, $null
            )

            # Extract domain or computer authority
            if ($Path -match '(?i)^WinNT://([^/]+)/([^/]+)') {
                $Authority = $Matches[1]
                $MemberName = $Matches[2]
            }
            else {
                $Authority = "Unknown"
                $MemberName = $Name
            }

            # Exclude local and built-in accounts
            $IsLocal = (
                $Authority -ieq $Computer -or
                $Authority -ieq "BUILTIN" -or
                $Authority -ieq "NT AUTHORITY" -or
                $Authority -ieq "NT SERVICE"
            )

            if ($IsLocal) {
                continue
            }

            # Include domain users and domain groups
            if ($Class -notin @("User", "Group")) {
                continue
            }

            $AccountType = if ($Class -eq "User") {
                "Domain User"
            }
            else {
                "Domain Security Group"
            }

            $Results.Add([PSCustomObject]@{
                ComputerName = $Computer
                AccountType  = $AccountType
                Domain       = $Authority
                Username     = $MemberName
                Account      = "$Authority\$MemberName"
                ADSIPath     = $Path
                Group        = "Local Administrators"
                Status       = "Found"
                ScanDate     = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
            })

            $Found++
        }

        if ($Found -gt 0) {
            Write-Host "Domain Members Found: $Found" -ForegroundColor Yellow
        }
        else {
            Write-Host "No Domain Members Found" -ForegroundColor Green
        }
    }
    catch {

        $Failures.Add([PSCustomObject]@{
            ComputerName = $Computer
            Error        = $_.Exception.Message
            ScanDate     = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        })

        Write-Host "FAILED: $Computer - $($_.Exception.Message)" -ForegroundColor Red
    }
}

Write-Progress -Activity "LNH Local Administrator Audit" -Completed

# ---------------- EXCEL COMPATIBLE EXPORT ----------------

$UTF8BOM = New-Object System.Text.UTF8Encoding($true)

# Main Audit Report
if ($Results.Count -gt 0) {

    $CsvContent = @(
        $Results | ConvertTo-Csv -NoTypeInformation
    )

    [System.IO.File]::WriteAllLines(
        $OutputFile,
        [string[]]$CsvContent,
        $UTF8BOM
    )
}
else {

    $Header = '"ComputerName","AccountType","Domain","Username","Account","ADSIPath","Group","Status","ScanDate"'

    [System.IO.File]::WriteAllText(
        $OutputFile,
        $Header + [Environment]::NewLine,
        $UTF8BOM
    )
}

# Failure Report
if ($Failures.Count -gt 0) {

    $FailureCsv = @(
        $Failures | ConvertTo-Csv -NoTypeInformation
    )

    [System.IO.File]::WriteAllLines(
        $ErrorFile,
        [string[]]$FailureCsv,
        $UTF8BOM
    )
}
else {

    $Header = '"ComputerName","Error","ScanDate"'

    [System.IO.File]::WriteAllText(
        $ErrorFile,
        $Header + [Environment]::NewLine,
        $UTF8BOM
    )
}

# ---------------- FINAL SUMMARY ----------------

Write-Host "`n========================================" -ForegroundColor Cyan
Write-Host " LNH LOCAL ADMINISTRATORS AUDIT REPORT" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan

Write-Host "Total Computers : $Total"
Write-Host "Accounts Found  : $($Results.Count)"
Write-Host "Scan Failures   : $($Failures.Count)"

Write-Host "`nAudit Report:"
Write-Host $OutputFile -ForegroundColor Yellow

Write-Host "`nFailure Report:"
Write-Host $ErrorFile -ForegroundColor Yellow

Write-Host "`nAudit Completed Successfully." -ForegroundColor Green

# Open output folder
Invoke-Item $OutputFolder
