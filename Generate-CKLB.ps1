[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$OutputPath = (Get-Location).Path
)

$count = 0
$rules = Get-ChildItem -Path $PSScriptRoot\Rules -Exclude template.ps1 | ForEach-Object {
    . $_.FullName
    $count++
}

$script:stigId    = [System.Guid]::NewGuid().ToString()
$cklbId    = [System.Guid]::NewGuid().ToString()

$targetData = [ordered]@{
    target_type       = "Computing"
    host_name         = ""
    ip_address        = ""
    mac_address       = ""
    fqdn              = ""
    comments          = ""
    role              = "None"
    is_web_database   = $false
    technology_area   = ""
    web_db_site       = ""
    web_db_instance   = ""
}

$stigInfo = [ordered]@{
    stig_name = "VMware Cloud Foundation vSphere ESX 9.x SRG V1R1"
    display_name = "VMware Cloud Foundation vSphere ESX 9.x SRG V1R1"
    stig_id = "VMware_VCF_vSphere_ESX_9x_SRG_V1R1"
    release_info = "Release: 1 Benchmark Date: 17 Jun 2025"
    version = "1.0"
    uuid = $script:stigId
    reference_identifier = ""
    size = ""
    rules = @($rules)
}

$cklb = [ordered]@{
    title       = "VMware Cloud Foundation vSphere ESX 9.x SRG V1R1"
    id          = $cklbId
    stigs = @($stigInfo)
    active      = $true
    mode        = 2
    has_path    = $false
    target_data = $targetData
    cklb_version = "1.0"
}

$outputFile = Join-Path $OutputPath "VMware_vSphere_ESX_9x_SRG_V1R1.cklb"

try {
    $json = $cklb | ConvertTo-Json -Depth 20
    $json | Out-File -FilePath $outputFile -Encoding UTF8 -Force
    Write-Host "SUCCESS: CKLB written to $outputFile" -ForegroundColor Green
    Write-Host "  Rules generated  : $Count" -ForegroundColor Cyan
    Write-Host "  CAT I  (high)    : $(@($rules | Where-Object {$_.Severity -eq 'high'}).Count)" -ForegroundColor Red
    Write-Host "  CAT II (medium)  : $(@($rules | Where-Object {$_.Severity -eq 'medium'}).Count)" -ForegroundColor Yellow
    Write-Host "  CAT III (low)    : $(@($rules | Where-Object {$_.Severity -eq 'low'}).Count)" -ForegroundColor Green
}
catch {
    Write-Host "ERROR: Failed to write CKLB file." -ForegroundColor Red
    Write-Host $_.Exception.Message -ForegroundColor Red
}
