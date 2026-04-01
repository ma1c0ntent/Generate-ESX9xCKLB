$uuid = New-Guid | Select-Object -ExpandProperty Guid
[ordered]@{
    group_id_src = "V-XXXXXX"
    group_tree = @(
        @{
            id = "V-XXXXXX"
            title = "SRG-OS-XXXXXX-VMM-XXXXXX"
            description = "<GroupDescription></GroupDescription>"
        }
    )
    group_id = "V-XXXXXX"
    severity = "medium"
    group_title = 'The ESX host Secure Shell (SSH) daemon must display the Standard Mandatory DOD Notice and Consent Banner before granting access to the system.'
    rule_id_src = "VCFE-9X-000197_rule"
    rule_id = "VCFE-9X-000197"
    rule_version = "ESXI-90-000197"
    rule_title = 'The ESX host Secure Shell (SSH) daemon must display the Standard Mandatory DOD Notice and Consent Banner before granting access to the system.'
    fix_text = 'From an ESXi shell, run:
esxcli system ssh server config set -k banner -v /etc/issue

PowerCLI:
Connect-VIServer -Server <vcenter_or_host>
$esxcli = Get-EsxCli -VMHost (Get-VMHost -Name <hostname>) -V2
$sshsargs = $esxcli.system.ssh.server.config.set.CreateArgs()
$sshsargs.keyword = ''banner''
$sshsargs.value = ''/etc/issue''
$esxcli.system.ssh.server.config.set.Invoke($sshsargs)'
    check_content = 'From an ESXi shell, run:
esxcli system ssh server config list | grep banner

Verify the Value field shows /etc/issue. If the banner is not configured to /etc/issue, this is a finding.

PowerCLI:
Connect-VIServer -Server <vcenter_or_host>
$esxcli = Get-EsxCli -VMHost (Get-VMHost -Name <hostname>) -V2
$esxcli.system.ssh.server.config.list.invoke() | Where-Object {$_.Key -eq ''banner''} | Select-Object Key, Value

If the Value returned is not ''/etc/issue'', this is a finding.'
    weight = "10.0"
    check_content_ref = @{
        href = ""
        name = ""
    }
    classification = "Unclassified"
    discussion = 'The SSH daemon must be configured to present the DOD Notice and Consent Banner to users attempting to authenticate. This is accomplished by configuring the SSH banner option to point to the /etc/issue file, which contains the required banner text. Without this configuration, users connecting via SSH will not be presented with the legal notice and consent information prior to authentication, which could undermine the legal basis for monitoring and prosecution of unauthorized access. The banner setting in the SSH daemon configuration must reference the /etc/issue file so that any updates to the banner text through the Config.Etc.issue advanced setting are automatically reflected in SSH banner presentation. This control works in conjunction with VCFE-9X-000196 which configures the actual banner content. This control supports the requirements of NIST SP 800-53 AC-8.'
    false_positives = ""
    false_negatives = ""
    documentable = $false
    security_override_guidance = ""
    potential_impacts = ""
    third_party_tools = ""
    ia_controls = ""
    responsibility = ""
    mitigations = ""
    mitigation_control = ""
    legacy_ids = ""
    ccis = @()
    reference_identifier = ""
    uuid = $uuid
    stig_uuid = $script:stig_uuid
    status = "not_reviewed"
    overrides = @{}
    comments = ""
    finding_details = ""
}
