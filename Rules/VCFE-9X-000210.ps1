$uuid = New-Guid | Select-Object -ExpandProperty Guid
[ordered]@{
    group_id_src = "V-XXXXXX"
    group_tree = @(
        @{
            id = "V-XXXXXX"
            title = "SRG-OS-000480-VMM-002000"
            description = "<GroupDescription></GroupDescription>"
        }
    )
    group_id = "V-XXXXXX"
    severity = "low"
    group_title = 'The ESXi host Secure Shell (SSH) daemon must set a timeout count on idle sessions.'
    rule_id_src = "VCFE-9X-000210_rule"
    rule_id = "VCFE-9X-000210"
    rule_version = "ESXI-90-000210"
    rule_title = 'The ESXi host Secure Shell (SSH) daemon must set a timeout count on idle sessions.'
    fix_text = 'From an ESXi shell, run the following command:

# esxcli system ssh server config set -k clientalivecountmax -v 3

or

From a PowerCLI command prompt while connected to the ESXi host, run the following commands:

$esxcli = Get-EsxCli -v2
$arguments = $esxcli.system.ssh.server.config.set.CreateArgs()
$arguments.keyword = ''clientalivecountmax''
$arguments.value = ''3''
$esxcli.system.ssh.server.config.set.Invoke($arguments)''clientalivecountmax''
$sshsargs.value = ''3''
$esxcli.system.ssh.server.config.set.Invoke($sshsargs)'
    check_content = 'From an ESXi shell, run the following command:

# esxcli system ssh server config list -k clientalivecountmax

or

From a PowerCLI command prompt while connected to the ESXi host, run the following commands:

$esxcli = Get-EsxCli -v2
$esxcli.system.ssh.server.config.list.invoke() | Where-Object {$_.Key -eq "clientalivecountmax"}

Example result:

clientalivecountmax 3

If "clientalivecountmax" is not configured to "3", this is a finding.'
    weight = "10.0"
    check_content_ref = @{
        href = ""
        name = ""
    }
    classification = "Unclassified"
    discussion = 'Setting a timeout ensures that a user login will be terminated as soon as the "ClientAliveCountMax" is reached.'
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
    ccis = @(
        "CCI-000366"
    )
    reference_identifier = ""
    uuid = $uuid
    stig_uuid = $script:stig_uuid
    status = "not_reviewed"
    overrides = @{}
    comments = ""
    finding_details = ""
}