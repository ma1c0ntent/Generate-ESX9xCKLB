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
    severity = "medium"
    group_title = 'The ESXi host Secure Shell (SSH) daemon must set a timeout interval on idle sessions.'
    rule_id_src = "VCFE-9X-000211_rule"
    rule_id = "VCFE-9X-000211"
    rule_version = "ESXI-90-000211"
    rule_title = 'The ESXi host Secure Shell (SSH) daemon must set a timeout interval on idle sessions.'
    fix_text = 'From an ESXi shell, run the following command:

# esxcli system ssh server config set -k clientaliveinterval -v 200

or

From a PowerCLI command prompt while connected to the ESXi host, run the following commands:

$esxcli = Get-EsxCli -v2
$arguments = $esxcli.system.ssh.server.config.set.CreateArgs()
$arguments.keyword = ''clientaliveinterval''
$arguments.value = ''200''
$esxcli.system.ssh.server.config.set.Invoke($arguments)''clientaliveinterval''
$sshsargs.value = ''200''
$esxcli.system.ssh.server.config.set.Invoke($sshsargs)'
    check_content = 'From an ESXi shell, run the following command:

# esxcli system ssh server config list -k clientaliveinterval

or

From a PowerCLI command prompt while connected to the ESXi host, run the following commands:

$esxcli = Get-EsxCli -v2
$esxcli.system.ssh.server.config.list.invoke() | Where-Object {$_.Key -eq "clientaliveinterval"}

Example result:

clientaliveinterval 200

If "clientaliveinterval" is not configured to "200", this is a finding.'
    weight = "10.0"
    check_content_ref = @{
        href = ""
        name = ""
    }
    classification = "Unclassified"
    discussion = 'Automatically logging out idle users guards against compromises via hijacked administrative sessions.'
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