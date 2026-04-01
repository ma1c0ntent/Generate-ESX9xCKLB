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
    group_title = 'The ESXi host Secure Shell (SSH) daemon must not permit user environment settings.'
    rule_id_src = "VCFE-9X-000204_rule"
    rule_id = "VCFE-9X-000204"
    rule_version = "ESXI-90-000204"
    rule_title = 'The ESXi host Secure Shell (SSH) daemon must not permit user environment settings.'
    fix_text = 'From an ESXi shell, run the following command:

# esxcli system ssh server config set -k permituserenvironment -v no

or

From a PowerCLI command prompt while connected to the ESXi host, run the following commands:

$esxcli = Get-EsxCli -v2
$arguments = $esxcli.system.ssh.server.config.set.CreateArgs()
$arguments.keyword = ''permituserenvironment''
$arguments.value = ''no''
$esxcli.system.ssh.server.config.set.Invoke($arguments)'
    check_content = 'From an ESXi shell, run the following command:

# esxcli system ssh server config list -k permituserenvironment

or

From a PowerCLI command prompt while connected to the ESXi host, run the following commands:

$esxcli = Get-EsxCli -v2
$esxcli.system.ssh.server.config.list.invoke() | Where-Object {$_.Key -eq "permituserenvironment"}

Example result:

permituserenvironment no

If "permituserenvironment" is not configured to "no", this is a finding.'
    weight = "10.0"
    check_content_ref = @{
        href = ""
        name = ""
    }
    classification = "Unclassified"
    discussion = 'SSH environment options potentially allow users to bypass access restriction in some configurations. Users must not be able to present environment options to the SSH daemon.'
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