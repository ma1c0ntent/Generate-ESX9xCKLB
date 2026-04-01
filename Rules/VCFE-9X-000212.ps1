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
    group_title = 'The ESXi host must disable Simple Network Management Protocol (SNMP) v1 and v2c.'
    rule_id_src = "VCFE-9X-000212_rule"
    rule_id = "VCFE-9X-000212"
    rule_version = "ESXI-90-000212"
    rule_title = 'The ESXi host must disable Simple Network Management Protocol (SNMP) v1 and v2c.'
    fix_text = 'To disable SNMP from an ESXi shell, run the following command:

# esxcli system snmp set -e no

or

From a PowerCLI command prompt while connected to the ESXi Host:

Get-VMHostSnmp | Set-VMHostSnmp -Enabled $false''allowtcpforwarding''
$sshsargs.value = ''no''
$esxcli.system.ssh.server.config.set.Invoke($sshsargs)'
    check_content = 'From an ESXi shell, run the following command:

# esxcli system snmp get

or

From a PowerCLI command prompt while connected to the ESXi host, run the following command:

Get-VMHostSnmp | Select *

If SNMP is not in use and is enabled, this is a finding.

If SNMP is enabled and is not using v3 targets with authentication, this is a finding.

Note: SNMP v3 targets can only be viewed and configured via the "esxcli" command.''no''. If the value is ''yes'', this is a finding.

PowerCLI:
Connect-VIServer -Server <vcenter_or_host>
$esxcli = Get-EsxCli -VMHost (Get-VMHost -Name <hostname>) -V2
$esxcli.system.ssh.server.config.list.invoke() | Where-Object {$_.Key -eq ''allowtcpforwarding''} | Select-Object Key, Value

If the Value returned is not ''no'', this is a finding.'
    weight = "10.0"
    check_content_ref = @{
        href = ""
        name = ""
    }
    classification = "Unclassified"
    discussion = 'If SNMP is not being used, it must remain disabled. If it is being used, the proper trap destination must be configured. If SNMP is not properly configured, monitoring information can be sent to a malicious host that can use this information to plan an attack.'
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
