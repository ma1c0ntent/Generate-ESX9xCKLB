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
    group_title = 'The ESXi host must configure the firewall to block network traffic by default.'
    rule_id_src = "VCFE-9X-000214_rule"
    rule_id = "VCFE-9X-000214"
    rule_version = "ESXI-90-000214"
    rule_title = 'The ESXi host must configure the firewall to block network traffic by default.'
    fix_text = 'From an ESXi shell, run the following command:

# esxcli network firewall set --default-action false --enabled true

or

From a PowerCLI command prompt while connected to the ESXi host, run the following commands:

$esxcli = Get-EsxCli -v2
$arguments = $esxcli.network.firewall.set.CreateArgs()
$arguments.enabled = $true
$arguments.defaultaction = $false
$esxcli.network.firewall.set.Invoke($arguments)''hostbasedauthentication''
$sshsargs.value = ''no''
$esxcli.system.ssh.server.config.set.Invoke($sshsargs)'
    check_content = 'From an ESXi shell, run the following command:

# esxcli network firewall get

or

From a PowerCLI command prompt while connected to the ESXi host, run the following commands:

$esxcli = Get-EsxCli -v2
$esxcli.network.firewall.get.invoke()

If the "Default Action" does not equal "DROP", this is a finding.
If "Enabled" does not equal "true", this is a finding.''no''. If the value is ''yes'', this is a finding.

PowerCLI:
Connect-VIServer -Server <vcenter_or_host>
$esxcli = Get-EsxCli -VMHost (Get-VMHost -Name <hostname>) -V2
$esxcli.system.ssh.server.config.list.invoke() | Where-Object {$_.Key -eq ''hostbasedauthentication''} | Select-Object Key, Value

If the Value returned is not ''no'', this is a finding.'
    weight = "10.0"
    check_content_ref = @{
        href = ""
        name = ""
    }
    classification = "Unclassified"
    discussion = 'In addition to service-specific firewall rules, ESXi has a default firewall rule policy to allow or deny incoming and outgoing traffic. Reduce the risk of attack by ensuring this is set to deny incoming and outgoing traffic.'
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
