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
    group_title = 'The ESXi host must disable Inter-Virtual Machine (VM) Transparent Page Sharing.'
    rule_id_src = "VCFE-9X-000213_rule"
    rule_id = "VCFE-9X-000213"
    rule_version = "ESXI-90-000213"
    rule_title = 'The ESXi host must disable Inter-Virtual Machine (VM) Transparent Page Sharing.'
    fix_text = 'From the vSphere Client, go to Hosts and Clusters.

Select the ESXi Host >> Configure >> System >> Advanced System Settings.

Click "Edit". Select the "Mem.ShareForceSalting" value and set it to "2".

or

From a PowerCLI command prompt while connected to the ESXi host, run the following command:

Get-VMHost | Get-AdvancedSetting -Name Mem.ShareForceSalting | Set-AdvancedSetting -Value 2''ignorerhosts''
$sshsargs.value = ''yes''
$esxcli.system.ssh.server.config.set.Invoke($sshsargs)'
    check_content = 'From the vSphere Client, go to Hosts and Clusters.

Select the ESXi Host >> Configure >> System >> Advanced System Settings.

Select the "Mem.ShareForceSalting" value and verify it is set to "2".

or

From a PowerCLI command prompt while connected to the ESXi host, run the following command:

Get-VMHost | Get-AdvancedSetting -Name Mem.ShareForceSalting

If the "Mem.ShareForceSalting" setting is not set to 2, this is a finding.''yes''. If the value is ''no'', this is a finding.

PowerCLI:
Connect-VIServer -Server <vcenter_or_host>
$esxcli = Get-EsxCli -VMHost (Get-VMHost -Name <hostname>) -V2
$esxcli.system.ssh.server.config.list.invoke() | Where-Object {$_.Key -eq ''ignorerhosts''} | Select-Object Key, Value

If the Value returned is not ''yes'', this is a finding.'
    weight = "10.0"
    check_content_ref = @{
        href = ""
        name = ""
    }
    classification = "Unclassified"
    discussion = 'Published academic papers have demonstrated that by forcing a flush and reload of cache memory, it is possible to measure memory timings to try to determine an Advanced Encryption Standard (AES) encryption key in use on another virtual machine running on the same physical processor of the host server if Transparent Page Sharing (TPS) is enabled between the two VMs. This technique works only in a highly controlled system configured in a nonstandard way that VMware believes would not be recreated in a production environment.

Although VMware believes information being disclosed in real-world conditions is unrealistic, out of an abundance of caution, upcoming ESXi update releases will no longer enable TPS between VMs by default (TPS will still be used within individual VMs).''s home directory can grant themselves passwordless access. SSH IgnoreRhosts instructs the SSH daemon to disregard .rhosts and .shosts files for authentication decisions. Even though ESXi does not use traditional home directories in the same way as a general-purpose Unix system, explicitly disabling rhosts-based authentication ensures that this legacy authentication bypass cannot be exploited if any configuration or files are present. This control supports the requirements of NIST SP 800-53 IA-2 and CM-7.'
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
