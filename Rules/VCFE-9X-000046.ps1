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
    group_title = 'The ESX host must be configured to disable nonessential capabilities by disabling the Managed Object Browser (MOB).'
    rule_id_src = "VCFE-9X-000046_rule"
    rule_id = "VCFE-9X-000046"
    rule_version = "ESXI-90-000046"
    rule_title = 'The ESX host must be configured to disable nonessential capabilities by disabling the Managed Object Browser (MOB).'
    fix_text = 'From the vSphere Client, go to Hosts and Clusters. Select the ESXi host >> Configure >> System >> Advanced System Settings. Click Edit, locate Config.HostAgent.plugins.solo.enableMob, and set the value to false.

PowerCLI:
Connect-VIServer -Server <vcenter_or_host>
Get-VMHost -Name <hostname> | Get-AdvancedSetting -Name Config.HostAgent.plugins.solo.enableMob | Set-AdvancedSetting -Value $false -Confirm:$false'
    check_content = 'From the vSphere Client, go to Hosts and Clusters. Select the ESXi host >> Configure >> System >> Advanced System Settings. Locate the setting Config.HostAgent.plugins.solo.enableMob and verify the value is set to false.

If the value is true, this is a finding.

PowerCLI:
Connect-VIServer -Server <vcenter_or_host>
Get-VMHost -Name <hostname> | Get-AdvancedSetting -Name Config.HostAgent.plugins.solo.enableMob

If the value returned is True, this is a finding.'
    weight = "10.0"
    check_content_ref = @{
        href = ""
        name = ""
    }
    classification = "Unclassified"
    discussion = 'The Managed Object Browser (MOB) is a web-based interface that provides low-level access to the ESXi object model and can be used to browse and make changes to the host configuration. The MOB was historically useful for debugging and development but poses a security risk in production environments because it provides direct access to the vSphere API without the access controls enforced by vCenter Server. An attacker with access to the management network who authenticates to the MOB could browse sensitive configuration data and potentially make unauthorized changes to the host. Because the MOB serves no operational purpose in a production deployment and provides an additional attack surface, it should be disabled. This control supports the requirements of NIST SP 800-53 CM-7.'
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
