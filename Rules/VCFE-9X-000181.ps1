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
    group_title = 'The ESX host must restrict access to the DCUI.'
    rule_id_src = "VCFE-9X-000181_rule"
    rule_id = "VCFE-9X-000181"
    rule_version = "ESXI-90-000181"
    rule_title = 'The ESX host must restrict access to the DCUI.'
    fix_text = 'From the vSphere Client, go to Hosts and Clusters. Select the ESXi host >> Configure >> System >> Advanced System Settings. Click Edit, locate DCUI.Access, and set the value to root.

PowerCLI:
Connect-VIServer -Server <vcenter_or_host>
Get-VMHost -Name <hostname> | Get-AdvancedSetting -Name DCUI.Access | Set-AdvancedSetting -Value ''root'' -Confirm:$false'
    check_content = 'From the vSphere Client, go to Hosts and Clusters. Select the ESXi host >> Configure >> System >> Advanced System Settings. Locate the setting DCUI.Access and verify the value contains only ''root''.

If any accounts other than root are listed in DCUI.Access without documented authorization, this is a finding.

PowerCLI:
Connect-VIServer -Server <vcenter_or_host>
Get-VMHost -Name <hostname> | Get-AdvancedSetting -Name DCUI.Access

If the value returned contains any account names other than ''root'', this is a finding unless those accounts are specifically documented and authorized.'
    weight = "10.0"
    check_content_ref = @{
        href = ""
        name = ""
    }
    classification = "Unclassified"
    discussion = 'The Direct Console User Interface (DCUI) provides low-level access to the ESXi host for configuration and troubleshooting. The DCUI.Access setting controls which local accounts can access the DCUI when the host is in lockdown mode. By default, only root is listed, which is appropriate. If additional accounts are added to DCUI.Access, those accounts bypass certain lockdown mode restrictions and can access the DCUI even when the host is in lockdown mode. Unauthorized accounts in the DCUI.Access list represent an excessive privilege assignment that could allow unauthorized individuals to modify host configuration through the DCUI and bypass vCenter-enforced access controls. The DCUI access list should contain only accounts that are specifically authorized to perform emergency recovery operations. This control supports the requirements of NIST SP 800-53 AC-3 and AC-6.'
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
