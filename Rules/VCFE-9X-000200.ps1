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
    group_title = 'The ESX host must automatically stop shell services after ten minutes.'
    rule_id_src = "VCFE-9X-000200_rule"
    rule_id = "VCFE-9X-000200"
    rule_version = "ESXI-90-000200"
    rule_title = 'The ESX host must automatically stop shell services after ten minutes.'
    fix_text = 'From the vSphere Client, go to Hosts and Clusters. Select the ESXi host >> Configure >> System >> Advanced System Settings. Click Edit, locate UserVars.ESXiShellTimeOut, and set the value to 600.

PowerCLI:
Connect-VIServer -Server <vcenter_or_host>
Get-VMHost -Name <hostname> | Get-AdvancedSetting -Name UserVars.ESXiShellTimeOut | Set-AdvancedSetting -Value 600 -Confirm:$false'
    check_content = 'From the vSphere Client, go to Hosts and Clusters. Select the ESXi host >> Configure >> System >> Advanced System Settings. Locate the setting UserVars.ESXiShellTimeOut and verify the value is 600 or less but not 0.

If the value is 0 or greater than 600, this is a finding.

PowerCLI:
Connect-VIServer -Server <vcenter_or_host>
Get-VMHost -Name <hostname> | Get-AdvancedSetting -Name UserVars.ESXiShellTimeOut

If the value returned is 0 or greater than 600, this is a finding.'
    weight = "10.0"
    check_content_ref = @{
        href = ""
        name = ""
    }
    classification = "Unclassified"
    discussion = 'The ESXiShellTimeOut setting controls how long the ESXi Shell or SSH service will continue to run after it has been enabled, regardless of whether any sessions are active. This setting provides an additional safety net to ensure that shell services that were temporarily enabled for maintenance purposes are automatically disabled after a set period, even if the administrator forgets to manually disable them. Without this timeout, shell services enabled for a specific task could remain active indefinitely, creating an ongoing security risk. A 10-minute timeout ensures that shell access is limited to the maintenance window and that the host automatically returns to a more secure state after the timeout expires. This control is complementary to VCFE-9X-000066 which controls interactive session timeout and VCFE-9X-000096 and VCFE-9X-000199 which disable the services entirely. This control supports the requirements of NIST SP 800-53 CM-7 and AC-12.'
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
