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
    group_title = 'The ESX host must enforce a 90-day maximum password lifetime restriction.'
    rule_id_src = "VCFE-9X-000042_rule"
    rule_id = "VCFE-9X-000042"
    rule_version = "ESXI-90-000042"
    rule_title = 'The ESX host must enforce a 90-day maximum password lifetime restriction.'
    fix_text = 'From the vSphere Client, go to Hosts and Clusters. Select the ESXi host >> Configure >> System >> Advanced System Settings. Click Edit, locate Security.PasswordMaxDays, and set the value to 90.

PowerCLI:
Connect-VIServer -Server <vcenter_or_host>
Get-VMHost -Name <hostname> | Get-AdvancedSetting -Name Security.PasswordMaxDays | Set-AdvancedSetting -Value 90 -Confirm:$false'
    check_content = 'From the vSphere Client, go to Hosts and Clusters. Select the ESXi host >> Configure >> System >> Advanced System Settings. Locate the setting Security.PasswordMaxDays and verify the value is 90 or less.

If the value is greater than 90, this is a finding.

PowerCLI:
Connect-VIServer -Server <vcenter_or_host>
Get-VMHost -Name <hostname> | Get-AdvancedSetting -Name Security.PasswordMaxDays

If the value returned is greater than 90, this is a finding.'
    weight = "10.0"
    check_content_ref = @{
        href = ""
        name = ""
    }
    classification = "Unclassified"
    discussion = 'Any password, no matter how complex, can eventually be cracked or stolen. Enforcing a maximum password lifetime limits the window of opportunity for an attacker who has obtained a valid credential through theft, interception, or brute-force methods. Requiring regular password changes also reduces the risk associated with long-term credential exposure resulting from previously undetected breaches. Without a maximum password age, credentials could remain valid indefinitely, extending the potential damage from a compromised account. A 90-day maximum aligns with DoD policy and common federal security standards. This control supports the requirements of NIST SP 800-53 IA-5.'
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
