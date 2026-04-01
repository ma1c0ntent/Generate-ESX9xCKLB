$uuid = New-Guid | Select-Object -ExpandProperty Guid
[ordered]@{
    group_id_src = "V-XXXXXX"
    group_tree = @(
        @{
            id = "V-XXXXXX"
            title = "SRG-OS-000329-VMM-001180"
            description = "<GroupDescription></GroupDescription>"
        }
    )
    group_id = "V-XXXXXX"
    severity = "medium"
    group_title = 'The ESXi host must enforce an unlock timeout of 15 minutes after a user account is locked out.'
    rule_id_src = "VCFE-9X-000111_rule"
    rule_id = "VCFE-9X-000111"
    rule_version = "ESXI-90-000111"
    rule_title = 'The ESXi host must enforce an unlock timeout of 15 minutes after a user account is locked out.'
    fix_text = 'From the vSphere Client, go to Hosts and Clusters.

Select the ESXi Host >> Configure >> System >> Advanced System Settings.

Click "Edit". Select the "Security.AccountUnlockTime" value and configure it to "900".

or

From a PowerCLI command prompt while connected to the ESXi host, run the following command:

Get-VMHost | Get-AdvancedSetting -Name Security.AccountUnlockTime | Set-AdvancedSetting -Value 900'
    check_content = 'From the vSphere Client, go to Hosts and Clusters.

Select the ESXi Host >> Configure >> System >> Advanced System Settings.

Select the "Security.AccountUnlockTime" value and verify it is set to "900" or less and not "0".

or

From a PowerCLI command prompt while connected to the ESXi host, run the following command:

Get-VMHost | Get-AdvancedSetting -Name Security.AccountUnlockTime

If the "Security.AccountUnlockTime" setting is less than 900 or 0, this is a finding.'
    weight = "10.0"
    check_content_ref = @{
        href = ""
        name = ""
    }
    classification = "Unclassified"
    discussion = 'By enforcing a reasonable unlock timeout after multiple failed logon attempts, the risk of unauthorized access via user password guessing, otherwise known as brute forcing, is reduced. Users must wait for the timeout period to elapse before subsequent logon attempts are allowed.'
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
        "CCI-002238"
    )
    reference_identifier = ""
    uuid = $uuid
    stig_uuid = $script:stig_uuid
    status = "not_reviewed"
    overrides = @{}
    comments = ""
    finding_details = ""
}
