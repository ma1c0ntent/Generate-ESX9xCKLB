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
    group_title = 'The ESX host must enforce an unlock timeout of 15 minutes after a user account is locked out.'
    rule_id_src = "VCFE-9X-000108_rule"
    rule_id = "VCFE-9X-000108"
    rule_version = "ESXI-90-000108"
    rule_title = 'The ESX host must enforce an unlock timeout of 15 minutes after a user account is locked out.'
    fix_text = 'From the vSphere Client, go to Hosts and Clusters. Select the ESXi host >> Configure >> System >> Advanced System Settings. Click Edit, locate Security.AccountUnlockTime, and set the value to 900.

PowerCLI:
Connect-VIServer -Server <vcenter_or_host>
Get-VMHost -Name <hostname> | Get-AdvancedSetting -Name Security.AccountUnlockTime | Set-AdvancedSetting -Value 900 -Confirm:$false'
    check_content = 'From the vSphere Client, go to Hosts and Clusters. Select the ESXi host >> Configure >> System >> Advanced System Settings. Locate the setting Security.AccountUnlockTime and verify the value is set to 900.

If the value is not 900, this is a finding.

PowerCLI:
Connect-VIServer -Server <vcenter_or_host>
Get-VMHost -Name <hostname> | Get-AdvancedSetting -Name Security.AccountUnlockTime

If the value returned is not 900, this is a finding.'
    weight = "10.0"
    check_content_ref = @{
        href = ""
        name = ""
    }
    classification = "Unclassified"
    discussion = 'Setting a lockout duration (unlock timeout) prevents an attacker from repeatedly triggering the account lockout mechanism as a denial-of-service tactic while also ensuring that legitimate users can regain access to their accounts after a reasonable waiting period without requiring administrator intervention for every lockout event. Without a configured unlock timeout, a locked account might remain locked indefinitely, requiring manual administrator action to unlock it, or conversely the timeout might be set to zero which could allow rapid retry attempts after the lockout counter resets. A 15-minute unlock timeout balances security by slowing brute-force attempts while minimizing operational impact to authorized users. This control supports the requirements of NIST SP 800-53 AC-7.'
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
