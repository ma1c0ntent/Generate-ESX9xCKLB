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
    group_title = 'The ESX host must set a timeout to automatically terminate idle shell sessions.'
    rule_id_src = "VCFE-9X-000066_rule"
    rule_id = "VCFE-9X-000066"
    rule_version = "ESXI-90-000066"
    rule_title = 'The ESX host must set a timeout to automatically terminate idle shell sessions.'
    fix_text = 'From the vSphere Client, go to Hosts and Clusters. Select the ESXi host >> Configure >> System >> Advanced System Settings. Click Edit, locate UserVars.ESXiShellInteractiveTimeOut, and set the value to 900.

PowerCLI:
Connect-VIServer -Server <vcenter_or_host>
Get-VMHost -Name <hostname> | Get-AdvancedSetting -Name UserVars.ESXiShellInteractiveTimeOut | Set-AdvancedSetting -Value 900 -Confirm:$false'
    check_content = 'From the vSphere Client, go to Hosts and Clusters. Select the ESXi host >> Configure >> System >> Advanced System Settings. Locate the setting UserVars.ESXiShellInteractiveTimeOut and verify the value is 900 or less but not 0.

If the value is 0 or greater than 900, this is a finding.

PowerCLI:
Connect-VIServer -Server <vcenter_or_host>
Get-VMHost -Name <hostname> | Get-AdvancedSetting -Name UserVars.ESXiShellInteractiveTimeOut

If the value returned is 0 or greater than 900, this is a finding.'
    weight = "10.0"
    check_content_ref = @{
        href = ""
        name = ""
    }
    classification = "Unclassified"
    discussion = 'If a user is logged in to the ESXi Shell or SSH session and the session is left unattended, an unauthorized user could gain access to the session and perform malicious actions with the privileges of the authenticated user. Setting an interactive session timeout ensures that idle shell sessions are automatically terminated after a period of inactivity, reducing the risk of unauthorized use of an unattended session. The ESXiShellInteractiveTimeOut setting controls the timeout for interactive shell sessions specifically, as opposed to scripted or automated sessions. This timeout applies to direct shell access and is separate from the SSH daemon timeout settings. This control supports the requirements of NIST SP 800-53 AC-11 and AC-12.'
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
