$uuid = New-Guid | Select-Object -ExpandProperty Guid
[ordered]@{
    group_id_src = "V-XXXXXX"
    group_tree = @(
        @{
            id = "V-XXXXXX"
            title = "SRG-OS-000069-VMM-000360"
            description = "<GroupDescription></GroupDescription>"
        }
    )
    group_id = "V-XXXXXX"
    severity = "medium"
    group_title = 'The ESXi host must enforce password complexity by configuring a password quality policy.'
    rule_id_src = "VCFE-9X-000035_rule"
    rule_id = "VCFE-9X-000035"
    rule_version = "ESXI-90-000035"
    rule_title = 'The ESXi host must enforce password complexity by configuring a password quality policy.'
    fix_text = 'From the vSphere Client, go to Hosts and Clusters.

Select the ESXi Host >> Configure >> System >> Advanced System Settings.

Click "Edit". Select the "Security.PasswordQualityControl" value and configure it to "similar=deny retry=3 min=disabled,disabled,disabled,disabled,15".

or

From a PowerCLI command prompt while connected to the ESXi host, run the following command:

Get-VMHost | Get-AdvancedSetting -Name Security.PasswordQualityControl | Set-AdvancedSetting -Value "similar=deny retry=3 min=disabled,disabled,disabled,disabled,15"''random=0 similar=deny retry=3 min=disabled,disabled,disabled,disabled,15'' -Confirm:$false'
    check_content = 'From the vSphere Client, go to Hosts and Clusters.

Select the ESXi Host >> Configure >> System >> Advanced System Settings.

Select the "Security.PasswordQualityControl" value and verify it is set to "similar=deny retry=3 min=disabled,disabled,disabled,disabled,15".

or

From a PowerCLI command prompt while connected to the ESXi host, run the following command:

Get-VMHost | Get-AdvancedSetting -Name Security.PasswordQualityControl

If the "Security.PasswordQualityControl" setting is set to a value other than "similar=deny retry=3 min=disabled,disabled,disabled,disabled,15", this is a finding.''random=0 similar=deny retry=3 min=disabled,disabled,disabled,disabled,15'', this is a finding.'
    weight = "10.0"
    check_content_ref = @{
        href = ""
        name = ""
    }
    classification = "Unclassified"
    discussion = 'To enforce the use of complex passwords, minimum numbers of characters of different classes are mandated.

The use of complex passwords reduces the ability of attackers to successfully obtain valid passwords using guessing or exhaustive search techniques. Complexity requirements increase the password search space by requiring users to construct passwords from a larger character set than they may otherwise use.

Satisfies: SRG-OS-000069-VMM-000360, SRG-OS-000070-VMM-000370, SRG-OS-000071-VMM-000380, SRG-OS-000072-VMM-000390, SRG-OS-000072-VMM-000390, SRG-OS-000078-VMM-000450, SRG-OS-000266-VMM-000940'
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
        "CCI-004066"
        "CCI-000192"
        "CCI-000193"
        "CCI-000194"
        "CCI-000195"
        "CCI-000205"
        "CCI-001619"
    )
    reference_identifier = ""
    uuid = $uuid
    stig_uuid = $script:stig_uuid
    status = "not_reviewed"
    overrides = @{}
    comments = ""
    finding_details = ""
}
