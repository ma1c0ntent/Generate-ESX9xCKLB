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
    group_title = 'The ESXi host must not suppress warnings about unmitigated hyperthreading vulnerabilities.'
    rule_id_src = "VCFE-9X-000223_rule"
    rule_id = "VCFE-9X-000223"
    rule_version = "ESXI-90-000223"
    rule_title = 'The ESXi host must not suppress warnings about unmitigated hyperthreading vulnerabilities.'
    fix_text = 'From the vSphere Client go to Hosts and Clusters.

Select the ESXi Host >> Configure >> System >> Advanced System Settings.

Click "Edit". Select the "UserVars.SuppressHyperthreadWarning" value and configure it to "0".

or

From a PowerCLI command prompt while connected to the ESXi host, run the following command:

Get-VMHost | Get-AdvancedSetting -Name UserVars.SuppressHyperthreadWarning | Set-AdvancedSetting -Value 0''<portgroup_name>'' | Set-VirtualPortGroup -VlanId <appropriate_vlan_id>

Note: Replace <portgroup_name> and <appropriate_vlan_id> with the actual port group name and correct VLAN ID for the environment.'
    check_content = 'From the vSphere Client go to Hosts and Clusters.

Select the ESXi Host >> Configure >> System >> Advanced System Settings.

Select the "UserVars.SuppressHyperthreadWarning" value and verify it is set to "0".

or

From a PowerCLI command prompt while connected to the ESXi host, run the following command:

Get-VMHost | Get-AdvancedSetting -Name UserVars.SuppressHyperthreadWarning

If the "UserVars.SuppressHyperthreadWarning" setting is not set to "0", this is a finding.'
    weight = "10.0"
    check_content_ref = @{
        href = ""
        name = ""
    }
    classification = "Unclassified"
    discussion = 'The L1 Terminal Fault (L1TF) CPU vulnerabilities published in 2018 have patches and mitigations available in vSphere. However, there are performance impacts to these mitigations that require careful thought and planning from the system administrator before implementation. Until a mitigation is implemented, the UI warning about the lack of a mitigation must not be dismissed so the system administrator does not assume the vulnerability has been addressed.''s VLAN ID to 4095, which causes all VLAN-tagged frames to be passed through to the guest VM with the VLAN tags intact. This allows the guest VM to process the 802.1Q VLAN tags directly. While VGT has legitimate use cases, it also introduces security risks. A VM with VGT access can potentially access VLANs beyond those intended for it if it sends frames with VLAN tags for other VLANs. A compromised or malicious VM could use VGT to reach VLANs that should be inaccessible to it, potentially bypassing network segmentation controls. VGT port groups should only be used where explicitly required and justified, and their use should be documented. This control supports the requirements of NIST SP 800-53 SC-7 and CM-7.'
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
