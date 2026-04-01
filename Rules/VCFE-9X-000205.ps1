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
    group_title = 'The ESX host lockdown mode exception users list must be verified.'
    rule_id_src = "VCFE-9X-000205_rule"
    rule_id = "VCFE-9X-000205"
    rule_version = "ESXI-90-000205"
    rule_title = 'The ESX host lockdown mode exception users list must be verified.'
    fix_text = 'From the vSphere Client, go to Hosts and Clusters. Select the ESXi host >> Configure >> System >> Security Profile. Under Lockdown Mode, click Edit. In the Exception Users section, remove any accounts that are not authorized. Click OK to save.

PowerCLI:
Connect-VIServer -Server <vcenter>
$vmhostv = Get-VMHost -Name <hostname> | Get-View
$lockdown = Get-View $vmhostv.ConfigManager.HostAccessManager
$authorizedUsers = @(''authorized_user1'',''authorized_user2'')
$lockdown.UpdateLockdownExceptions($authorizedUsers)'
    check_content = 'From the vSphere Client, go to Hosts and Clusters. Select the ESXi host >> Configure >> System >> Security Profile. Under Lockdown Mode, click Edit and review the Exception Users list. Verify that only authorized accounts are listed and that the list matches the organizationally approved exception users.

If any unauthorized accounts are present in the exception users list, this is a finding.

PowerCLI:
Connect-VIServer -Server <vcenter>
$vmhostv = Get-VMHost -Name <hostname> | Get-View
$lockdown = Get-View $vmhostv.ConfigManager.HostAccessManager
$lockdown.QueryLockdownExceptions()

Compare the returned list against the organizationally approved exception user list. If any accounts are present that are not authorized, this is a finding.'
    weight = "10.0"
    check_content_ref = @{
        href = ""
        name = ""
    }
    classification = "Unclassified"
    discussion = 'Lockdown mode is designed to prevent direct access to the ESXi host, requiring that all management be performed through vCenter. The exception users list allows specific accounts to be exempted from lockdown mode restrictions, enabling them to directly access the host through SSH or the DCUI even when the host is in lockdown mode. Exception users retain their access privileges to the host, effectively bypassing the protections that lockdown mode is designed to provide. If the exception users list contains unauthorized accounts, these accounts can access the host directly, potentially circumventing vCenter access controls and audit trails. The exception users list must be reviewed regularly to ensure it contains only accounts that are specifically required and authorized for direct host access, such as service accounts required by infrastructure components like NSX. This control supports the requirements of NIST SP 800-53 AC-3 and AC-6.'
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
