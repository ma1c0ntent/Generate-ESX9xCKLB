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
    severity = "high"
    group_title = 'The ESX host must disable remote access to the information system by disabling Secure Shell (SSH).'
    rule_id_src = "VCFE-9X-000096_rule"
    rule_id = "VCFE-9X-000096"
    rule_version = "ESXI-90-000096"
    rule_title = 'The ESX host must disable remote access to the information system by disabling Secure Shell (SSH).'
    fix_text = 'From the vSphere Client, go to Hosts and Clusters. Select the ESXi host >> Configure >> System >> Security Profile. Under Services, select SSH and click Stop. Then click Edit Startup Policy and set the startup policy to Manual.

PowerCLI:
Connect-VIServer -Server <vcenter_or_host>
$svc = Get-VMHost -Name <hostname> | Get-VMHostService | Where-Object {$_.Label -eq ''SSH''}
$svc | Set-VMHostService -Policy ''off'' -Confirm:$false
$svc | Stop-VMHostService -Confirm:$false'
    check_content = 'From the vSphere Client, go to Hosts and Clusters. Select the ESXi host >> Configure >> System >> Security Profile. Under Services, locate SSH. Verify that the Status is Stopped and the Startup Policy is Manual or Disabled.

If SSH is Running or the Startup Policy is set to start automatically, this is a finding.

PowerCLI:
Connect-VIServer -Server <vcenter_or_host>
Get-VMHost -Name <hostname> | Get-VMHostService | Where-Object {$_.Label -eq ''SSH''} | Select-Object Label, Running, Policy

If Running is True or Policy is not ''off'', this is a finding.'
    weight = "10.0"
    check_content_ref = @{
        href = ""
        name = ""
    }
    classification = "Unclassified"
    discussion = 'Secure Shell (SSH) provides encrypted remote command-line access to the ESXi host shell. While SSH uses strong encryption for its communications, enabling SSH increases the attack surface of the ESXi host by providing an additional network-accessible entry point. SSH on ESXi provides access to the ESXi shell, which has capabilities not available through the vSphere API and vCenter. An attacker who gains SSH access, either through credential compromise or an SSH vulnerability, could make changes to host configuration that bypass vCenter-enforced access controls, extract sensitive data, or pivot to other systems on the management network. SSH should only be enabled temporarily for troubleshooting or maintenance purposes and disabled immediately afterward. In a properly managed environment, all routine administration should be performed through vCenter. This control supports the requirements of NIST SP 800-53 CM-7 and AC-17.'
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
