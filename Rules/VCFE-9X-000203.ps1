$uuid = New-Guid | Select-Object -ExpandProperty Guid
[ordered]@{
    group_id_src = "V-XXXXXX"
    group_tree = @(
        @{
            id = "V-XXXXXX"
            title = "SRG-OS-000423-VMM-001700"
            description = "<GroupDescription></GroupDescription>"
        }
    )
    group_id = "V-XXXXXX"
    severity = "medium"
    group_title = 'The ESX host must protect the confidentiality and integrity of transmitted information by isolating ESX management traffic.'
    rule_id_src = "VCFE-9X-000203_rule"
    rule_id = "VCFE-9X-000203"
    rule_version = "ESXI-90-000203"
    rule_title = 'The ESX host must protect the confidentiality and integrity of transmitted information by isolating ESX management traffic.'
    fix_text = 'Configure a dedicated VMkernel adapter on a dedicated management VLAN for ESXi management traffic. Ensure no VM traffic or other service traffic is on the same VLAN or port group. Remove management traffic from any adapter that also carries other traffic types.

Note: This rule requires network architecture planning and must be remediated manually. Coordinate with the network administrator to configure the appropriate VLAN and switch configuration.'
    check_content = 'From the vSphere Client, go to Hosts and Clusters. Select the ESXi host >> Configure >> Networking >> VMkernel adapters. Identify the VMkernel adapter with management traffic enabled. Verify the associated port group and VLAN are dedicated to management traffic and not shared with VM network traffic or other services.

If management traffic is not isolated on a dedicated network segment, this is a finding.

PowerCLI:
Connect-VIServer -Server <vcenter_or_host>
Get-VMHost -Name <hostname> | Get-VMHostNetworkAdapter -VMKernel | Where-Object {$_.ManagementTrafficEnabled} | Select-Object Name, IP, PortGroupName, ManagementTrafficEnabled, VMotionEnabled, FaultToleranceLoggingEnabled, VsanTrafficEnabled

Review the PortGroupName and verify it is on a dedicated management VLAN. If any other traffic type is enabled on the same adapter or the port group VLAN is shared with non-management traffic, this is a finding.'
    weight = "10.0"
    check_content_ref = @{
        href = ""
        name = ""
    }
    classification = "Unclassified"
    discussion = 'ESXi management traffic includes communications between the host and vCenter Server, access to the ESXi Host Client, and other management plane communications. If management traffic is not isolated on a dedicated network segment, these communications may be accessible to unauthorized systems or users on shared network segments. An attacker who gains access to a network segment shared with ESXi management traffic could potentially capture management credentials, perform man-in-the-middle attacks against management sessions, or exploit vulnerabilities in management services. Network isolation ensures that only authorized management systems on dedicated management networks can communicate with the ESXi management interface. This isolation should be implemented through dedicated VLANs, physically separate network interfaces, or equivalent network segmentation controls. This control supports the requirements of NIST SP 800-53 SC-7 and SC-8.'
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
