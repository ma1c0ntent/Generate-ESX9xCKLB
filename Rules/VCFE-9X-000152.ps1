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
    group_title = 'The ESX host must protect the confidentiality and integrity of transmitted information by isolating vMotion traffic.'
    rule_id_src = "VCFE-9X-000152_rule"
    rule_id = "VCFE-9X-000152"
    rule_version = "ESXI-90-000152"
    rule_title = 'The ESX host must protect the confidentiality and integrity of transmitted information by isolating vMotion traffic.'
    fix_text = 'From the vSphere Client, configure a dedicated VMkernel adapter for vMotion traffic only. Remove vMotion from any VMkernel adapter that carries other traffic types. Create a new VMkernel adapter on a dedicated VLAN and configure it for vMotion only.

Note: This rule requires network architecture changes that are environment-specific and must be remediated manually. Coordinate with the network administrator to configure appropriate VLAN isolation.'
    check_content = 'From the vSphere Client, go to Hosts and Clusters. Select the ESXi host >> Configure >> Networking >> VMkernel adapters. For each VMkernel adapter with vMotion enabled, verify no other traffic types such as Management, Fault Tolerance Logging, vSAN, or vSphere Replication are also enabled on the same adapter.

If any VMkernel adapter has vMotion enabled simultaneously with any other traffic type, this is a finding.

PowerCLI:
Connect-VIServer -Server <vcenter_or_host>
Get-VMHost -Name <hostname> | Get-VMHostNetworkAdapter -VMKernel | Where-Object {$_.VMotionEnabled} | Select-Object Name, VMotionEnabled, ManagementTrafficEnabled, FaultToleranceLoggingEnabled, VsanTrafficEnabled, VSphereReplicationEnabled

If any adapter shows VMotionEnabled as True alongside any other traffic type set to True, this is a finding.'
    weight = "10.0"
    check_content_ref = @{
        href = ""
        name = ""
    }
    classification = "Unclassified"
    discussion = 'vMotion is the VMware technology that allows live migration of running virtual machines between ESXi hosts. During a vMotion migration, the entire memory contents of a running virtual machine are transmitted across the network in a relatively short time period. If vMotion traffic is not isolated on a dedicated network segment, this memory data could potentially be captured and analyzed by other systems that share the same network. The memory of a running virtual machine may contain sensitive data such as encryption keys, passwords, session tokens, and other confidential information. vMotion traffic is not encrypted by default in all configurations, making network-level isolation critical. Dedicating a VMkernel adapter and a separate VLAN or physical network to vMotion traffic ensures this sensitive data cannot be accessed by unauthorized systems. This control supports the requirements of NIST SP 800-53 SC-8 and SC-5.'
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
