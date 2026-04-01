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
    group_title = 'The ESX host must enable bidirectional Challenge-Handshake Authentication Protocol (CHAP) authentication for Internet Small Computer Systems Interface (iSCSI) traffic.'
    rule_id_src = "VCFE-9X-000138_rule"
    rule_id = "VCFE-9X-000138"
    rule_version = "ESXI-90-000138"
    rule_title = 'The ESX host must enable bidirectional Challenge-Handshake Authentication Protocol (CHAP) authentication for Internet Small Computer Systems Interface (iSCSI) traffic.'
    fix_text = 'From the vSphere Client, go to Hosts and Clusters. Select the ESXi host >> Configure >> Storage >> Storage Adapters. Select the iSCSI adapter, click the Authentication tab, click Edit, and set CHAP to Required with bidirectional CHAP configured with appropriate credentials.

Note: This rule requires environment-specific CHAP secret configuration and must be remediated manually. Coordinate with the storage administrator to obtain appropriate CHAP credentials.'
    check_content = 'From the vSphere Client, go to Hosts and Clusters. Select the ESXi host >> Configure >> Storage >> Storage Adapters. Select the iSCSI software adapter and review the Authentication section. Verify that CHAP is set to Required and Mutual CHAP is also set to Required, indicating bidirectional authentication.

If CHAP is not configured, is set to Prohibited, or is configured for unidirectional authentication only, this is a finding.

PowerCLI:
Connect-VIServer -Server <vcenter_or_host>
Get-VMHost -Name <hostname> | Get-VMHostHba | Where-Object {$_.Type -eq ''iSCSI''} | Select-Object Device, ChapType, MutualChapEnabled

If ChapType is not ''Required'' or MutualChapEnabled is not True, this is a finding.

Note: If iSCSI is not in use on the host, this finding is not applicable.'
    weight = "10.0"
    check_content_ref = @{
        href = ""
        name = ""
    }
    classification = "Unclassified"
    discussion = 'iSCSI is a protocol that allows SCSI commands to be transmitted over IP networks, providing network-based storage access. Without authentication, any host on the network that can reach the iSCSI target could potentially access the storage. CHAP provides a mechanism for iSCSI initiators and targets to mutually authenticate each other, ensuring that only authorized hosts can access storage resources and that the iSCSI target the initiator is connecting to is legitimate. Unidirectional CHAP only authenticates the initiator to the target, leaving the target unauthenticated. Bidirectional CHAP requires both parties to authenticate, preventing man-in-the-middle attacks where a rogue iSCSI target could be substituted for a legitimate one. This control supports the requirements of NIST SP 800-53 IA-3 and SC-8.'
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
