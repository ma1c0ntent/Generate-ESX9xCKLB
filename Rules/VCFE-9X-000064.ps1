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
    group_title = 'The ESX host must disable Inter-Virtual Machine (VM) Transparent Page Sharing.'
    rule_id_src = "VCFE-9X-000064_rule"
    rule_id = "VCFE-9X-000064"
    rule_version = "ESXI-90-000064"
    rule_title = 'The ESX host must disable Inter-Virtual Machine (VM) Transparent Page Sharing.'
    fix_text = 'From the vSphere Client, go to Hosts and Clusters. Select the ESXi host >> Configure >> System >> Advanced System Settings. Click Edit, locate Mem.ShareForceSalting, and set the value to 2.

PowerCLI:
Connect-VIServer -Server <vcenter_or_host>
Get-VMHost -Name <hostname> | Get-AdvancedSetting -Name Mem.ShareForceSalting | Set-AdvancedSetting -Value 2 -Confirm:$false'
    check_content = 'From the vSphere Client, go to Hosts and Clusters. Select the ESXi host >> Configure >> System >> Advanced System Settings. Locate the setting Mem.ShareForceSalting and verify the value is set to 2.

If the value is not 2, this is a finding.

PowerCLI:
Connect-VIServer -Server <vcenter_or_host>
Get-VMHost -Name <hostname> | Get-AdvancedSetting -Name Mem.ShareForceSalting

If the value returned is not 2, this is a finding.'
    weight = "10.0"
    check_content_ref = @{
        href = ""
        name = ""
    }
    classification = "Unclassified"
    discussion = 'Transparent Page Sharing (TPS) is a memory management feature that allows the ESXi hypervisor to share memory pages that have identical content across multiple virtual machines, reducing overall memory consumption. However, research has demonstrated that TPS can be exploited as a side-channel attack vector that allows information to leak between virtual machines. By observing memory deduplication patterns, a malicious VM may be able to infer information about the memory contents of neighboring VMs, potentially compromising the confidentiality of data belonging to other tenants. Setting Mem.ShareForceSalting to 2 disables inter-VM TPS by requiring all shared pages to be salted with a unique VM identifier, preventing cross-VM page sharing while still allowing intra-VM TPS. This control supports the requirements of NIST SP 800-53 SC-39 and SI-16.'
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
