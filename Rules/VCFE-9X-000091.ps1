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
    group_title = 'The ESX host must enable Secure Boot.'
    rule_id_src = "VCFE-9X-000091_rule"
    rule_id = "VCFE-9X-000091"
    rule_version = "ESXI-90-000091"
    rule_title = 'The ESX host must enable Secure Boot.'
    fix_text = 'Secure Boot must be enabled in the server firmware. Reboot the server and enter the firmware setup utility (BIOS/UEFI). Navigate to the Secure Boot settings and enable UEFI Secure Boot. Save the settings and boot normally.

Note: This setting cannot be configured via vSphere Client or PowerCLI as it is a firmware-level control. Refer to the server vendor documentation for specific steps to enable Secure Boot in the firmware.'
    check_content = 'From the vSphere Client, go to Hosts and Clusters. Select the ESXi host >> Summary. Review the hardware summary section and verify Secure Boot is shown as enabled.

If Secure Boot is not enabled, this is a finding.

PowerCLI:
Connect-VIServer -Server <vcenter_or_host>
(Get-VMHost -Name <hostname>).ExtensionData.Capability.UefiSecureBoot

If the value returned is not True, this is a finding.'
    weight = "10.0"
    check_content_ref = @{
        href = ""
        name = ""
    }
    classification = "Unclassified"
    discussion = 'Secure Boot is part of the UEFI firmware standard. With UEFI Secure Boot enabled, a host refuses to load any UEFI driver or application unless the operating system bootloader has a valid digital signature. Secure Boot for ESXi requires support from the firmware and requires that all ESXi kernel modules, drivers, and VIBs be signed by VMware or a partner subordinate. Secure Boot is enabled in the BIOS of the ESXi physical server and supported by the hypervisor boot loader. This control ensures that the boot chain is validated, preventing the loading of unsigned or tampered boot components. Without Secure Boot, an attacker with physical access to the server could potentially boot a modified or malicious version of the hypervisor. This control is a prerequisite for effective configuration encryption. This control supports the requirements of NIST SP 800-53 SI-7 and CM-5.'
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
