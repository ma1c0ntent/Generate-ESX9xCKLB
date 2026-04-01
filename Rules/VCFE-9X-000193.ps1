$uuid = New-Guid | Select-Object -ExpandProperty Guid
[ordered]@{
    group_id_src = "V-XXXXXX"
    group_tree = @(
        @{
            id = "V-XXXXXX"
            title = "SRG-OS-000095-VMM-000480"
            description = "<GroupDescription></GroupDescription>"
        }
    )
    group_id = "V-XXXXXX"
    severity = "high"
    group_title = 'The ESXi host must be configured to disable nonessential capabilities by disabling Secure Shell (SSH).'
    rule_id_src = "VCFE-9X-000193_rule"
    rule_id = "VCFE-9X-000193"
    rule_version = "ESXI-90-000193"
    rule_title = 'The ESXi host must be configured to disable nonessential capabilities by disabling Secure Shell (SSH).'
    fix_text = 'From the vSphere Client, go to Hosts and Clusters.'
    check_content = 'From the vSphere Client, go to Hosts and Clusters.

Select the ESXi Host >> Configure >> System >> Services.

Under Services, locate the "SSH" service and verify it is "Stopped".

or

From a PowerCLI command prompt while connected to the ESXi host, run the following command:

Get-VMHost | Get-VMHostService | Where {$_.Label -eq "SSH"}

If the SSH service is "Running", this is a finding.'
    weight = "10.0"
    check_content_ref = @{
        href = ""
        name = ""
    }
    classification = "Unclassified"
    discussion = 'The ESXi Shell is an interactive command line interface (CLI) available at the ESXi server console. The ESXi shell provides temporary access to commands essential for server maintenance. Intended primarily for use in break-fix scenarios, the ESXi shell is well suited for checking and modifying configuration details, which are not always generally accessible, using the vSphere Client.

The ESXi shell is accessible remotely using SSH by users with the Administrator role. Under normal operating conditions, SSH access to the host must be disabled as is the default. As with the ESXi shell, SSH is also intended only for temporary use during break-fix scenarios. SSH must therefore be disabled under normal operating conditions and must only be enabled for diagnostics or troubleshooting. Remote access to the host must therefore be limited to the vSphere Client or Host Client at all other times.

Satisfies: SRG-OS-000095-VMM-000480, SRG-OS-000297-VMM-001040, SRG-OS-000298-VMM-001050''s Trusted Platform Module to seal the encryption keys to the specific hardware configuration of the host, ensuring that the encrypted configuration can only be decrypted on the original host with its current firmware and software configuration. This prevents offline attacks where an attacker copies the boot device to another system and attempts to extract the configuration data. TPM-based encryption provides stronger protection than software-only encryption because the keys are bound to the physical hardware. This control supports the requirements of NIST SP 800-53 SC-28 and SI-7.'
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
        "CCI-000381"
        "CCI-002314"
        "CCI-002322"
    )
    reference_identifier = ""
    uuid = $uuid
    stig_uuid = $script:stig_uuid
    status = "not_reviewed"
    overrides = @{}
    comments = ""
    finding_details = ""
}