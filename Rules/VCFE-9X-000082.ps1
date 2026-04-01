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
    group_title = 'The ESX host must enable Secure Boot enforcement for configuration encryption.'
    rule_id_src = "VCFE-9X-000082_rule"
    rule_id = "VCFE-9X-000082"
    rule_version = "ESXI-90-000082"
    rule_title = 'The ESX host must enable Secure Boot enforcement for configuration encryption.'
    fix_text = 'From an ESXi shell, run:
esxcli system settings encryption set --require-secure-boot=TRUE --mode=TPM

PowerCLI:
Connect-VIServer -Server <vcenter_or_host>
$esxcli = Get-EsxCli -VMHost (Get-VMHost -Name <hostname>) -V2
$sbarg = $esxcli.system.settings.encryption.set.CreateArgs()
$sbarg.mode = ''TPM''
$sbarg.requiresecureboot = $true
$esxcli.system.settings.encryption.set.Invoke($sbarg)'
    check_content = 'From an ESXi shell, run the following command:
esxcli system settings encryption get

Verify the RequireSecureBoot field is True. If RequireSecureBoot is not True, this is a finding.

PowerCLI:
Connect-VIServer -Server <vcenter_or_host>
$esxcli = Get-EsxCli -VMHost (Get-VMHost -Name <hostname>) -V2
$esxcli.system.settings.encryption.get.invoke() | Select-Object RequireSecureBoot, Mode

If RequireSecureBoot is not True, this is a finding.'
    weight = "10.0"
    check_content_ref = @{
        href = ""
        name = ""
    }
    classification = "Unclassified"
    discussion = 'ESXi configuration encryption protects the host configuration data at rest using encryption keys that are sealed to the host''s TPM. Requiring Secure Boot as part of configuration encryption ensures that the encryption keys cannot be accessed on a host that has not successfully validated its boot chain. Without this enforcement, an attacker who physically moves an ESXi boot drive to a host that does not have Secure Boot enabled could potentially access or modify the encrypted configuration data. By requiring Secure Boot for configuration encryption, the integrity of the boot chain is tied to the protection of the configuration data, significantly raising the bar for offline attacks against ESXi configuration. This control works in conjunction with VCFE-9X-000091 (enable Secure Boot) and VCFE-9X-000193 (TPM-based configuration encryption). This control supports the requirements of NIST SP 800-53 SI-7 and SC-28.'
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
