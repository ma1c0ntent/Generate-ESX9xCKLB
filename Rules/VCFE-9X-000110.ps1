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
    group_title = 'The ESX host must allocate audit record storage capacity to store at least one week''s worth of audit records.'
    rule_id_src = "VCFE-9X-000110_rule"
    rule_id = "VCFE-9X-000110"
    rule_version = "ESXI-90-000110"
    rule_title = 'The ESX host must allocate audit record storage capacity to store at least one week''s worth of audit records.'
    fix_text = 'From the vSphere Client, go to Hosts and Clusters. Select the ESXi host >> Configure >> System >> Advanced System Settings. Click Edit, locate Syslog.global.auditRecord.storageCapacity, and set the value to 100.

PowerCLI:
Connect-VIServer -Server <vcenter_or_host>
Get-VMHost -Name <hostname> | Get-AdvancedSetting -Name Syslog.global.auditRecord.storageCapacity | Set-AdvancedSetting -Value 100 -Confirm:$false'
    check_content = 'From the vSphere Client, go to Hosts and Clusters. Select the ESXi host >> Configure >> System >> Advanced System Settings. Locate the setting Syslog.global.auditRecord.storageCapacity and verify the value is 100 or greater.

If the value is less than 100, this is a finding.

PowerCLI:
Connect-VIServer -Server <vcenter_or_host>
Get-VMHost -Name <hostname> | Get-AdvancedSetting -Name Syslog.global.auditRecord.storageCapacity

If the value returned is less than 100, this is a finding.'
    weight = "10.0"
    check_content_ref = @{
        href = ""
        name = ""
    }
    classification = "Unclassified"
    discussion = 'Audit records are critical for forensic investigation and security incident response. If audit record storage capacity is insufficient, older records may be overwritten before they can be reviewed or exported to a remote logging system, potentially destroying evidence of security incidents or policy violations. The ESXi host stores audit records locally before forwarding them to remote syslog destinations. Ensuring sufficient local storage capacity provides a buffer that maintains audit record availability even in the event of temporary disruptions to remote log forwarding. The required capacity of 100MB provides sufficient space to store at least one week''s worth of typical audit activity on an ESXi host. This control supports the requirements of NIST SP 800-53 AU-4 and AU-9.'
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
