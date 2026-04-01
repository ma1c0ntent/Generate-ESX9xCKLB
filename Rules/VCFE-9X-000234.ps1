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
    group_title = 'The ESXi host must enable strict x509 verification for SSL syslog endpoints.'
    rule_id_src = "VCFE-9X-000234_rule"
    rule_id = "VCFE-9X-000234"
    rule_version = "ESXI-90-000234"
    rule_title = 'The ESXi host must enable strict x509 verification for SSL syslog endpoints.'
    fix_text = 'From the vSphere Client, go to Hosts and Clusters.

Select the ESXi Host >> Configure >> System >> Advanced System Settings.

Click "Edit". Select the "Syslog.global.certificate.strictX509Compliance" value and configure it to "true".

or

From a PowerCLI command prompt while connected to the ESXi host, run the following command:

Get-VMHost | Get-AdvancedSetting -Name Syslog.global.certificate.strictX509Compliance | Set-AdvancedSetting -Value "true"''disableHwrng''
$enthwargs.value = ''FALSE''
$esxcli.system.settings.kernel.set.invoke($enthwargs)
$entsrcargs = $esxcli.system.settings.kernel.set.CreateArgs()
$entsrcargs.setting = ''entropySources''
$entsrcargs.value = ''0''
$esxcli.system.settings.kernel.set.invoke($entsrcargs)'
    check_content = 'If SSL is not used for a syslog target, this is not applicable.

From the vSphere Client, go to Hosts and Clusters.

Select the ESXi Host >> Configure >> System >> Advanced System Settings.

Select the "Syslog.global.certificate.strictX509Compliance" value and verify it is set to "true".

or

From a PowerCLI command prompt while connected to the ESXi host, run the following command:

Get-VMHost | Get-AdvancedSetting -Name Syslog.global.certificate.strictX509Compliance

If the "Syslog.global.certificate.strictX509Compliance" setting is not set to "true", this is a finding.''disableHwrng|entropySources''

Verify that disableHwrng shows a Configured value of FALSE and entropySources shows a Configured value of 0. If either value is not as expected, this is a finding.

PowerCLI:
Connect-VIServer -Server <vcenter_or_host>
$esxcli = Get-EsxCli -VMHost (Get-VMHost -Name <hostname>) -V2
$esxcli.system.settings.kernel.list.invoke() | Where-Object {$_.Name -in ''disableHwrng'',''entropySources''} | Select-Object Name, Configured, Default

If disableHwrng Configured is not ''FALSE'' or entropySources Configured is not ''0'', this is a finding.'
    weight = "10.0"
    check_content_ref = @{
        href = ""
        name = ""
    }
    classification = "Unclassified"
    discussion = 'When sending syslog data to a remote host via SSL, the ESXi host is presented with the endpoint''s SSL server certificate. In addition to trust verification, configured elsewhere, this "x509-strict" option performs additional validity checks on CA root certificates during verification.

These checks are generally not performed (CA roots are inherently trusted) and might cause incompatibilities with existing, misconfigured CA roots. The NIAP requirements in the Virtualization Protection Profile and Server Virtualization Extended Package, however, require even CA roots to pass validations.'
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
        "CCI-000366"
    )
    reference_identifier = ""
    uuid = $uuid
    stig_uuid = $script:stig_uuid
    status = "not_reviewed"
    overrides = @{}
    comments = ""
    finding_details = ""
}
