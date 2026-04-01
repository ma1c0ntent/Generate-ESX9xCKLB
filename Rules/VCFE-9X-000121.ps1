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
    group_title = 'The ESX host must synchronize internal information system clocks to an authoritative time source.'
    rule_id_src = "VCFE-9X-000121_rule"
    rule_id = "VCFE-9X-000121"
    rule_version = "ESXI-90-000121"
    rule_title = 'The ESX host must synchronize internal information system clocks to an authoritative time source.'
    fix_text = 'From the vSphere Client, go to Hosts and Clusters. Select the ESXi host >> Configure >> System >> Time Configuration. Click Edit, add the organizationally approved NTP server addresses, set the startup policy to ''Start and Stop with Host'', and click Start to start the NTP daemon.

PowerCLI:
Connect-VIServer -Server <vcenter_or_host>
Add-VMHostNtpServer -VMHost (Get-VMHost -Name <hostname>) -NtpServer ''<ntp_server_ip>''
$svc = Get-VMHost -Name <hostname> | Get-VMHostService | Where-Object {$_.Label -eq ''NTP Daemon''}
$svc | Set-VMHostService -Policy ''on'' -Confirm:$false
$svc | Start-VMHostService -Confirm:$false'
    check_content = 'From the vSphere Client, go to Hosts and Clusters. Select the ESXi host >> Configure >> System >> Time Configuration. Verify NTP is enabled, at least one authorized NTP server is configured, and the NTP daemon startup policy is set to ''Start and Stop with Host''.

If NTP is not configured, no authorized NTP servers are listed, or the NTP service is not running, this is a finding.

PowerCLI:
Connect-VIServer -Server <vcenter_or_host>
Get-VMHost -Name <hostname> | Get-VMHostService | Where-Object {$_.Label -eq ''NTP Daemon''} | Select-Object Label, Running, Policy
(Get-VMHost -Name <hostname>).ExtensionData.Config.DateTimeInfo.NtpConfig.Server

If Running is not True, Policy is not ''on'', or no authorized NTP servers are listed, this is a finding.'
    weight = "10.0"
    check_content_ref = @{
        href = ""
        name = ""
    }
    classification = "Unclassified"
    discussion = 'Accurate and synchronized system time is fundamental to the integrity of audit records and security operations. If system clocks are not synchronized, audit records from different systems will have inconsistent timestamps, making it difficult or impossible to correlate events across systems during incident investigation. Inaccurate time also affects the validity of certificates and can interfere with Kerberos authentication, which has a strict tolerance for clock skew between systems. ESXi hosts must be configured to synchronize their clocks with authoritative NTP servers approved by the organization. Without NTP synchronization, the host clock may drift significantly over time, particularly after maintenance events or reboots. This control supports the requirements of NIST SP 800-53 AU-8 and SC-45.'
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
