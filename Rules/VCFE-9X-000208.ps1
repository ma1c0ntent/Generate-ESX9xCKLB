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
    group_title = 'The ESX host Secure Shell (SSH) daemon must not permit user environment settings.'
    rule_id_src = "VCFE-9X-000208_rule"
    rule_id = "VCFE-9X-000208"
    rule_version = "ESXI-90-000208"
    rule_title = 'The ESX host Secure Shell (SSH) daemon must not permit user environment settings.'
    fix_text = 'From an ESXi shell, run:
esxcli system ssh server config set -k permituserenvironment -v no

PowerCLI:
Connect-VIServer -Server <vcenter_or_host>
$esxcli = Get-EsxCli -VMHost (Get-VMHost -Name <hostname>) -V2
$sshsargs = $esxcli.system.ssh.server.config.set.CreateArgs()
$sshsargs.keyword = ''permituserenvironment''
$sshsargs.value = ''no''
$esxcli.system.ssh.server.config.set.Invoke($sshsargs)'
    check_content = 'From an ESXi shell, run:
esxcli system ssh server config list | grep permituserenvironment

Verify the Value field is ''no''. If the value is ''yes'', this is a finding.

PowerCLI:
Connect-VIServer -Server <vcenter_or_host>
$esxcli = Get-EsxCli -VMHost (Get-VMHost -Name <hostname>) -V2
$esxcli.system.ssh.server.config.list.invoke() | Where-Object {$_.Key -eq ''permituserenvironment''} | Select-Object Key, Value

If the Value returned is not ''no'', this is a finding.'
    weight = "10.0"
    check_content_ref = @{
        href = ""
        name = ""
    }
    classification = "Unclassified"
    discussion = 'SSH PermitUserEnvironment allows users to pass environment variables to the SSH session through the ~/.ssh/environment file. If enabled, this capability allows users to set environment variables that may be used by shell scripts or system programs running in the SSH session, potentially enabling privilege escalation or bypassing security controls. For example, environment variables such as LD_PRELOAD, PATH, or IFS could be manipulated to alter the behavior of commands executed during the SSH session. Disabling this option prevents SSH users from setting environment variables that could be used to subvert security mechanisms or elevate privileges. This control supports the requirements of NIST SP 800-53 CM-7 and AC-3.'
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
