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
    group_title = 'The ESXi host Secure Shell (SSH) daemon must not permit tunnels.'
    rule_id_src = "VCFE-9X-000209_rule"
    rule_id = "VCFE-9X-000209"
    rule_version = "ESXI-90-000209"
    rule_title = 'The ESXi host Secure Shell (SSH) daemon must not permit tunnels.'
    fix_text = 'From an ESXi shell, run the following command:

# esxcli system ssh server config set -k permittunnel -v no

or

From a PowerCLI command prompt while connected to the ESXi host, run the following commands:

$esxcli = Get-EsxCli -v2
$arguments = $esxcli.system.ssh.server.config.set.CreateArgs()
$arguments.keyword = ''permittunnel''
$arguments.value = ''no''
$esxcli.system.ssh.server.config.set.Invoke($arguments)''permittunnel''
$sshsargs.value = ''no''
$esxcli.system.ssh.server.config.set.Invoke($sshsargs)'
    check_content = 'From an ESXi shell, run the following command:

# esxcli system ssh server config list -k permittunnel

or

From a PowerCLI command prompt while connected to the ESXi host, run the following commands:

$esxcli = Get-EsxCli -v2
$esxcli.system.ssh.server.config.list.invoke() | Where-Object {$_.Key -eq "permittunnel"}

Example result:

permittunnel no

If "permittunnel" is not configured to "no", this is a finding.
'
    weight = "10.0"
    check_content_ref = @{
        href = ""
        name = ""
    }
    classification = "Unclassified"
    discussion = 'OpenSSH has the ability to create network tunnels (layer 2 and layer 3) over an SSH connection. This function can provide similar convenience to a virtual private network (VPN) with the similar risk of providing a path to circumvent firewalls and network Access Control Lists (ACLs).''s location. Disabling SSH tunneling prevents the ESXi SSH daemon from being used as a covert communication channel or network bypass mechanism. This control supports the requirements of NIST SP 800-53 CM-7 and SC-7.'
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