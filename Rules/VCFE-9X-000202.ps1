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
    group_title = 'The ESXi host Secure Shell (SSH) daemon must not allow host-based authentication.'
    rule_id_src = "VCFE-9X-000202_rule"
    rule_id = "VCFE-9X-000202"
    rule_version = "ESXI-90-000202"
    rule_title = 'The ESXi host Secure Shell (SSH) daemon must not allow host-based authentication.'
    fix_text = 'From an ESXi shell, run the following command:

# esxcli system ssh server config set -k hostbasedauthentication -v no

or

From a PowerCLI command prompt while connected to the ESXi host, run the following commands:

$esxcli = Get-EsxCli -v2
$arguments = $esxcli.system.ssh.server.config.set.CreateArgs()
$arguments.keyword = ''hostbasedauthentication''
$arguments.value = ''no''
$esxcli.system.ssh.server.config.set.Invoke($arguments)''[datastore_name] /scratch/logs'' -Confirm:$false

Note: Replace ''datastore_name'' with the actual name of a persistent datastore. After setting, run esxcli system syslog reload on the host to apply the change.'
    check_content = 'From an ESXi shell, run the following command:

# esxcli system ssh server config list -k hostbasedauthentication

or

From a PowerCLI command prompt while connected to the ESXi host, run the following commands:

$esxcli = Get-EsxCli -v2
$esxcli.system.ssh.server.config.list.invoke() | Where-Object {$_.Key -eq "hostbasedauthentication"}

Example result:

hostbasedauthentication no

If "hostbasedauthentication" is not configured to "no", this is a finding.'
    weight = "10.0"
    check_content_ref = @{
        href = ""
        name = ""
    }
    classification = "Unclassified"
    discussion = 'SSH trust relationships mean a compromise on one host can allow an attacker to move trivially to other hosts. SSH''s cryptographic host-based authentication is more secure than ".rhosts" authentication since hosts are cryptographically authenticated. However, it is not recommended that hosts unilaterally trust one another, even within an organization.'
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