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
    group_title = 'The ESX Image Profile and vSphere Installation Bundle (VIB) acceptance level must be verified.'
    rule_id_src = "VCFE-9X-000130_rule"
    rule_id = "VCFE-9X-000130"
    rule_version = "ESXI-90-000130"
    rule_title = 'The ESX Image Profile and vSphere Installation Bundle (VIB) acceptance level must be verified.'
    fix_text = 'From an ESXi shell, run:
esxcli software acceptance set --level=PartnerSupported

PowerCLI:
Connect-VIServer -Server <vcenter_or_host>
$esxcli = Get-EsxCli -VMHost (Get-VMHost -Name <hostname>) -V2
$vibargs = $esxcli.software.acceptance.set.CreateArgs()
$vibargs.level = ''PartnerSupported''
$esxcli.software.acceptance.set.Invoke($vibargs)'
    check_content = 'From an ESXi shell, run:
esxcli software acceptance get

If the acceptance level is CommunitySupported, this is a finding.

PowerCLI:
Connect-VIServer -Server <vcenter_or_host>
$esxcli = Get-EsxCli -VMHost (Get-VMHost -Name <hostname>) -V2
$esxcli.software.acceptance.get.Invoke()

If the value returned is ''CommunitySupported'', this is a finding.'
    weight = "10.0"
    check_content_ref = @{
        href = ""
        name = ""
    }
    classification = "Unclassified"
    discussion = 'The ESXi software acceptance level determines what category of VIBs can be installed on a host. VIBs are software packages that extend ESXi functionality. The acceptance levels from most to least restrictive are: VMwareCertified, VMwareAccepted, PartnerSupported, and CommunitySupported. Community-supported VIBs have not been reviewed, tested, or signed by VMware and carry the highest risk of containing malicious code, causing system instability, or introducing security vulnerabilities. Installing a CommunitySupported VIB on a production system violates the principle of using only approved and trusted software and could allow an attacker to introduce malicious kernel-level code that operates with full hypervisor privileges. The minimum acceptable acceptance level for DoD systems is PartnerSupported, which ensures VIBs have at minimum been signed and accepted by a VMware partner. This control supports the requirements of NIST SP 800-53 CM-5 and SI-7.'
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
