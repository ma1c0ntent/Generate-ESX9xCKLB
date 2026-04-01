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
    group_title = 'The ESXi host must configure virtual switch security policies to reject forged transmits.'
    rule_id_src = "VCFE-9X-000216_rule"
    rule_id = "VCFE-9X-000216"
    rule_version = "ESXI-90-000216"
    rule_title = 'The ESXi host must configure virtual switch security policies to reject forged transmits.'
    fix_text = 'From the vSphere Client, go to Hosts and Clusters.

Select the ESXi Host >> Configure >> Networking >> Virtual Switches.

On each standard switch, click "Edit" and select Security.

Set "Forged transmits" to "Reject". Click "OK".

For each port group, click the ''...'' button and select "Edit Settings" then Security.

Set "Forged transmits" to "Reject" and uncheck the "Override" box. Click "OK".

or

From a PowerCLI command prompt while connected to the ESXi host, run the following commands:

Get-VirtualSwitch | Get-SecurityPolicy | Set-SecurityPolicy -ForgedTransmits $false
Get-VirtualPortGroup | Get-SecurityPolicy | Set-SecurityPolicy -ForgedTransmitsInherited $true''--default-action false'' sets the default action to DROP.

PowerCLI:
Connect-VIServer -Server <vcenter_or_host>
$esxcli = Get-EsxCli -VMHost (Get-VMHost -Name <hostname>) -V2
$fwargs = $esxcli.network.firewall.set.CreateArgs()
$fwargs.enabled = $true
$fwargs.defaultaction = $false
$esxcli.network.firewall.set.Invoke($fwargs)'
    check_content = 'Note: This control addresses ESXi standard switches. Distributed switches are addressed in the vCenter STIG. If there is no standard switch on the ESXi host, this is not applicable.

From the vSphere Client, go to Hosts and Clusters.

Select the ESXi Host >> Configure >> Networking >> Virtual Switches.

On each standard switch, click the ''...'' button next to each port group and select "Edit Settings".

Click the "Security" tab. Verify that "Forged transmits" is set to "Reject" and that "Override" is not checked.

or

From a PowerCLI command prompt while connected to the ESXi host, run the following commands:

Get-VirtualSwitch | Get-SecurityPolicy
Get-VirtualPortGroup | Get-SecurityPolicy | Select-Object *

If the "Forged Transmits" policy is set to "Accept" (or "true", via PowerCLI) or the security policy inherited from the virtual switch is overridden, this is a finding.''DROP'', this is a finding.'
    weight = "10.0"
    check_content_ref = @{
        href = ""
        name = ""
    }
    classification = "Unclassified"
    discussion = 'If the virtual machine (VM) operating system changes the Media Access Control (MAC) address, the operating system can send frames with an impersonated source MAC address at any time. This allows an operating system to stage malicious attacks on the devices in a network by impersonating a network adaptor authorized by the receiving network. 
 
This means the virtual switch does not compare the source and effective MAC addresses. 
 
To protect against MAC address impersonation, all virtual switches must have forged transmissions set to reject. Reject Forged Transmit can be set at the vSwitch and/or the Portgroup level. Switch-level settings can be overridden at the Portgroup level.''s management interface. A default deny policy means that all inbound and outbound traffic is blocked unless explicitly permitted by a firewall rule. This significantly reduces the attack surface of the ESXi host by ensuring that only traffic to explicitly authorized services is allowed. Without a default deny policy, newly started services or services whose firewall rules are misconfigured may be inadvertently exposed to unauthorized network access. The ESXi firewall must be both enabled and configured with a default drop action. This control supports the requirements of NIST SP 800-53 SC-7 and CM-7.'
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
