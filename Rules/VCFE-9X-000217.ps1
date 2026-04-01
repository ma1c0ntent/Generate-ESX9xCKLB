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
    group_title = 'The ESXi host must configure virtual switch security policies to reject Media Access Control (MAC) address changes.'
    rule_id_src = "VCFE-9X-000217_rule"
    rule_id = "VCFE-9X-000217"
    rule_version = "ESXI-90-000217"
    rule_title = 'The ESXi host must configure virtual switch security policies to reject Media Access Control (MAC) address changes.'
    fix_text = 'From the vSphere Client, go to Hosts and Clusters.

Select the ESXi Host >> Configure >> Networking >> Virtual Switches.

On each standard switch, click "Edit" and select Security.

Set "MAC Address Changes" to "Reject". Click "OK".

For each port group, click the ''...'' button and select "Edit Settings" then Security.

Set "MAC Address Changes" to "Reject" and uncheck the "Override" box. Click "OK".

or

From a PowerCLI command prompt while connected to the ESXi host, run the following commands:

Get-VirtualSwitch | Get-SecurityPolicy | Set-SecurityPolicy -MacChanges $false
Get-VirtualPortGroup | Get-SecurityPolicy | Set-SecurityPolicy -MacChangesInherited $true''<network_address>''
$network.prefixLength = <prefix_length>
$rulesetIpListSpec.ipNetwork = @($network)
$rulesetSpec = New-Object VMware.Vim.HostFirewallRulesetRulesetSpec
$rulesetSpec.allowedHosts = $rulesetIpListSpec
$fwsys.UpdateRuleset(''<ruleset_id>'', $rulesetSpec)'
    check_content = 'This control addresses ESXi standard switches. Distributed switches are addressed in the vCenter STIG. If there is no standard switch on the ESXi host, this is not applicable.

From the vSphere Client, go to Hosts and Clusters.

Select the ESXi Host >> Configure >> Networking >> Virtual Switches.

On each standard switch, click the ''...'' button next to each port group and select "Edit Settings".

Click the "Security" tab. Verify that "MAC Address Changes" is set to "Reject" and that "Override" is not checked.

or

From a PowerCLI command prompt while connected to the ESXi host, run the following commands:

Get-VirtualSwitch | Get-SecurityPolicy
Get-VirtualPortGroup | Get-SecurityPolicy | Select-Object *

If the "MAC Address Changes" policy is set to "Accept" (or "true", via PowerCLI) or the security policy inherited from the virtual switch is overridden, this is a finding.''All'' unless there is a documented and approved exception.

PowerCLI:
Connect-VIServer -Server <vcenter_or_host>
$fwsys = Get-View (Get-VMHost -Name <hostname>).ExtensionData.ConfigManager.FirewallSystem
$fwsys.FirewallInfo.Ruleset | Where-Object {$_.IpListUserConfigurable -and $_.Enabled -and $_.AllowedHosts.AllIp} | Select-Object Key, Label

If any enabled user-configurable ruleset has AllowedHosts.AllIp set to True without a documented exception, this is a finding.'
    weight = "10.0"
    check_content_ref = @{
        href = ""
        name = ""
    }
    classification = "Unclassified"
    discussion = 'If the virtual machine (VM) operating system changes the MAC address, it can send frames with an impersonated source MAC address at any time. This allows it to stage malicious attacks on the devices in a network by impersonating a network adaptor authorized by the receiving network.

This will prevent VMs from changing their effective MAC address, which will affect applications that require this functionality. This will also affect how a layer 2 bridge will operate and will affect applications that require a specific MAC address for licensing. "Reject MAC Changes" can be set at the vSwitch and/or the Portgroup level. Switch-level settings can be overridden at the Portgroup level.'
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
