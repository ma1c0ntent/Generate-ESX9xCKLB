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
    severity = "high"
    group_title = 'The ESXi host when using Host Profiles and/or Auto Deploy must use the vSphere Authentication Proxy to protect passwords when adding themselves to Active Directory.'
    rule_id_src = "VCFE-9X-000240_rule"
    rule_id = "VCFE-9X-000240"
    rule_version = "ESXI-90-000240"
    rule_title = 'The ESXi host when using Host Profiles and/or Auto Deploy must use the vSphere Authentication Proxy to protect passwords when adding themselves to Active Directory.'
    fix_text = 'From the vSphere Client, go to Home >> Policies and Profiles >> Host Profiles.

Click a Host Profile >> Configure >> Security and Services >> Security Settings >> Authentication Configuration >> Active Directory Configuration.

Click "Edit Host Profile...". Set the "Join Domain Method" to "Use vSphere Authentication Proxy to add the host to domain" and provide the IP address of the vSphere Authentication Proxy server.

Click "Save".'
    check_content = 'For environments that do not use vCenter server to manage ESXi, this is not applicable.

If the organization is not using Host Profiles to join Active Directory, this is not applicable.

From the vSphere Client, go to Home >> Policies and Profiles >> Host Profiles.

Click a Host Profile >> Configure >> Security and Services >> Security Settings >> Authentication Configuration >> Active Directory Configuration >> Join Domain Method.

If the method used to join hosts to a domain is not set to "Use vSphere Authentication Proxy to add the host to domain", this is a finding.

or

From a PowerCLI command prompt while connected to vCenter, run the following command:

Get-VMHost | Select Name, ` @{N="HostProfile";E={$_ | Get-VMHostProfile}}, ` @{N="JoinADEnabled";E={($_ | Get-VmHostProfile).ExtensionData.Config.ApplyProfile.Authentication.ActiveDirectory.Enabled}}, ` @{N="JoinDomainMethod";E={(($_ | Get-VMHostProfile).ExtensionData.Config.ApplyProfile.Authentication.ActiveDirectory | Select -ExpandProperty Policy | Where {$_.Id -eq "JoinDomainMethodPolicy"}).Policyoption.Id}}

If "JoinADEnabled" is "True" and "JoinDomainMethod" is not "FixedCAMConfigOption", this is a finding.'
    weight = "10.0"
    check_content_ref = @{
        href = ""
        name = ""
    }
    classification = "Unclassified"
    discussion = "If a host is configured to join an Active Directory domain using Host Profiles and/or Auto Deploy, the Active Directory credentials are saved in the profile and are transmitted over the network.

To avoid having to save Active Directory credentials in the Host Profile and to avoid transmitting Active Directory credentials over the network, use the vSphere Authentication Proxy."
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