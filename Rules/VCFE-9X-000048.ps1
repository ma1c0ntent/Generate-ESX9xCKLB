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
    group_title = 'The ESX host must uniquely identify and must authenticate organizational users by using Active Directory.'
    rule_id_src = "VCFE-9X-000048_rule"
    rule_id = "VCFE-9X-000048"
    rule_version = "ESXI-90-000048"
    rule_title = 'The ESX host must uniquely identify and must authenticate organizational users by using Active Directory.'
    fix_text = 'From the vSphere Client, go to Hosts and Clusters. Select the ESXi host >> Configure >> System >> Authentication Services. Click Join Domain, provide the domain name and credentials of an account authorized to join systems to the domain, and click OK.

Note: This rule requires environment-specific domain credentials and must be remediated manually. Ensure the correct Active Directory domain and organizational unit are targeted per site policy.'
    check_content = 'From the vSphere Client, go to Hosts and Clusters. Select the ESXi host >> Configure >> System >> Authentication Services. Verify the host is joined to an Active Directory domain and the Domain Status shows as ''OK''.

If the host is not joined to an Active Directory domain and no equivalent centralized authentication mechanism is in use, this is a finding.

PowerCLI:
Connect-VIServer -Server <vcenter_or_host>
Get-VMHost -Name <hostname> | Get-VMHostAuthentication | Select-Object Domain, DomainMembershipStatus

If Domain is empty or DomainMembershipStatus is not ''Ok'', this is a finding.'
    weight = "10.0"
    check_content_ref = @{
        href = ""
        name = ""
    }
    classification = "Unclassified"
    discussion = 'Joining an ESXi host to an Active Directory domain allows organizational user accounts to be used for authentication rather than local accounts, enabling centralized identity management, enforcement of organizational password policies, and integration with enterprise access control systems. Using local accounts exclusively on ESXi hosts makes it difficult to enforce consistent password policies, audit user activity across multiple hosts, and quickly revoke access when personnel leave the organization. Active Directory integration ensures that individual accountability is maintained and that authentication is tied to centrally managed identities rather than host-local accounts that may not be subject to the same governance controls. This control supports the requirements of NIST SP 800-53 IA-2 and IA-8.'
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
