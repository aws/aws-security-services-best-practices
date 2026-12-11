<!--
AUTHORING NOTES (applies to every NSM page)
- Always qualify "rule" as "WAF rule" or "NSM rule". Never use "rule" on its own.
- Avoid the word "policy" unless it refers to an NSM policy, and then write "NSM policy". Qualify other policies, such as "Firewall Manager policy".
- Each firewall type's "Recommended Design" page uses the same table columns (Priority, Importance, NSM policy, Scopes, Business need, NSM rules), Importance values, write-up fields (Contains, Why it's its own NSM policy, Scope, Most common owner), and scopes from the shared Common scopes list.
- Copy this entire comment block to the top of any new NSM page.
-->

# Automated internet firewall mode

!!! warning "Preview"
    Automated internet firewall mode is in [public preview](https://aws.amazon.com/about-aws/whats-new/2026/11/network-firewall-automated-internet/). Features, service quotas, and console labels can change during the preview, and use of the preview is subject to the Betas and Previews section of the AWS Service Terms. For the Regions and the preview limitations, see [Automated internet firewall](https://docs.aws.amazon.com/network-firewall/latest/developerguide/internet-gateway-firewall.html) in the AWS Network Firewall Developer Guide.

## Overview

Automated internet firewall mode is AWS Network Firewall integrated with the internet gateway of a VPC and deployed through NSM. The firewall inspects traffic that crosses the internet gateway, includes built-in NAT, and doesn't require routing or architecture changes in the VPC. Because inspection happens at the internet gateway, a change to a route table inside the VPC can't send internet traffic around the firewall, and new VPCs and subnets in scope are covered automatically. It uses Network Firewall Next Generation firewall policies, with AWS managed, AWS Marketplace partner managed, and your own rule groups.

In NSM, this mode is its own firewall type (`IGW_FIREWALL` in the API). The same model of NSM rules, NSM templates, NSM policies, NSM scopes, and NSM deployments applies, with two differences that shape the design: NSM policies for this mode don't merge, and every subnet in scope gets a connectivity type.

!!! info "NSM owns the firewall"
    Only NSM can create, change, or delete an automated internet firewall, or the Network Firewall firewall policies and rule groups that NSM creates for it. Direct Network Firewall API calls that change them fail. Manage this mode only through NSM rules, NSM policies, and NSM deployments, for example from your infrastructure as code pipeline. See [Getting started](https://docs.aws.amazon.com/network-firewall/latest/developerguide/internet-gateway-firewall-getting-started.html).

## Choose this mode or another Network Firewall deployment

| Use | When |
|---|---|
| Automated internet firewall mode | You want to inspect internet traffic (inbound and outbound) for VPCs with an internet gateway, without building inspection VPCs or changing route tables, and manage the firewall centrally through NSM. |
| A transit gateway-attached Network Firewall | You inspect traffic between VPCs or to on-premises networks. Automated internet firewall mode inspects only traffic that crosses the internet gateway. See [Centralizing with Transit Gateway native attachment](../../../../../network-firewall/deployment-architecture/docs/index.md#centralizing-with-transit-gateway-native-attachment). |
| Amazon CloudFront with AWS WAF | You protect web applications and APIs. Put AWS WAF on CloudFront in front of the Application Load Balancer. See [AWS WAF](../../../aws-waf/docs/index.md). |

## NSM policies don't merge in this mode

For AWS WAF and AWS Shield Advanced, NSM combines the NSM rules from every NSM policy that covers a resource (see [Policy Priority](../../../../policy-priority/docs/index.md)). Automated internet firewall mode applies a single NSM policy. Where NSM policies overlap, the NSM policy with the lower priority number applies in full: its NSM rules, policy mode, default action, logging, and subnet connectivity replace those of the other NSM policy. On the **Coverage** tab, the winning NSM policy shows as **In effect** and the others as **Superseded**. See [the preview launch blog](https://aws.amazon.com/blogs/security/aws-network-firewall-introduces-automated-internet-firewall-mode-preview/) and [ResourceCoverageSummary](https://docs.aws.amazon.com/network-security-manager/latest/APIReference/API_ResourceCoverageSummary.html).

!!! danger "Common misconfiguration"
    Don't build automated internet firewall NSM policies as layers that add to each other, the way the [AWS WAF recommended design](../../../aws-waf/recommended-design/docs/index.md) does. An account or application NSM policy at a lower priority number replaces the organization NSM policy completely, so if it leaves out the organization baseline, that baseline no longer applies to the VPC.

!!! tip "Best practice"
    Put your baseline in an NSM template, and include that NSM template in every automated internet firewall NSM policy, including each account or application NSM policy that overrides the organization NSM policy. Check the **Coverage** tab after each NSM deployment to confirm which NSM policy is in effect for each VPC.

Administrator priority still applies first. When an administrator NSM policy and a member account's single-account NSM policy both apply to a resource and conflict, the administrator NSM policy wins. A member account can't opt out of, override, or exempt itself from it. See [Concepts](https://docs.aws.amazon.com/network-security-manager/latest/devguide/concepts.html).

## Recommended design

The following table follows the columns of the other firewall types' Recommended Design pages. Because NSM policies in this mode don't merge, each row is a complete NSM policy, not a layer. The [common scopes](../../../../scopes/docs/index.md#scope-examples) select AWS WAF resources, so this mode uses VPC scopes: a scope can be your entire organization, specific organizational units (OUs), an account, or specific VPCs.

Place the organization NSM policy in the **Defaults** range of the [recommended priority ranges](../../../../policy-priority/docs/index.md#recommended-priority-ranges), so that account and application NSM policies at lower numbers can replace it. An organization NSM policy in the **Mandatory baselines** range would win over every account and application NSM policy, and no team could change its own VPCs' configuration.

| Priority | Importance | NSM policy | Scopes | Business need | NSM rules |
|---|---|---|---|---|---|
| 200 to 9499 | Use case | **Account or application internet firewall** | **Account or VPCs**: the account or the specific VPCs that need their own configuration | One account or application needs different rule groups, a different policy mode, or different subnet connectivity than the organization default. | The organization baseline NSM template, plus the application's own NSM traffic inspection rules and NSM firewall configuration rules (policy mode, default action, logging), and its subnet connectivity overrides. |
| 10,000 | Recommended | **Organization internet firewall** | **All VPCs**: the organization root, or the OUs that hold VPCs with internet gateways | Every VPC with an internet gateway needs the same baseline internet inspection, logging, and connectivity. | The organization baseline NSM template (which starts from `AWSManagedTemplateIGWFirewallBaseline`, plus the rule groups you add), NSM firewall configuration rules for policy mode and logging, and the **Flexible** default connectivity type. |

**Organization internet firewall**

* **Contains:** an NSM template with your baseline: the AWS managed baseline template `AWSManagedTemplateIGWFirewallBaseline` and the additional rule groups your organization requires. AWS defines the managed template and updates its contents, and it isn't a complete policy on its own. The [NSM documentation](https://docs.aws.amazon.com/network-security-manager/latest/devguide/managing-internet-gateway-firewall.html) says to enable additional rules beyond it.
* **Why it's its own NSM policy:** it is the default for every VPC that no more specific NSM policy covers.
* **Scope:** every VPC in the organization (the organization root) or the OUs you want covered.
* **Most common owner:** the central security team.

**Account or application internet firewall**

* **Contains:** the organization baseline NSM template, plus what this account or application needs.
* **Why it's its own NSM policy:** it replaces the organization NSM policy for the VPCs in its scope, so it needs its own priority and scope.
* **Scope:** the account or VPCs that need their own configuration.
* **Most common owner:** the application team, with the central team owning the baseline NSM template.

## Subnet connectivity types

Each NSM policy sets one default connectivity type for all subnets in scope. You can override it for specific subnets by tag or by ARN. When a subnet matches more than one override, the first override in the list applies.

| Connectivity type | What it does |
|---|---|
| Flexible (recommended) | Decided for each resource by its IP address and routing. A resource with a public IP address gets bidirectional connectivity only when its subnet routes to the internet gateway. A resource without a public IP address gets outbound-only connectivity through built-in NAT. |
| Bidirectional | Resources with a public IP address can reach filtered internet destinations and accept filtered connections from the internet. Resources without a public IP address can't reach the internet. |
| Outbound-only | Unsolicited inbound traffic from the internet is dropped. Outbound IPv4 traffic is translated with built-in NAT after inspection. |
| Excluded | No inspection. Traffic from and to the subnet bypasses the firewall. |

Subnets in Availability Zones where the mode isn't supported get a connectivity type that NSM assigns on its own, with no inspection.

!!! tip "Best practice"
    Use flexible as the default connectivity type, and use overrides only where you need them. Before you set a subnet to excluded, remember that excluded applies in both directions: outbound traffic from that subnet also bypasses the firewall. If you exclude an Application Load Balancer subnet because AWS WAF on CloudFront already inspects its web traffic, any other outbound traffic from that subnet is no longer inspected.

By default, automated internet firewall mode inspects every subnet in the VPC. For the full behavior, see [How automated internet firewall works](https://docs.aws.amazon.com/network-firewall/latest/developerguide/internet-gateway-firewall-how-it-works.html).

## Roll out in monitor mode

!!! tip "Best practice"
    Start in monitor mode, especially in VPCs with existing workloads. Monitor mode is the console default. Turn on alert logs and flow logs, review what enforcement would block, and then change the policy mode NSM firewall configuration rule to enforce.

NSM remediation is always on for automated internet firewall NSM policies; you can't turn it off.

## Plan the move from existing internet egress

Nothing has to change on day one. Two points to plan for:

* **Source IP addresses.** With the flexible type, the firewall filters traffic from a resource that already has a public IP address, or that comes from a NAT gateway, but doesn't translate it. Existing egress addresses don't change on day one. When you later remove NAT gateways from the path, traffic leaves with built-in NAT addresses, which are separate for each VPC. To control them, use an Amazon VPC IP Address Manager (IPAM) policy with the `igw-firewall` resource type. Prefer a single contiguous CIDR block, so destinations can allow list it easily. Update partner allow lists before the source address changes.
* **Existing inspection.** Remove internet inspection endpoints that you no longer need only after you validate equivalent rule coverage in the new firewall. See [Using automated internet firewall with existing architectures](https://docs.aws.amazon.com/network-firewall/latest/developerguide/internet-gateway-firewall-existing-architectures.html).

Traffic to VPC gateway endpoints never crosses the internet gateway, so the firewall doesn't inspect it.

## Limits and pricing

* An NSM policy for this mode holds up to 100 items, up to 2 of them NSM templates, each with up to 50 NSM rules. NSM quotas are fixed. See [NSM quotas](https://docs.aws.amazon.com/network-security-manager/latest/devguide/quotas.html) and [automated internet firewall quotas](https://docs.aws.amazon.com/network-firewall/latest/developerguide/internet-gateway-firewall-quotas.html).
* Hourly charges apply for each VPC in each Availability Zone where the firewall is enabled, plus a per-GB charge for inspected traffic. Empty VPCs and empty Availability Zones aren't charged. See [Network Firewall pricing](https://aws.amazon.com/network-firewall/pricing/).

## Additional references

* [AWS Network Firewall introduces automated internet firewall mode (preview)](https://aws.amazon.com/blogs/security/aws-network-firewall-introduces-automated-internet-firewall-mode-preview/) (AWS Security Blog)
* [What's New post](https://aws.amazon.com/about-aws/whats-new/2026/11/network-firewall-automated-internet/)
* [Automated internet firewall](https://docs.aws.amazon.com/network-firewall/latest/developerguide/internet-gateway-firewall.html) in the AWS Network Firewall Developer Guide
* [Managing automated internet firewall](https://docs.aws.amazon.com/network-security-manager/latest/devguide/managing-internet-gateway-firewall.html) in the NSM Developer Guide
