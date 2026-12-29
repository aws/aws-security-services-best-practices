# DNS Firewall Best Practices Guide

## Overview

Amazon Route 53 Resolver DNS Firewall is a managed firewall service that enables you to control and filter outbound DNS queries from your VPCs. It helps protect your workloads against DNS-based threats by allowing you to block DNS queries made to known malicious domains and exfiltration attempts using DNS protocols.


## What are the benefits of enabling Amazon Route 53 Resolver DNS Firewall?

Enabling Amazon Route 53 Resolver DNS Firewall offers several key benefits:


* **Enhanced Security**: Protect your VPCs against DNS-based threats, including malware, phishing, and command-and-control attacks.
* **Reduced Operational Overhead**: Leverage AWS-managed domain lists that are automatically updated, reducing the burden on your security team.
* **Customizable Protection**: Create and manage custom domain lists to address specific security requirements or block known threats.
* **Advanced Threat Detection**: Utilize DNS Firewall Advanced rule groups to protect against sophisticated DNS attacks like tunneling and exfiltration.
* **Centralized Management**: When used with AWS Firewall Manager, easily deploy and manage DNS Firewall rules across multiple accounts and VPCs.
* **Cost Optimization**: By filtering malicious traffic at the DNS layer, reduce unnecessary data processing costs on downstream security controls like Network Firewall.
* **Seamless Integration**: Easily integrate with existing AWS services and your current security architecture.
* **Scalability**: Automatically scales to handle your DNS traffic without requiring additional infrastructure management.

By implementing Route 53 Resolver DNS Firewall, organizations can significantly enhance their security posture and protect their AWS resources from DNS-based threats.

## Best Practices

### Implement Layer of Defense with AWS-Managed Domain Lists

* Utilize AWS-managed domain lists as your first line of defense
* These lists are automatically updated by AWS Security

[Reference: AWS Managed Domain Lists Documentation](https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/resolver-dns-firewall-managed-domain-lists.html)


### Leverage DNS Firewall Advanced Rule Groups

* Implement DNS Firewall Advanced rule groups to protect against:
  * DNS tunneling
  * Domain Generation Algorithms

[Reference: DNS Firewall Advanced Features](https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/firewall-advanced.html)


### Centralize Management with AWS Firewall Manager

* Use AWS Firewall Manager to:
  * Deploy DNS Firewall rules consistently across your organization
  * Automatically protect new VPCs as they are created
  * Centrally manage rules across accounts

[Firewall Manager Documentation](https://docs.aws.amazon.com/waf/latest/developerguide/getting-started-fms-dns-firewall.html)


### Enable and Configure DNS Query Logging

* Enable DNS query logging for:
  * Security investigation and threat hunting
  * Traffic pattern analysis
  * Configure logging to Amazon CloudWatch Logs or S3
  * Set up appropriate log retention policies

[Reference: DNS Query Logging Configuration](https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/firewall-resolver-query-logs-configuring.html)


### Build Allow Lists from Observed Traffic

!!! note "New: November 17, 2026"
    DNS Firewall can generate domain allow lists from your VPCs' observed queries. See the [What's New post](https://aws.amazon.com/about-aws/whats-new/2026/11/route-53-dns-firewall-auto-allowlists/).

For workloads that should reach only known domains, run DNS Firewall as an allow list: allow the domains the workload needs, then block everything else. DNS Firewall Advanced customers no longer have to build the list from query logs by hand. DNS Firewall analyzes a look-back window of 1 hour to 7 days, builds the allow list from the domains it observed, and keeps flagging newly observed domains for you to review before they join the list.

* Pick a look-back window that covers the workload's full cycle, such as weekly batch jobs and patching, so the list doesn't miss domains that the workload uses rarely.
* Review the list before you block. Traffic in the look-back window can include domains you don't want, such as a compromised dependency calling out. The list records what happened, not what should happen.
* Order the rules so that threat blocks (AWS managed domain lists and DNS Firewall Advanced) come first, then the generated allow list, then a block-all rule last.
* Review flagged domains on a schedule. A new domain is either a legitimate change, such as a new SDK endpoint, or a sign of something to investigate.
* The feature is included with DNS Firewall Advanced at no additional cost. It isn't available in the AWS GovCloud (US) or China Regions.

[Reference: DNS Firewall Advanced](https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/firewall-advanced.html) and [Build the allow-list with an Automated Allowlist rule](https://aws.github.io/aws-networking-best-practices/security/outbound/#build-the-allow-list-with-an-automated-allowlist-rule) in the AWS Networking Best Practices guide


### Add Partner Threat Intelligence Where You Already Use It

!!! note "New: September 29, 2026"
    Palo Alto Networks Advanced DNS Security is generally available in DNS Firewall. See [Recent launches](#recent-launches).

DNS Firewall rule groups can include partner managed rules, so you can apply a partner's DNS threat intelligence to VPC traffic, and to hybrid traffic through Route 53 Resolver endpoints, without deploying a separate DNS security appliance.

* Use partner rules alongside the AWS managed domain lists, not in place of them. Each source sees different threats.
* With [Palo Alto Networks Advanced DNS Security](https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/firewall-partner-panw.html), you subscribe in the DNS Firewall console and can share licenses across your organization with AWS License Manager. Partner pricing is on the AWS Marketplace listing, in addition to DNS Firewall pricing.


### Turn DNS Firewall Activity into Metrics and Alarms

!!! note "New: October 1, 2026"
    DNS Firewall and Route 53 Global Resolver have an **Analytics** tab. See the [What's New post](https://aws.amazon.com/about-aws/whats-new/2026/10/route-53-dns-analytics-insights/).

Use the DNS Firewall **Analytics** tab to see query patterns, rule effectiveness, and anomalous activity, and create CloudWatch metric filters and alarms from your query logs, for example on blocked queries for each VPC. Alarm against a baseline rather than a fixed number. Standard CloudWatch pricing applies to the metrics you turn on.

[Reference: Turn DNS query logs and DNS Firewall activity into metrics and alarms](https://aws.github.io/aws-networking-best-practices/foundation/dns/#turn-dns-query-logs-and-dns-firewall-activity-into-metrics-and-alarms) in the AWS Networking Best Practices guide


### Roll Out New Block Rules with ALERT First

Add a new block rule with the ALERT action, review the matches in the query logs, and then change the action to BLOCK. This matters most for custom domain lists and generated allow lists, where one missing domain breaks an application.

[Reference: Roll out new blocking rules in a non-enforcing action first](https://aws.github.io/aws-networking-best-practices/security/outbound/#roll-out-new-blocking-rules-in-a-non-enforcing-action-first) in the AWS Networking Best Practices guide


### Block Malicious Traffic Closer to the Source

* Use DNS Firewall as early filtering mechanism
* Block malicious traffic at DNS layer before reaching Network Firewall
* Reduce unnecessary data processing costs
* Implement in conjunction with other security controls


### Use a DNS Firewall Rule Group for Network Firewall Route 53 Resolved IP Validation

!!! note "New: October 21, 2026"
    This section covers [Route 53 Resolved IP Validation](https://docs.aws.amazon.com/network-firewall/latest/developerguide/route53-resolved-ip-validation.html), which launched on October 21, 2026. See [Recent launches](../network-firewall/recent-launches/docs/index.md#route-53-resolved-ip-validation).

AWS Network Firewall [Route 53 Resolved IP Validation](https://docs.aws.amazon.com/network-firewall/latest/developerguide/route53-resolved-ip-validation.html) checks each new connection's destination IP address against the answers that Route 53 Resolver returned to your VPCs. Network Firewall uses a DNS Firewall rule group to decide whose answers count.

* An empty DNS Firewall rule group is enough to turn on the feature. A rule group with no rules that you use only for resolved IP validation doesn't incur DNS Firewall charges. Standard DNS Firewall pricing applies after you add rules to the rule group. See [Resolved IP validation with Network Firewall](https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/resolver-dns-firewall-resolved-ip-validation.html).
* Associate the rule group with every VPC whose traffic the firewall inspects, and only with those VPCs. Use a separate rule group for each firewall deployment, not an organization-wide rule group from AWS Firewall Manager, which would add every VPC it reaches to the pool. See [Use one DNS Firewall rule group for each firewall deployment](../network-firewall/deployment-architecture/docs/index.md#use-one-dns-firewall-rule-group-for-each-firewall-deployment).
* Share the rule group with [AWS Resource Access Manager (AWS RAM)](https://docs.aws.amazon.com/ram/latest/userguide/what-is.html) when the firewall is in a different account from the VPCs.
* Keep DNS on Route 53 Resolver. Network Firewall can validate only answers that Route 53 Resolver returned, so block outbound DNS to external resolvers on ports 53 and 853 (DNS over TLS), and block known DNS over HTTPS endpoints with your own rules. See [Keep DNS on Route 53 Resolver](../network-firewall/prerequisites/docs/index.md#keep-dns-on-route-53-resolver).
* On a Network Firewall [NAT/Proxy firewall](../network-firewall/deployment-architecture/docs/index.md#natproxy-firewall), the proxy resolves destinations through Route 53 Resolver in the VPC of its NAT gateway. Add `169.254.169.253` to the firewall's **Bypass destination validation IP ranges** so the proxy's DNS queries aren't blocked. See [Troubleshooting a NAT/Proxy firewall](https://docs.aws.amazon.com/network-firewall/latest/developerguide/troubleshooting-nfw-proxy.html).
* Keep your DNS Firewall rules. The empty rule group turns on IP validation, but it doesn't block anything at the DNS layer. AWS managed domain lists and DNS Firewall Advanced rules still block malicious domains, DNS tunneling, and domain generation algorithms before a connection starts.

[Reference: Route 53 Resolved IP Validation in the AWS Network Firewall Best Practices Guide](../network-firewall/firewall-policy-configuration/docs/index.md#route-53-resolved-ip-validation) and [Resolved IP validation in AWS Network Firewall](https://docs.aws.amazon.com/network-firewall/latest/developerguide/route53-resolved-ip-validation.html)

## Implementation Guidance

### Initial Setup

1. Create a DNS Firewall rule group
2. Associate AWS-managed domain lists and DNS Firewall Advanced rules
3. Configure custom domain lists if needed
4. Create any custom rules with appropriate actions (ALLOW, ALERT, BLOCK)
5. Associate the rule group with VPCs

[Reference: Getting Started Guide](https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/resolver-dns-firewall-getting-started.html)


## Monitoring and Maintenance

* Regular review of DNS query logs
* Review and adjust rule configurations
* Validate rule effectiveness



## Recommended Rule Group Configuration

* Refer to this link for a recommended DNS Firewall rule group configuration: [Recommended Rule Group Configuration](https://github.com/aws-samples/amazon-route-53-resolver-dns-firewall-automation-examples/blob/main/sample-rule-group/template.yaml) 

## Additional Resources

* [AWS Advanced Network Security: Network Firewall & DNS Firewall](https://catalog.workshops.aws/network-security/en-US)
* [DNS Firewall Overview](https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/resolver-dns-firewall-overview.html)
* [Automated Allow List Generator Solution](https://github.com/aws-samples/amazon-route-53-resolver-dns-firewall-automation-examples/tree/main/AllowListGenerator) (sample code; DNS Firewall Advanced customers can now [generate allow lists natively](#build-allow-lists-from-observed-traffic))
* [AWS Security Blog - Protect Against Advanced DNS Threats](https://aws.amazon.com/blogs/security/protect-against-advanced-dns-threats-with-amazon-route-53-resolver-dns-firewall/)
* [Domain Lists Management Documentation](https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/resolver-dns-firewall-managed-domain-lists.html)

## Recent launches

| Launch | Launched | Status | Guide section |
|---|---|---|---|
| Automated allow list generation (DNS Firewall Advanced) | November 17, 2026 | Generally available | [Build Allow Lists from Observed Traffic](#build-allow-lists-from-observed-traffic) |
| Network Firewall Route 53 Resolved IP Validation | October 21, 2026 | Generally available | [Use a DNS Firewall Rule Group for Network Firewall Route 53 Resolved IP Validation](#use-a-dns-firewall-rule-group-for-network-firewall-route-53-resolved-ip-validation) |
| DNS analytics and insights | October 1, 2026 | Generally available | [Turn DNS Firewall Activity into Metrics and Alarms](#turn-dns-firewall-activity-into-metrics-and-alarms) |
| Palo Alto Networks Advanced DNS Security | September 29, 2026 | Generally available | [Add Partner Threat Intelligence](#add-partner-threat-intelligence-where-you-already-use-it) |

For Network Firewall launches, see [Recent launches](../network-firewall/recent-launches/docs/index.md) in the AWS Network Firewall guide.
