# Recent launches

This page lists AWS Network Firewall launches since this guide was published, and the sections of the guide that each launch changed. Sections that a launch added carry a "New" note with the launch date.

| Launch | Launched | Guide status | Guide update |
|---|---|---|---|
| [Automated internet firewall mode](#automated-internet-firewall-mode-preview) (**preview**) | November 20, 2026 (preview) | Updated December 2026 | [Deployment architecture](../../deployment-architecture/docs/index.md#automated-internet-firewall-mode-preview), [NSM guide](../../../network-security-manager/firewall-types/network-firewall/automated-internet-firewall/docs/index.md) |
| [Transit gateway flow log fields for firewall context and 1:1 NAT](#transit-gateway-flow-log-fields-for-firewall-context-and-11-nat) (Amazon VPC) | December 15, 2026 | Updated December 2026 | [Customer managed rules](../../customer-managed-rules/docs/index.md#context-aware-rules), [Logging and monitoring](../../logging-and-monitoring/docs/index.md#flow-logs) |
| [Active Threat Defense: agentic offensive frameworks](#active-threat-defense-agentic-offensive-frameworks) | December 14, 2026 | Updated December 2026 | [AWS Managed Rules](../../aws-managed-rules/docs/index.md#what-atd-protects-against) |
| [Container association filter groups](#container-association-filter-groups) (OR and NOT logic) | December 14, 2026 | Updated December 2026 | [Customer managed rules](../../customer-managed-rules/docs/index.md#container-associations) |
| [NAT/Proxy firewall](#natproxy-firewall) (Network Firewall proxy with native NAT gateway integration) | November 19, 2026 | Updated December 2026 | [Deployment architecture](../../deployment-architecture/docs/index.md#natproxy-firewall), [Cost considerations](../../cost-considerations/docs/index.md#natproxy-firewall) |
| [Next Generation firewall policy](#next-generation-firewall-policy) | November 10, 2026 | Updated December 2026 | [Firewall policy configuration](../../firewall-policy-configuration/docs/index.md#next-generation-policies) |
| [Context-aware rules](#context-aware-rules) | November 16, 2026 | Updated December 2026 | [Customer managed rules](../../customer-managed-rules/docs/index.md#context-aware-rules), [Deployment architecture](../../deployment-architecture/docs/index.md#centralizing-with-transit-gateway-native-attachment) |
| [Container association wildcard filters](#container-association-wildcard-filters) | October 8, 2026 | Updated December 2026 | [Customer managed rules](../../customer-managed-rules/docs/index.md#container-associations) |
| [Route 53 Resolved IP Validation](#route-53-resolved-ip-validation) | October 21, 2026 | Updated October 30, 2026 | [Pull request](https://github.com/aws/aws-security-services-best-practices/pulls?q=is%3Apr+%22Route+53+Resolved+IP+Validation+launch+updates%22) |

## Automated internet firewall mode (preview)

Automated internet firewall mode, in public preview, runs Network Firewall at a VPC's internet gateway with built-in NAT and no route changes, deployed and managed only through Network Security Manager. It uses Next Generation policies. This guide covers it as a preview and will be rechecked at general availability.

**Links:**

* [What's New post](https://aws.amazon.com/about-aws/whats-new/2026/11/network-firewall-automated-internet/) (preview)
* [AWS Network Firewall introduces automated internet firewall mode (preview)](https://aws.amazon.com/blogs/security/aws-network-firewall-introduces-automated-internet-firewall-mode-preview/) (launch blog)
* [Automated internet firewall](https://docs.aws.amazon.com/network-firewall/latest/developerguide/internet-gateway-firewall.html) in the AWS Network Firewall Developer Guide

**How this changed the guide:**

* **Deployment architecture:** when to use the mode, what it doesn't replace, and the preview limitations. See [Automated internet firewall mode (preview)](../../deployment-architecture/docs/index.md#automated-internet-firewall-mode-preview).
* **Network Security Manager guide:** a new page with the NSM design. See [Automated internet firewall mode](../../../network-security-manager/firewall-types/network-firewall/automated-internet-firewall/docs/index.md).

## Transit gateway flow log fields for firewall context and 1:1 NAT

Transit gateway flow logs have four new fields. `src-ctx-data` records the encoded resource context that the transit gateway sends to a firewall on a network function attachment, which is what [context-aware rules](https://docs.aws.amazon.com/network-firewall/latest/developerguide/context-aware-rules.html) match on. `src-nat-addr` and `dst-nat-addr` show addresses after transit gateway 1:1 NAT, and `packets-lost-no-policy` counts packets that no policy-based routing rule matched.

**Links:**

* [What's New post](https://aws.amazon.com/about-aws/whats-new/2026/12/vpc-flow-logs-tgw-nat-routing-firewall/) (December 15, 2026)
* [Transit Gateway Flow Log records](https://docs.aws.amazon.com/vpc/latest/tgw/tgw-flow-logs.html#flow-logs-fields) in the AWS Transit Gateway Guide

**How this changed the guide:**

* **Customer managed rules:** a troubleshooting step that compares what the transit gateway sent with what the firewall logged. See [Context-aware rules](../../customer-managed-rules/docs/index.md#context-aware-rules).
* **Logging and monitoring:** pair Network Firewall flow logs with transit gateway flow logs on context-aware and 1:1 NAT networks. See [Flow logs](../../logging-and-monitoring/docs/index.md#flow-logs).

## Active Threat Defense: agentic offensive frameworks

The [Active Threat Defense](https://docs.aws.amazon.com/network-firewall/latest/developerguide/aws-managed-rule-groups-atd.html) managed rule group now includes indicators of compromise for agentic offensive frameworks, which threat actors use to automate reconnaissance, vulnerability discovery, and attacks. AWS updates the rule group for you, in all Regions where Network Firewall is available, including the AWS GovCloud (US) and China Regions.

**Links:**

* [What's New post](https://aws.amazon.com/about-aws/whats-new/2026/12/aws-network-firewall-agentic-offensive-frameworks/) (December 14, 2026)

**How this changed the guide:**

* **AWS Managed Rules:** the ATD section notes the new indicators and why they strengthen the case for ATD in drop mode on every policy. See [What ATD protects against](../../aws-managed-rules/docs/index.md#what-atd-protects-against).

## Container association filter groups

Container association attribute filters now support OR and NOT logic through attribute filter groups. A container matches when it matches every filter in at least one group, and a negated filter excludes matching containers. Filter groups work with wildcard values.

**Links:**

* [What's New post](https://aws.amazon.com/about-aws/whats-new/2026/12/network-firewall-logical-operators/) (December 14, 2026)
* [Attribute filter groups](https://docs.aws.amazon.com/network-firewall/latest/developerguide/container-associations.html#container-associations-filter-groups) in the AWS Network Firewall Developer Guide

**How this changed the guide:**

* **Customer managed rules:** when to use filter groups, and how containers without the attribute key behave under a negated filter. See [Container associations](../../customer-managed-rules/docs/index.md#container-associations).

## NAT/Proxy firewall

Network Firewall proxy is generally available, with native NAT gateway integration. You create a firewall as a NAT/Proxy firewall, and it works as an explicit proxy for HTTP and HTTPS and as a transparent firewall with network address translation, both governed by one firewall policy. The firewall creates its own NAT gateway in each Availability Zone it runs in, and other VPCs reach it through VPC endpoint associations. The capability is fixed when you create the firewall.

**Links:**

* [What's New post](https://aws.amazon.com/about-aws/whats-new/2026/11/network-firewall-proxy-nat-gateway/)
* [AWS Network Firewall proxy and native NAT gateway integration](https://aws.amazon.com/blogs/networking-and-content-delivery/aws-network-firewall-proxy-and-native-nat-gateway-integration/) (launch blog)
* [NAT/Proxy firewalls](https://docs.aws.amazon.com/network-firewall/latest/developerguide/nfw-proxy.html) in the AWS Network Firewall Developer Guide

**How this changed the guide:**

* **Deployment architecture:** the preview section is replaced with GA guidance: routed or NAT/Proxy at creation, settings that are fixed at creation, Availability Zone coverage for clients, domain rules for both the DNS lookup and the tunnel, and what changes when the source address is translated. See [NAT/Proxy firewall](../../deployment-architecture/docs/index.md#natproxy-firewall).
* **SNI spoofing:** TLS inspection is the strongest protection; for traffic you don't decrypt, Route 53 Resolved IP Validation with resolved-domain rules is the mitigation, including inside proxy tunnels. See [SNI manipulation](../../customer-managed-rules/docs/index.md#sni-manipulation).
* **Route 53 Resolved IP Validation:** add the proxy's DNS address to the bypass ranges. See [Use it with other Network Firewall features](../../firewall-policy-configuration/docs/index.md#use-it-with-other-network-firewall-features).
* **TLS inspection:** corrected the VPC endpoint association limit (only associations from other accounts are blocked) and added domain-scoped decryption on NAT/Proxy firewalls. See [Key considerations](../../tls-inspection/docs/index.md#key-considerations).
* **Cost considerations:** pricing for the NAT/Proxy firewall and its NAT gateways. See [NAT/Proxy firewall](../../cost-considerations/docs/index.md#natproxy-firewall).
* **Network Security Fundamentals:** the egress patterns and service table no longer describe the proxy as a preview. See [Egress patterns](../../../firewall-overview/egress-patterns/docs/index.md).

## Next Generation firewall policy

Network Firewall now offers a second kind of firewall policy. A [Next Generation policy](https://docs.aws.amazon.com/network-firewall/latest/developerguide/firewall-policies-v2.html) filters traffic with two engines: a firewall engine for access control that drops traffic by default, and an IPS engine for threat detection that passes traffic by default. Firewall and IPS rules each have their own capacity, embedded rule groups draw capacity on demand, and the policy doesn't use stateless rule groups. AWS recommends a Next Generation policy for new firewalls. Classic Network Firewall policies remain fully supported, and existing policies keep working without changes.

**Links:**

* [What's New post](https://aws.amazon.com/about-aws/whats-new/2026/11/network-firewall-launches-ngfw-policy/)
* [Introducing AWS Network Firewall Next Generation policy](https://aws.amazon.com/blogs/security/introducing-aws-network-firewall-next-generation-policy/) (launch blog)
* [AWS Network Firewall firewall policy versions](https://docs.aws.amazon.com/network-firewall/latest/developerguide/firewall-policy-versions.html) in the AWS Network Firewall Developer Guide
* [Next Generation policies in AWS Network Firewall](https://docs.aws.amazon.com/network-firewall/latest/developerguide/firewall-policies-v2.html) in the AWS Network Firewall Developer Guide

**How this changed the guide:**

* **Firewall policy configuration:** new section on choosing a Next Generation policy, how the Classic guidance maps to the two engines, rolling out in monitor mode, moving a firewall from Classic, and rule capacity. Strict rule ordering guidance is now scoped to Classic policies. See [Next Generation policies](../../firewall-policy-configuration/docs/index.md#next-generation-policies).
* **Route 53 Resolved IP Validation:** the setting applies its action in monitor mode, so keep it at Alert while you validate. See [Use it with other Network Firewall features](../../firewall-policy-configuration/docs/index.md#use-it-with-other-network-firewall-features).
* **Logging and monitoring:** the `engine` log field and the `FirewallDefaultActionApplied` metric. See [Key CloudWatch metrics to monitor](../../logging-and-monitoring/docs/index.md#key-cloudwatch-metrics-to-monitor).
* **Quick reference and Additional references:** a new row and the launch blog.

## Context-aware rules

[Context-aware rules](https://docs.aws.amazon.com/network-firewall/latest/developerguide/context-aware-rules.html), launched on November 16, 2026, match traffic by the AWS resources that send and receive it: a VPC, subnet, Amazon VPC security group, or transit gateway attachment. A rule references these resources by ID, so it applies to every resource inside those boundaries, including resources created after you write the rule. Context-aware rules work in both Next Generation and Classic policies. They're supported only on transit gateway-attached firewalls and need a context store associated with the transit gateway. Matching on the destination requires TCP-based rules, and flow logs record each flow's context even when no rule matches.

**Links:**

* [What's New post](https://aws.amazon.com/about-aws/whats-new/2026/11/network-firewall-context-aware-rules/)
* [Introducing context-aware rules for AWS Network Firewall](https://aws.amazon.com/blogs/security/introducing-context-aware-rules-for-aws-network-firewall/) (launch blog)
* [Context-aware rules in AWS Network Firewall](https://docs.aws.amazon.com/network-firewall/latest/developerguide/context-aware-rules.html) in the AWS Network Firewall Developer Guide
* [Getting started with context-aware rules](https://docs.aws.amazon.com/network-firewall/latest/developerguide/context-aware-rules-getting-started.html)
* [Writing context-aware rules](https://docs.aws.amazon.com/network-firewall/latest/developerguide/context-aware-rules-writing.html)

**How this changed the guide:**

* **Customer managed rules:** new section on where context-aware rules work, using context in allow rules under a default drop, destination context and the handshake, security group limits, the context store sync state, and infrastructure as code. See [Context-aware rules](../../customer-managed-rules/docs/index.md#context-aware-rules).
* **Deployment architecture:** [Centralizing with Transit Gateway native attachment](../../deployment-architecture/docs/index.md#centralizing-with-transit-gateway-native-attachment) notes that context-aware rules need this deployment model.

## Container association wildcard filters

[Container associations](https://docs.aws.amazon.com/network-firewall/latest/developerguide/container-associations.html) (launched June 30, 2026, before this guide was published) keep the IP addresses of running Amazon ECS tasks and Amazon EKS pods as a dynamic IP set that your rules reference. Since October 8, 2026, attribute filter values can contain wildcards, such as `payments-*`, so one association can cover related workloads.

**Links:**

* [What's New post: wildcard filters](https://aws.amazon.com/about-aws/whats-new/2026/10/aws-network-firewall-container-attributes-wildcard/) (October 8, 2026)
* [What's New post: container associations](https://aws.amazon.com/about-aws/whats-new/2026/06/aws-network-firewall-container-attributes-referencing/) (June 30, 2026)
* [Secure Amazon container workloads using container attribute-based rules in AWS Network Firewall](https://aws.amazon.com/blogs/security/secure-amazon-container-workloads-using-container-attribute-based-rules-in-aws-network-firewall/) (launch blog)

**How this changed the guide:**

* **Customer managed rules:** new section on when to use container associations, the requirements that make a rule silently not match, Next Generation support, and wildcard filters. The IP set reference section now also says a rule group cannot mix the two types. See [Container associations](../../customer-managed-rules/docs/index.md#container-associations).
* **Introduction:** the Key capabilities row links to the new section.

## Route 53 Resolved IP Validation

Network Firewall can now check each connection's destination IP address against the answers that Amazon Route 53 Resolver returned to your VPCs. That lets you write domain rules for traffic that carries no host name, such as SFTP, SSH, and database connections, and block SNI spoofing on TLS allow lists without TLS inspection.

**Links:**

* [What's New post](https://aws.amazon.com/about-aws/whats-new/2026/10/network-firewall-route-53-ip-validation/)
* [Introducing Route 53 Resolved IP Validation for AWS Network Firewall](https://aws.amazon.com/blogs/security/introducing-route-53-resolved-ip-validation-for-aws-network-firewall/) (launch blog)
* [Resolved IP validation in AWS Network Firewall](https://docs.aws.amazon.com/network-firewall/latest/developerguide/route53-resolved-ip-validation.html) in the AWS Network Firewall Developer Guide
* [Resolved IP validation with Network Firewall](https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/resolver-dns-firewall-resolved-ip-validation.html) in the Amazon Route 53 Developer Guide

**How this changed the guide:**

* **SNI spoofing:** Route 53 Resolved IP Validation now blocks SNI spoofing on TLS allow lists without decryption. TLS inspection covers content inspection, URL path filtering, and traffic that does not use Route 53 Resolver. See [SNI manipulation](../../customer-managed-rules/docs/index.md#sni-manipulation) and [TLS inspection](../../tls-inspection/docs/index.md).
* **Domain filtering:** new subsection on when to use resolved-domain rules, the keyword rules, and how port scope affects allow rules. See [Domain filtering with Route 53 Resolved IP Validation](../../customer-managed-rules/docs/index.md#domain-filtering-with-route-53-resolved-ip-validation).
* **Firewall policy:** new section on the alert-first rollout, **Source IP ranges** in centralized deployments, adding resolved-domain rules during rollout, and infrastructure as code gotchas. See [Route 53 Resolved IP Validation](../../firewall-policy-configuration/docs/index.md#route-53-resolved-ip-validation).
* **Sample rules:** new allow rules for SFTP and SSH, databases, resolved-domain deny lists, and TLS allow rules that require the resolved domain, plus commented examples in the complete template. See [Allow by resolved domain](../../sample-suricata-rules/docs/index.md#allow-by-resolved-domain).
* **Logging and monitoring:** log fields, metrics, alarms, and a CloudWatch Logs Insights query for destinations that would fail enforcement. See [Route 53 Resolved IP Validation signals](../../logging-and-monitoring/docs/index.md#route-53-resolved-ip-validation-signals).
* **Deployment architecture:** which deployment models support the feature and why (Availability Zone alignment), one DNS Firewall rule group for each firewall deployment, AWS RAM sharing, and Availability Zone support. See [Route 53 Resolved IP Validation and deployment models](../../deployment-architecture/docs/index.md#route-53-resolved-ip-validation-and-deployment-models).
* **Prerequisites and DNS Firewall:** keep DNS on Route 53 Resolver, and use a DNS Firewall rule group for the feature. See [Keep DNS on Route 53 Resolver](../../prerequisites/docs/index.md#keep-dns-on-route-53-resolver) and the [DNS Firewall guide](../../../dns-firewall/index.md#use-a-dns-firewall-rule-group-for-network-firewall-route-53-resolved-ip-validation).
* **Cost considerations:** pricing for the feature and its DNS Firewall rule group. See [Route 53 Resolved IP Validation](../../cost-considerations/docs/index.md#route-53-resolved-ip-validation).
* **Quick reference and Additional references:** new rows and documentation links. See [Quick reference](../../quick-reference/docs/index.md) and [Additional references](../../additional-references/docs/index.md#aws-documentation).

**Guide status:** Updated October 30, 2026. See the [pull request](https://github.com/aws/aws-security-services-best-practices/pulls?q=is%3Apr+%22Route+53+Resolved+IP+Validation+launch+updates%22) for every change.
