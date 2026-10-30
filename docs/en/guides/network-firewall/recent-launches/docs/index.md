# Recent launches

This page lists AWS Network Firewall launches since this guide was published, and the sections of the guide that each launch changed. Sections that a launch added carry a "New" note with the launch date.

| Launch | Launched | Guide status | Guide update |
|---|---|---|---|
| [Route 53 Resolved IP Validation](#route-53-resolved-ip-validation) | October 21, 2026 | Updated October 30, 2026 | [Pull request](https://github.com/aws/aws-security-services-best-practices/pulls?q=is%3Apr+%22Route+53+Resolved+IP+Validation+launch+updates%22) |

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
