# Customer managed rules

!!! info "Prerequisites"
    This section assumes familiarity with [Prerequisites and fundamentals](../../prerequisites/docs/index.md) and [Firewall policy configuration](../../firewall-policy-configuration/docs/index.md). Review those topics first if you are new to AWS Network Firewall.

Customer managed stateful rules are the core of AWS Network Firewall's inspection capability, using the Suricata engine for connection-aware deep packet inspection at layers 3-7 with support for TLS SNI matching, HTTP header inspection, protocol detection, URL category matching, JA3/JA4 fingerprinting, and GeoIP filtering.

Read this page before jumping to [Sample Suricata rules](../../sample-suricata-rules/docs/index.md). The concepts here (especially the `flow:` keyword, Suricata rule types, and rule group organization) are essential context for understanding why the sample rules are written the way they are.

## Do not use stateless rules

!!! tip "Best practice"
    Set the stateless engine's default actions to "Forward to stateful rule groups" and do not configure any stateless rules. Perform all filtering in the stateful engine.

The stateless rule engine inspects each packet in isolation without regard to connection state or traffic direction. It is somewhat similar to a VPC network ACL in that both are stateless packet filters, though the stateless engine scales to far more rules, exposes packet-level options like TCP flags, and is more flexible in how you express sources and destinations. What it shares with a network ACL is the part that matters here: no connection context. It is also significantly more expensive than a network ACL, because Network Firewall charges per GB of traffic processed. The stateless engine cannot log traffic, which makes troubleshooting difficult when rules are misconfigured.

!!! danger "Common misconfiguration"
    Creating a broad stateless pass rule (such as pass on all TCP traffic) without realizing the stateless engine is optional. Because the stateless engine evaluates before the stateful engine, this pass rule allows all matching traffic through before the stateful engine ever sees it. The stateful rules then never fire, and because the stateless engine does not log, there is no indication of why. This creates a difficult troubleshooting situation that is entirely avoidable by not using stateless rules.

The stateful engine provides everything the stateless engine does plus return traffic handling, deep packet inspection, logging, and the reject action. While some customers do have legitimate use cases for the stateless engine, these are rare. For the vast majority of deployments, all filtering should happen in the stateful engine.

## Use custom Suricata rules

Network Firewall supports three [stateful rule formats](https://docs.aws.amazon.com/network-firewall/latest/developerguide/rule-groups-creating-editing.html), but all three are converted to Suricata rules under the hood:

1. **[Custom Suricata rules](https://docs.aws.amazon.com/network-firewall/latest/developerguide/suricata-examples.html)** (recommended) - You write the raw Suricata rule syntax directly
2. **Domain list rules** - A UI abstraction that generates Suricata domain filtering rules
3. **Standard stateful rule builder** - A UI abstraction that generates Suricata rules from form inputs

The domain list rules and standard stateful rule builder are just interfaces that produce Suricata rules. They limit you to whatever the UI experience supports. By using the custom Suricata rulestring option, you get access to the full range of Suricata capabilities that the console UI may not yet expose, and you are able to easily import and export rules in text format in case you ever need to adjust the rule group capacity.

!!! tip "Best practice"
    Write custom Suricata rules directly. This gives you full control over rule behavior, custom log messages, custom Signature IDs (SIDs) for log analysis, and the ability to easily copy, paste, back up, and move rules between rule groups.

Suricata rule syntax can seem intimidating at first if you have never worked with it. With the resources available (the [Sample Suricata rules](../../sample-suricata-rules/docs/index.md) page in this guide, the [Suricata Rule Generator](https://github.com/aws-samples/sample-suricata-generator) tool, and the [official AWS documentation examples](https://docs.aws.amazon.com/network-firewall/latest/developerguide/suricata-examples.html)), it is more approachable than it initially appears. Customers who invest time in learning the syntax early consistently report that reading raw Suricata rules becomes more intuitive than navigating console-built rules over time. See [Writing rules with Suricata Rule Generator](#writing-rules-with-suricata-rule-generator) below for an open-source tool that automates many of the best practices on this page, including the ability to automatically convert UI-generated rules into Suricata rules.

A significant operational advantage of custom Suricata rules is portability. Since they are plain text, you can copy them into version control, move them between rule groups, and include them in infrastructure-as-code templates. Most customers store their Suricata rules in a git repository and manage all rule and policy changes through version-controlled pull requests. This provides an audit trail of who changed what rule and when, the ability to roll back to a known-good configuration, and peer review of firewall policy changes before they are deployed. Rules built through the standard stateful rule builder are stored as structured objects. When managing rules through IaC (CloudFormation, Terraform, CDK), the plain text Suricata format integrates naturally into your templates. If you create rules manually in the console, the standard stateful rule builder's structured format makes it painful to migrate rules between rule groups or export them for backup. It is surprisingly more intuitive to read the raw Suricata rules after you get some familiarity with it, rather than trying to parse a console-built rule in the UI or in IaC output.

## Always use the flow: keyword on all TCP or IP protocol rules

!!! tip "Best practice"
    Add `flow:` to every stateful rule where the protocol field in the rule (field 2) is either `tcp` or `ip`. This single keyword prevents the most common class of rule conflicts in Network Firewall deployments. Most often customers find that `flow:to_server;` is the most appropriate, but `flow:established;` or `flow:to_server, established;` are good options to consider too.

### Why the flow: keyword matters

When Suricata parses a rule, it assigns it an [internal rule type](https://docs.suricata.io/en/latest/rules/rule-types.html) based on the protocol field and keywords present. The type determines whether the action applies to a single packet or to the entire flow.

A rule with `tcp`, `udp`, or `ip` in the protocol field and no `flow:` keyword is classified as **SIG_TYPE_IPONLY**. Suricata evaluates it on the first packet of a flow (for example, the TCP SYN), locks in the action for the entire connection, and stops inspecting it. All subsequent packets — including application-layer data — are handled by the firewall's state table without being evaluated against any other rules. This is the source of most rule ordering problems in Network Firewall.

Adding `flow:` converts the rule to **SIG_TYPE_PKT**, which is evaluated per-packet. The flow continues to be inspected, application-layer rules can still fire in priority order, and you have explicit control over directionality.

### Which rules need a flow: keyword

Add `flow:` to any rule whose protocol field is `tcp`, `udp`, or `ip` and that matches only on addresses and ports. Without it, Suricata classifies the rule as SIG_TYPE_IPONLY and locks in the action on the first packet before any application-layer data is present.

```
# Correct: flow:to_server makes this SIG_TYPE_PKT
pass tcp $HOME_NET any -> any 80 (flow:to_server; sid:22222;)
```

Rules with an application-layer protocol field (`tls`, `http`, `ssh`, `dns`, etc.) or an application-layer buffer keyword (`tls.sni`, `http.host`) do not need `flow:` — they cannot match until app-layer data is available, so they never trigger on the initial SYN. Adding `flow:to_server` to them is harmless and common for consistency.

!!! danger "Common misconfiguration"
    When customers report that their firewall is "processing rules out of order" or that higher-priority rules are being skipped, the cause is almost always a rule without `flow:` that is matching on the SYN packet and passing the entire flow before application-layer rules can inspect it. Adding `flow:to_server;` to the rule fixes this in every case we have seen.

### Example: application-layer rules never fire

Without `flow:to_server`, a TCP pass rule matches on the SYN packet and passes the entire flow. Application-layer rules higher in the ruleset never see the traffic:

```
# BAD - DO NOT USE
# Rule 1: intends to block HTTP traffic to baddomain.com
reject http $HOME_NET any -> any 80 (http.host; content:"baddomain.com"; sid:1;)

# Rule 2: allows all TCP port 80 (SIG_TYPE_IPONLY rule - matches on SYN, stops inspecting)
pass tcp $HOME_NET any -> any 80 (sid:2;)
```

In this example, Rule 2 matches the first TCP SYN packet (before any HTTP data exists) and passes the entire flow. Rule 1 never evaluates because the flow is already in the state table as allowed. The customer sees that strict rule ordering "isn't working" because a lower-priority rule is taking precedence.

**The fix:**

```
# GOOD
# Rule 1: blocks HTTP traffic to baddomain.com (unchanged - no flow: needed)
reject http $HOME_NET any -> any 80 (http.host; content:"baddomain.com"; sid:1;)

# Rule 2: allows TCP port 80 (SIG_TYPE_PKT rule - continues inspecting)
pass tcp $HOME_NET any -> any 80 (flow:to_server; sid:2;)
```

Only Rule 2 changes. With `flow:to_server`, Rule 2 becomes a SIG_TYPE_PKT rule. Suricata continues to inspect the flow, and when the HTTP request arrives with "baddomain.com" in the host header, Rule 1 fires and blocks it.

See [Troubleshooting rules in Network Firewall](https://docs.aws.amazon.com/network-firewall/latest/developerguide/troubleshooting-rules.html) for more information.

### Pass rules end inspection for the rest of the stream

Adding `flow:` fixes rule ordering, but it does not change a more fundamental property of the `pass` action: once a `pass` rule matches, Suricata stops inspecting the rest of that TCP stream. Subsequent payload on the same connection is not evaluated against your other rules, including AWS managed threat signatures, even if that payload is malicious. This is by design in Suricata, not a Network Firewall limitation.

The practical consequence is that a broadly scoped pass rule is not just permissive access, it is a blind spot. A rule like `pass tcp $HOME_NET any -> any 443 (flow:to_server, established; sid:1;)` allows every HTTPS destination and also removes IPS inspection from every one of those connections.

!!! tip "Best practice"
    Scope `pass` rules as narrowly as the use case allows. Prefer application-layer pass rules that match a specific domain (`tls.sni`, `http.host`) over broad `pass tcp` rules on a port, so that the allow decision is tied to a destination you intended rather than to the port number. Where you must allow a broad range, place your AWS managed threat signature rule groups at a higher priority so they evaluate before the pass rule.

For the underlying Suricata behavior, see [Ignoring traffic: pass rules](https://docs.suricata.io/en/latest/performance/ignoring-traffic.html#pass-rules) and this [Suricata forum discussion](https://forum.suricata.io/t/do-pass-action-allows-all-payload-going-through-same-tcp-stream/3567).

## Consolidate into few rule groups

Network Firewall has limits around how many rules and rule groups you can attach to a firewall policy. A firewall policy supports a maximum of 20 stateful rule groups, and that limit is shared between your custom rule groups and AWS managed rule groups. The total stateful rule capacity defaults to 30,000 across all rule groups referenced by a policy, and any single rule group is capped at 30,000 capacity. Both are default quotas that you can request an increase for through [Service Quotas](https://console.aws.amazon.com/servicequotas/home/services/network-firewall/quotas). A rule group also has a 2 MB maximum size limit on its Suricata rules string, which is not adjustable.

!!! tip "Best practice"
    Use as few custom rule groups as possible, ideally just one. This maximizes the number of AWS managed rule groups you can attach (the 20 stateful rule group limit is shared between custom and managed) and makes it much easier to read your custom ruleset from top to bottom for troubleshooting.

### Understanding and calculating capacity

Capacity is the number of rules you expect the rule group to hold over its lifetime. It is pre-allocated when the rule group is created, and it is **fixed**. You cannot increase the capacity of an existing rule group. If an update would exceed the group's capacity, the API rejects it, and you need to create a new rule group with a larger capacity and move your rules into it.

How capacity is consumed depends on the rule group type. For the official reference, see [Setting rule group capacity in AWS Network Firewall](https://docs.aws.amazon.com/network-firewall/latest/developerguide/nwfw-rule-group-capacity.html).

**Suricata compatible IPS rules and standard stateful rules**

Each rule consumes exactly **1 capacity unit**, regardless of how complex the rule is. A rule with several `content` matches, a PCRE, and multiple flowbits still costs 1. This is what the AWS documentation means when it says to estimate a stateful rule group's capacity as "the number of rules that you expect to have in it during its lifetime": the rule count is the capacity, with no multiplier for rule complexity.

**Domain list rule groups**

The first domain consumes 2 capacity for HTTP or 1 for HTTPS, or 3 if both protocols are selected. Every domain after the first consumes 1 capacity per protocol. Note that strict order domain list rule groups do not automatically create the drop rules behind the scenes, so you configure the drop established default action on the firewall policy yourself. See [Default actions](../../firewall-policy-configuration/docs/index.md#default-actions).

For example, a domain list rule group with 20 domains, a rule action of allow, and both HTTP and HTTPS selected:

```
Domain 1:      3 capacity
Domains 2-20:  2 capacity each (1 per protocol)

Total = 3 + (2 x 19) = 41
```

**Stateless rule groups**

Stateless capacity is calculated differently: the capacity of a single rule is the *product* of the number of specifications in each of its match settings. A rule specifying 2 protocols, 3 sources, and 5 destinations costs 2 x 3 x 5 = 30. The capacity documentation linked above has the full calculation and worked examples.

### Verifying the capacity you need

You do not have to calculate capacity by hand. There are three ways to get the exact number:

* **Dry run the create call.** Call `CreateRuleGroup` with `DryRun` set to `true`. Network Firewall evaluates the request and returns what the rule group would consume, without creating anything. Read `ConsumedCapacity` from the response. This is the most reliable method and the one to use in a pipeline. Pass a generous `--capacity` value for the dry run so the request is not rejected before it reports back.

    ```
    aws network-firewall create-rule-group \
        --rule-group-name my-rule-group \
        --type STATEFUL \
        --capacity 30000 \
        --rule-group file://rules.json \
        --dry-run \
        --query 'RuleGroupResponse.ConsumedCapacity'
    ```

* **Read the error message.** If you attempt to create a rule group with insufficient capacity, the error tells you the required value directly:

    ```
    An error occurred (InvalidRequestException) when calling the CreateRuleGroup operation:
    StatefulRules capacity exceeded, parameter: [67], context: RulesSource.StatefulRules
    ```

    In this example the rule set needs at least 67 capacity units.

* **Describe an existing rule group.** The `ConsumedCapacity` field shows how much of an existing rule group's capacity is in use.

    ```
    aws network-firewall describe-rule-group \
        --type STATEFUL \
        --rule-group-name my-rule-group
    ```

!!! tip "Best practice"
    Determine the capacity you need with a `DryRun` create call, then set the actual capacity well above it. If you are consolidating all custom rules into one group, set the capacity to whatever remains after accounting for your managed rule groups. Capacity you do not use costs nothing.

### Planning for growth

If you are building a domain allowlist that may grow over time, plan for the 2 MB rule group byte limit as well as the capacity limit. A practical approach is to cap each rule group at approximately 7,500 domain rules, leaving headroom for per-rule comments and future growth.

If your domain list is approaching a rule group's capacity, consider a PCRE rule that matches many domains in a single rule instead of splitting across multiple rule groups. One PCRE rule costs 1 capacity unit no matter how many domains it covers. See [Allow multiple domains in a single rule](../../sample-suricata-rules/docs/index.md#allow-multiple-domains-in-a-single-rule-pcre) for the pattern and its trade-offs.

### Signature IDs (SIDs)

Every Suricata rule requires a Signature ID (SID), which is a unique numeric identifier for that rule. The SID is included in every alert log entry generated by that rule, making it your primary key for identifying which rule fired on a given traffic flow. SIDs are defined with the `sid:` keyword:

```
pass tls $HOME_NET any -> any any (tls.sni; content:"example.com"; flow:to_server; sid:100001;)
```

When you see an alert in your logs, the SID tells you which rule matched. Alert log events also include an `aws_metadata.resource_arn` field identifying the rule group the rule came from, so a SID that is reused across two different rule groups is still unambiguous in the logs. Combine descriptive `msg:` fields with a SID numbering convention that makes rules easy to find in your ruleset. See [Rule hit count](../../logging-and-monitoring/docs/index.md#rule-hit-count) for how SIDs and rule group ARNs are used together to report per-rule traffic matches.

## Domain filtering

Domain-based filtering on TLS SNI and HTTP host headers is one of the most common and effective use cases for Network Firewall. It allows you to control which domains your workloads communicate with without managing IP-based rules for services behind CDNs or with frequently changing IPs.

!!! tip "Best practice"
    Implement a domain allowlist for egress traffic: explicitly allow only the domains your workloads need, and block everything else by default. This is an extremely common configuration we recommend because it flips the security model from trying to identify and block all bad destinations on the internet (an impossible task) to only allowing known-good domains your workloads actually need access to, blocking everything else by default, dramatically reducing the risk surface.

Network Firewall inspects domain information from three sources:

* **TLS SNI** - The Server Name Indication field in the TLS Client Hello (matched with the `tls.sni` keyword)
* **HTTP Host Header** - The Host header in plaintext HTTP requests (matched with the `http.host` keyword)
* **Route 53 Resolver answers** - The domain name that Amazon Route 53 Resolver returned the destination IP address for (matched with the `aws_route_53_resolved_domain` keyword). See [Domain filtering with Route 53 Resolved IP Validation](#domain-filtering-with-route-53-resolved-ip-validation).

TLS SNI and HTTP Host rules match the name that the client sends. They don't check that the destination IP address belongs to that name. [Route 53 Resolved IP Validation](https://docs.aws.amazon.com/network-firewall/latest/developerguide/route53-resolved-ip-validation.html) adds that check.

Domain-based rules match regardless of the destination port, depending on how you write the rule. The sample rules in this guide use `any` for the destination port, so they match TLS or HTTP traffic on any port. Domain-based rules also work regardless of whether the underlying connection uses IPv4 or IPv6, which is a significant advantage over IP-based filtering in dual-stack environments.

For complete domain filtering rule examples (exact match, wildcard subdomain matching with dotprefix, PCRE for multiple domains in a single rule, and HTTP/HTTPS variants), see [Sample Suricata rules](../../sample-suricata-rules/docs/index.md#allow-rules-and-domain-allowlisting).

### Domain filtering with Route 53 Resolved IP Validation

!!! note "New: October 21, 2026"
    This section covers [Route 53 Resolved IP Validation](https://docs.aws.amazon.com/network-firewall/latest/developerguide/route53-resolved-ip-validation.html), which launched on October 21, 2026. See [Recent launches](../../recent-launches/docs/index.md#route-53-resolved-ip-validation).

Route 53 Resolved IP Validation adds two checks to the firewall. A setting on the [firewall policy](../../firewall-policy-configuration/docs/index.md#route-53-resolved-ip-validation) checks that Route 53 Resolver returned each connection's destination address for some domain name. Resolved-domain rules, written with the `aws_route_53_resolved_domain` keyword, check which name it was returned for. Resolved-domain rules need the policy setting. For how the feature works, see [Resolved IP validation in AWS Network Firewall](https://docs.aws.amazon.com/network-firewall/latest/developerguide/route53-resolved-ip-validation.html).

Use resolved-domain rules when:

* Workloads reach non-HTTP destinations by name, such as SSH File Transfer Protocol (SFTP), SSH, Simple Mail Transfer Protocol (SMTP), databases, and message brokers, and the provider can change the addresses behind the name.
* You allow HTTPS by SNI and want to block a client that sends an allowed SNI to a different server. See [SNI manipulation](#sni-manipulation).
* You maintain IP sets or prefix lists that a scheduled job refreshes from DNS lookups. Resolved-domain rules can replace that job in the [supported deployment models](../../deployment-architecture/docs/index.md#route-53-resolved-ip-validation-and-deployment-models): distributed, and centralized with a Transit Gateway native attachment.

Keep using other controls when:

* **The destination has fixed, published IP ranges.** [IP set references](#ip-set-references) stay the right tool.
* **You need to filter by URL path or inspect content.** The check works on the destination address only. Use [TLS inspection](../../tls-inspection/docs/index.md) for that.
* **DNS doesn't go through Route 53 Resolver.** The firewall can validate only answers that Route 53 Resolver returned. See [Keep DNS on Route 53 Resolver](../../prerequisites/docs/index.md#keep-dns-on-route-53-resolver).

!!! tip "Best practice"
    A resolved-domain pass rule on the `ip` protocol with `any` as the port allows every protocol and port to the addresses that Route 53 Resolver returned for the name. To allow only what a workload needs, give allow rules an explicit protocol and destination port.

Rules for the `aws_route_53_resolved_domain` keyword:

* Enclose the value in double quotation marks.
* Use one `aws_route_53_resolved_domain` keyword in each rule. To match more than one name, use one comma-separated value: `"api.example.com,cdn.example.com"`. The rule matches if any name applies.
* Write wildcards with a leading dot. `.example.com` matches `example.com` and any subdomain. `example.com` alone doesn't match `www.example.com`. Don't use an asterisk (`*.example.com`) or a trailing dot (`example.com.`).
* Matching isn't case-sensitive.
* Use the name that the client looks up. Route 53 Resolver records the queried name, not the CNAME targets in the answer. For example, if `www.example.org` is a CNAME to a content delivery network name, write the rule for `www.example.org`.
* Use `tcp` for `reject` rules. `reject` isn't supported on the `ip` protocol.
* Add `flow:to_server, established;`, as the developer guide examples do. The [`flow:` keyword guidance](#always-use-the-flow-keyword-on-all-tcp-or-ip-protocol-rules) applies here too.
* Put the keyword in Suricata compatible stateful rules. Stateless rules don't support it.
* On a firewall attached to a transit gateway, set `$HOME_NET` to your spoke VPC CIDR ranges (see [Setting $HOME_NET at the policy level](../../firewall-policy-configuration/docs/index.md#setting-home_net-at-the-policy-level)), or `$HOME_NET` rules don't match spoke traffic.

For rule examples (SFTP and SSH, databases, deny lists, and TLS allow rules), see [Allow by resolved domain](../../sample-suricata-rules/docs/index.md#allow-by-resolved-domain) in Sample Suricata rules. For the full syntax, see [Match specific domains with resolved-domain rules](https://docs.aws.amazon.com/network-firewall/latest/developerguide/route53-resolved-ip-validation-rules.html).

### SNI manipulation

TLS SNI filtering is a common industry standard, but it has a known limitation: if a client system is compromised, it could craft TLS requests with a legitimate domain in the SNI field while connecting to a different (malicious) IP address. A domain allowlist already dramatically reduces the attack surface, because an unauthorized party must not only compromise the workload but also know which specific domains are on the allowlist.

!!! note "New: October 21, 2026"
    This section covers [Route 53 Resolved IP Validation](https://docs.aws.amazon.com/network-firewall/latest/developerguide/route53-resolved-ip-validation.html), which launched on October 21, 2026. See [Recent launches](../../recent-launches/docs/index.md#route-53-resolved-ip-validation).

!!! tip "Best practice"
    Route 53 Resolved IP Validation blocks SNI spoofing on TLS allow lists without decryption: a connection passes only when the SNI names an allowed domain and the destination is an address that Route 53 Resolver returned for that name. See [Require the resolved domain on TLS allow rules](../../sample-suricata-rules/docs/index.md#require-the-resolved-domain-on-tls-allow-rules).

Add the keyword to the rule even when the policy setting is on. The policy setting accepts an address that was returned for any name, so a client could resolve a name it controls, then connect to that address with an allowed SNI. The rule-level check requires the address to belong to the allowed name.

The check confirms only that the address was returned for an allowed name. On content delivery networks and shared hosting, many names resolve to the same address, so a client can reach any site that shares that address.

On a [NAT/Proxy firewall](../../deployment-architecture/docs/index.md#natproxy-firewall), the firewall resolves the domain name in each `CONNECT` request through Route 53 Resolver in the VPC of its NAT gateway. To prevent spoofing inside the tunnel, keep the `aws_route_53_resolved_domain` keyword on the TLS SNI rule for each allowed domain, pair it with a DNS rule for the same domain under a default drop policy, or use TLS inspection. See [Write domain rules for both the DNS lookup and the tunnel](../../deployment-architecture/docs/index.md#write-domain-rules-for-both-the-dns-lookup-and-the-tunnel).

Use [TLS inspection](../../tls-inspection/docs/index.md) (decryption) when you need more than that: content inspection, URL path filtering, control over which site a client reaches on a shared address, or protection for traffic whose DNS doesn't go through Route 53 Resolver. When TLS is decrypted, the firewall validates that the SNI matches the certificate presented by the server. Mismatches are blocked automatically.

## Log allowed traffic

Pass rules in Suricata allow traffic without generating a log entry. If you need visibility into which traffic is being allowed (not just what is being blocked), you must explicitly enable logging on pass rules.

!!! tip "Best practice"
    Add the `alert;` keyword to any pass rule that you want to log. This is the simplest approach and keeps your ruleset compact.

```
# Pass rule with logging enabled via alert; keyword
pass tls $HOME_NET any -> any any (alert; msg:"allowed *.amazonaws.com"; tls.sni; dotprefix; content:".amazonaws.com"; nocase; endswith; flow:to_server; sid:100001;)
```

The `alert;` keyword causes the pass rule to generate a log entry, and the log shows a `verdict.action` of `pass`, accurately reflecting what the firewall did with the traffic.

Logging pass rules is also what makes them visible in [rule hit count](../../logging-and-monitoring/docs/index.md#rule-hit-count). Hit counters increment only when a rule match produces an alert log entry, so a pass rule without `alert;` never appears in the Top Rule Hits view no matter how much traffic it allows.

## IP set references

For rules that need to reference large or frequently changing sets of IP addresses, use [IP set references](https://docs.aws.amazon.com/network-firewall/latest/developerguide/rule-groups-ip-set-references.html) linked to managed prefix lists. IP set references use the `@` prefix and allow you to update the IP list without modifying or redeploying your rule groups.

!!! tip "Best practice"
    Use IP set references linked to prefix lists for any IP-based rules where the target addresses change over time (partner IPs, SaaS provider ranges, internal service endpoints). This decouples your rule definitions from the specific IPs they reference.

```
pass tls @partnercidrs any -> $HOME_NET 443 (msg:"Allow partner ingress on TLS/443"; flow:to_server; sid:202608211;)
```

Associate a customer-managed or AWS-managed prefix list with a rule group's IP set reference. When the prefix list is updated, the firewall rules automatically reflect the new entries.

Limits:

* Maximum of 5 IP set references per stateful rule group
* Maximum of 1,000 entries per prefix list
* With 20 rule groups x 5 references x 1,000 entries = up to 100,000 CIDRs supported

[Container associations](https://docs.aws.amazon.com/network-firewall/latest/developerguide/container-associations.html) also act as IP set references, but a rule group can't mix the two types. Each rule group references either regular IP sets and prefix lists (up to 5) or container associations (up to 30). Keep your manually managed prefix lists and your container associations in separate rule groups. See [Container associations](#container-associations).

For configuration details, see [IP set references in rule groups](https://docs.aws.amazon.com/network-firewall/latest/developerguide/rule-groups-ip-set-references.html).

## Container associations

!!! note "New: October 8, 2026"
    This section covers [container associations](https://docs.aws.amazon.com/network-firewall/latest/developerguide/container-associations.html), including wildcard attribute filters, which launched on October 8, 2026. See [Recent launches](../../recent-launches/docs/index.md#container-association-wildcard-filters).

A container association collects the IP addresses of running Amazon ECS tasks and Amazon EKS pods from container lifecycle events and keeps them as a dynamic IP set that your rules reference. It has no role in the cluster's data path. Use it when workloads share a VPC, subnet, and security group, so that only the workloads that need a destination can reach it. Choose the workloads with attribute filters: namespace, cluster name, and Kubernetes labels for Amazon EKS, and cluster name and container instance attributes for Amazon ECS. Container associations are available at no additional cost.

When one of these requirements isn't met, the rule doesn't match the workload's traffic:

* **Amazon EKS:** disable source NAT (SNAT) on the VPC CNI, so the firewall sees the pod's IP address instead of the node's.
* **Amazon ECS:** tasks must use `awsvpc` network mode. Fargate tasks have no container instance attributes, so to track them, create the association without attribute filters.
* **Rule groups:** a rule group references either container associations or regular IP sets and prefix lists, never both. See [IP set references](#ip-set-references).
* **Next Generation policies:** reference container associations from IPS rule groups. Firewall rule groups don't support them.
* **Account and Region:** an association tracks clusters in its own account and Region only.

!!! tip "Best practice"
    A wildcard value such as `payments-*` matches every workload whose attribute value matches, including workloads you add later. Attribute keys must match exactly.

Since December 14, 2026, a monitoring configuration can use **attribute filter groups** instead of a single filter list. A container must match every filter inside a group, and at least one group across groups, and a filter with `Negated` set to `true` excludes matches. Use groups to cover several applications with one association, or to leave out debug or system workloads, instead of creating one association for each.

* A container that doesn't carry a filter's attribute key matches neither the filter nor its negation. A negated filter such as `tier` not equal to `debug` drops unlabeled containers out of the group, so check your labels before you rely on exclusions.
* A monitoring configuration uses either attribute filters or attribute filter groups, not both, and the configurations you pass on update replace the existing ones.

See [Attribute filter groups](https://docs.aws.amazon.com/network-firewall/latest/developerguide/container-associations.html#container-associations-filter-groups).

Don't modify the Amazon EventBridge rules that Network Firewall manages for Amazon ECS (`NetworkFirewallManagedRule-*`), and remove rule group references before you delete an association. On a transit gateway-attached firewall, combine container associations for pods and tasks with [context-aware rules](#context-aware-rules) for whole VPCs, subnets, and security groups, each in its own rule group. For the per-workload egress pattern, see [Scope egress rules to container workloads](https://aws.github.io/aws-networking-best-practices/security/outbound/#scope-egress-rules-to-container-workloads) in the AWS Networking Best Practices guide.

## Context-aware rules

!!! note "New: November 16, 2026"
    This section covers [context-aware rules](https://docs.aws.amazon.com/network-firewall/latest/developerguide/context-aware-rules.html), which launched on November 16, 2026. See [Recent launches](../../recent-launches/docs/index.md#context-aware-rules).

A context-aware rule matches traffic by the AWS resource that sends or receives it instead of by IP address: a VPC, subnet, Amazon VPC security group, or transit gateway attachment (IDs that start with `vpc-`, `subnet-`, `sg-`, or `tgw-attach-`). You group resource IDs into context sets and reference them in a rule's source or destination, so the rule follows the workload as its addresses change. Context-aware rules work in both the firewall and IPS rule groups of a Next Generation policy, and in the stateful rule groups of a Classic policy. They're available at no additional charge.

They work only on a [transit gateway-attached firewall](../../deployment-architecture/docs/index.md#centralizing-with-transit-gateway-native-attachment) with a context store associated with the transit gateway. Firewalls deployed with VPC endpoints, including a [NAT/Proxy firewall](../../deployment-architecture/docs/index.md#natproxy-firewall), can't use them; keep IP-based rules there.

!!! note "Context rules fail closed"
    When context can't be resolved, context rules match nothing. An allow rule that names the context then fails closed under a default drop and never widens what your policy permits, while a drop rule that names the same context stops blocking.

Keep these points in mind:

* **Destination context needs TCP and a separate handshake rule.** The firewall learns destination context from return traffic, so a rule with a context ID in the destination must use TCP or a TCP-based application protocol and never matches the handshake packets. Under a default drop, add another rule that allows the handshake. For internet egress through a NAT gateway, destination context is the egress VPC, not the internet host. See [Destination context](https://docs.aws.amazon.com/network-firewall/latest/developerguide/context-aware-rules-destination.html).
* **Security groups.** Traffic carries up to 5 security groups for each network interface. For interfaces with more, match on the VPC, subnet, or attachment instead.
* **Watch the context store sync state, not the rule group status.** With `SYNC_FAILED` or `UNRESOLVED`, no context rule matches; with `PARTIALLY_RESOLVED`, rules that name the unresolved resources don't. Network Firewall reads the store through the `NetworkFirewallContextStoreReadOnly` role, which must exist in the account that owns the context store. See [Troubleshooting context-aware rules](https://docs.aws.amazon.com/network-firewall/latest/developerguide/troubleshooting-context-aware-rules.html).
* **Infrastructure as code.** An update to the rule group that omits the rule variables removes your context sets. Include them in every update.
* **Start from the flow logs.** Flow logs record each flow's context even when no rule matches. Use them to see which resources talk to each other, write rules with `alert` first, then change the action. In a Next Generation firewall rule, `alert` can't be the primary action, so use an accept action with the `alert` keyword.
* **Check what the transit gateway sent.** When a context rule doesn't match, compare the Network Firewall flow log with a transit gateway flow log on the network function attachment that includes the `src-ctx-data` field (added December 15, 2026). It records the encoded source context, including up to five security groups, that the transit gateway sent to the firewall. If it's empty or names a different resource, fix the context store or the attachment, not the rule. On networks that use transit gateway 1:1 NAT, add `src-nat-addr` and `dst-nat-addr` too, because the firewall may see the translated addresses. See [Transit Gateway Flow Log records](https://docs.aws.amazon.com/vpc/latest/tgw/tgw-flow-logs.html#flow-logs-fields).

For setup and syntax, see [Getting started with context-aware rules](https://docs.aws.amazon.com/network-firewall/latest/developerguide/context-aware-rules-getting-started.html) and [Writing context-aware rules](https://docs.aws.amazon.com/network-firewall/latest/developerguide/context-aware-rules-writing.html). For segmentation and egress patterns that use resource context, see [Perimeter controls](https://aws.github.io/aws-networking-best-practices/security/perimeter-inbound/) and [Outbound controls](https://aws.github.io/aws-networking-best-practices/security/outbound/) in the AWS Networking Best Practices guide.

## Writing rules with Suricata Rule Generator

Writing custom Suricata rules correctly requires attention to many details: proper `flow:` keyword placement, unique SIDs, valid protocol/action combinations, consistent formatting, and revision tracking. The [Suricata Rule Generator for AWS Network Firewall](https://github.com/aws-samples/sample-suricata-generator) is an open-source GUI application designed to handle these concerns automatically, so you can focus on *what* to filter rather than getting the syntax right.

![Suricata Rule Generator Interface](https://raw.githubusercontent.com/aws-samples/sample-suricata-generator/main/images/screenshot.png)

### What the tool does for you

* **Automatic `flow:` keyword** - The tool applies `flow:to_server` on rules where appropriate as you write them, preventing the most common rule conflict in Network Firewall deployments (the SIG_TYPE_IPONLY vs application-layer rule interaction described [above](#always-use-the-flow-keyword-on-all-tcp-or-ip-protocol-rules))
* **Real-time syntax validation** - Only allows supported actions (`pass`, `drop`, `reject`, `alert`), supported protocols, valid network/port formats, and properly structured rule options. Errors are flagged before you save.
* **Automatic SID management** - Suggests the next available SID for new rules, prevents duplicate SIDs within a rule group, and provides bulk SID renumbering when reorganizing rules
* **Automatic revision tracking** - The `rev` keyword auto-increments when rule fields change, giving you built-in version history per rule
* **Color-coded rule table** - Rules are visually organized by action type (green for pass, red for drop, purple for reject, blue for alert, grey for comments), making it easy to scan a large ruleset and understand its structure at a glance
* **Content keyword auto-complete** - Protocol-aware suggestions for Suricata keywords (`tls.sni`, `http.host`, `ja3.hash`, `aws_domain_category`, etc.) as you build rule options
* **Rule conflict analysis** - Detects when rules shadow or conflict with other rules in your ruleset before you deploy, identifying security bypasses and unreachable rules
* **Infrastructure export** - Export your rules directly to AWS Network Firewall, Terraform, or CloudFormation with proper capacity calculation, variable mapping, and strict rule ordering configured automatically

### Beyond rule authoring

The tool also provides capabilities covered in other sections of this guide:

* [Bulk domain import](../../logging-and-monitoring/docs/index.md#convert-domain-reports-to-suricata-rules) with automatic consolidation for building domain allowlists
* [Managed Rule Group Generator](../../aws-managed-rules/docs/index.md#filtered-managed-rule-groups-with-suricata-rule-generator) for creating filtered, auto-updating rule groups from AWS managed threat signatures
* [CloudWatch Rule Usage Analysis](../../logging-and-monitoring/docs/index.md#rule-usage-analysis-with-suricata-rule-generator) for identifying unused and overly-broad rules in production
* [Traffic Cost Analyzer](../../cost-considerations/docs/index.md#analyze-traffic-costs-with-suricata-rule-generator) for understanding where your firewall data processing costs are coming from
* AI Rule Assistant for generating rules from plain English descriptions using Amazon Bedrock
* Import standard stateful rule groups created in the AWS console directly to custom Suricata rules

For installation instructions, documentation, and the complete feature set, see the [Suricata Rule Generator GitHub repository](https://github.com/aws-samples/sample-suricata-generator).

## What to read next

* [Sample Suricata rules](../../sample-suricata-rules/docs/index.md) - Complete rules template and individual rule examples by use case
* [AWS Managed Rules](../../aws-managed-rules/docs/index.md) - AWS Managed Rule Groups for threat detection
* [Logging and monitoring](../../logging-and-monitoring/docs/index.md) - Analyzing what your rules are doing
