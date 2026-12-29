# Deployment architecture

!!! info "Prerequisites"
    This section assumes familiarity with [Prerequisites and fundamentals](../../prerequisites/docs/index.md). Review that topic first if you are new to AWS Network Firewall concepts.

AWS Network Firewall supports centralized, distributed, and combined deployment models, and two firewall capabilities that you choose at creation: a routed firewall and a [NAT/Proxy firewall](#natproxy-firewall). Centralized inspection is the recommended starting point for multi-account environments because it minimizes endpoint costs and simplifies policy management. Choosing the right architecture impacts cost, scalability, blast radius, and operational complexity.

For sample CloudFormation and Terraform templates implementing these models, see the [aws-networkfirewall-cfn-templates](https://github.com/aws-samples/aws-networkfirewall-cfn-templates) and [aws-network-firewall-terraform](https://github.com/aws-samples/aws-network-firewall-terraform) repositories.

## Centralized deployment models

Centralized deployment places Network Firewall in a hub position where traffic from multiple spoke VPCs is routed through a single set of firewall endpoints. This is the most common and recommended pattern for multi-account environments.

### Centralizing with Transit Gateway native attachment

AWS Network Firewall supports [native integration with AWS Transit Gateway](https://aws.amazon.com/about-aws/whats-new/2025/07/aws-network-firewall-native-transit-gateway-support/) that attaches a firewall directly to a Transit Gateway as a network function attachment, eliminating the need to create and manage a dedicated inspection VPC. This is the recommended centralized model for new deployments. It is also the only centralized model that supports [Route 53 Resolved IP Validation](https://docs.aws.amazon.com/network-firewall/latest/developerguide/route53-resolved-ip-validation.html). The attachment carries each client's Availability Zone with the traffic, and the firewall validates against that zone, wherever the flow lands. Connections therefore validate across zones, for East-West traffic, and when Transit Gateway sends a flow to an endpoint in another zone. List your spoke VPC CIDR ranges in [**Source IP ranges**](../../firewall-policy-configuration/docs/index.md#set-source-ip-ranges-in-a-centralized-deployment). The default for a transit gateway-attached firewall is `10.0.0.0/16`, so without your list, spokes outside that range aren't checked. See [Route 53 Resolved IP Validation and deployment models](#route-53-resolved-ip-validation-and-deployment-models).

For a detailed walkthrough of architectural patterns with this feature, see [Deployment models for AWS Network Firewall: Transit Gateway attachment and multiple VPC endpoints](https://aws.amazon.com/blogs/networking-and-content-delivery/deployment-models-for-aws-network-firewall-transit-gateway-attachment-and-multiple-vpc-endpoints/).

You specify a Transit Gateway when creating the firewall (no VPC required), and AWS creates and manages an internal VPC containing the firewall endpoints, subnets, and Transit Gateway attachment. Transit Gateway appliance mode is automatically activated, providing symmetric routing without manual configuration. You configure static routes on Transit Gateway route tables to direct traffic through the firewall attachment.

This model supports East-West (VPC-to-VPC) inspection, centralized internet egress (requires a separate egress VPC with NAT gateway and internet gateway), and combined egress plus East-West through a single firewall.

Supports [Flexible Cost Allocation for Transit Gateway](https://docs.aws.amazon.com/vpc/latest/tgw/metering-policy.html) to charge back account owners for traffic they send through the centralized firewall. This cost allocation capability is only available with Transit Gateway-attached firewalls.

[Context-aware rules](https://docs.aws.amazon.com/network-firewall/latest/developerguide/context-aware-rules.html) (new November 16, 2026) are supported only on Transit Gateway-attached firewalls. They match traffic by the VPC, subnet, security group, or Transit Gateway attachment that sends or receives it, and need a context store associated with the Transit Gateway. See [Context-aware rules](../../customer-managed-rules/docs/index.md#context-aware-rules). For new Transit Gateway-attached firewalls, the developer guide recommends a [Next Generation policy](../../firewall-policy-configuration/docs/index.md#next-generation-policies).

![Transit Gateway-attached Network Firewall with centralized egress VPC](../../../../images/network-firewall/tgw-attached-firewall.png)

For migration guidance from a traditional inspection VPC to native TGW attachment, see [Why and how to migrate to a Transit Gateway-attached AWS Network Firewall](https://aws.amazon.com/blogs/security/why-and-how-to-migrate-to-a-transit-gateway-attached-aws-network-firewall/).

### Centralizing with an inspection VPC

!!! warning "Route 53 Resolved IP Validation isn't supported in this model"
    A Transit Gateway VPC attachment doesn't carry the client's Availability Zone, so each firewall endpoint validates against the DNS answers recorded in its own zone. The firewall doesn't block the configuration, but validation is correct only while every connection reaches the endpoint in the client's zone:

    * **Works:** egress, when the inspection VPC has a firewall endpoint and a Transit Gateway attachment subnet in every Availability Zone ID that your spoke VPCs use, with appliance mode on or off.
    * **Fails closed:** every connection from a spoke in a zone with no inspection endpoint; East-West traffic between zones, because appliance mode can send the flow to either zone's endpoint; and any time Transit Gateway moves traffic to another zone, such as during a zone failover.

    See [Route 53 Resolved IP Validation and deployment models](#route-53-resolved-ip-validation-and-deployment-models).

This is the original centralized model that existed before Transit Gateway native attachment. Network Firewall is deployed into a customer-managed inspection VPC attached to Transit Gateway. You create and manage the VPC, subnets, firewall endpoints, and route tables yourself.

!!! tip "Best practice"
    For new centralized deployments, prefer the [native Transit Gateway attachment](#centralizing-with-transit-gateway-native-attachment) over a customer-managed inspection VPC. Only choose an inspection VPC when you have one of the specific requirements listed below. If you already run an inspection VPC and none of those requirements apply to you, see the [migration blog](https://aws.amazon.com/blogs/security/why-and-how-to-migrate-to-a-transit-gateway-attached-aws-network-firewall/).

**What you give up by using an inspection VPC:**

* **Flexible cost allocation for Network Firewall charges.** Transit Gateway metering policies can only charge back Network Firewall data processing to the account that generated the traffic when the firewall is natively attached to Transit Gateway. With an inspection VPC you can allocate the Transit Gateway data processing charges, but not the Network Firewall charges. For many central security teams this is the difference between a chargeback model and absorbing the whole bill.
* **The infrastructure AWS would otherwise manage for you.** You own the VPC, the firewall subnets in each AZ, the inspection VPC route tables, the Transit Gateway attachment, and the route table associations and propagations that steer traffic in and back out. With native attachment, AWS provisions and manages all of that in a service-managed VPC.
* **Automatic appliance mode.** Native attachments enable Transit Gateway appliance mode automatically. With an inspection VPC you have to remember to enable it, and forgetting is a common source of asymmetric routing that silently degrades inspection.

**When an inspection VPC is still the right choice:**

* When you need access to PrivateLink endpoint metrics and VPC flow logs for the firewall endpoint ENIs, which are not available for the service-managed VPC used by native attachments
* When you need centralized ingress inspection (placing the firewall between an internet gateway and a load balancer within the inspection VPC)
* When you require Transit Gateway encryption, which native Network Firewall attachment does not currently support
* When you require specialized routing not supported by the native integration

Enable [TGW appliance mode](https://docs.aws.amazon.com/network-firewall/latest/developerguide/vpc-config.html) on the inspection VPC attachment to ensure symmetric routing. Without it, return traffic could land on an endpoint in a different AZ, preventing correct traffic evaluation.

![Network Firewall in a dedicated inspection VPC with separate egress VPC](../../../../images/network-firewall/inspection-vpc-tgw.png)

You can also place the NAT gateway in the same inspection VPC as the firewall, combining inspection and egress into a single VPC:

![Network Firewall and NAT gateway in the same centralized inspection VPC](../../../../images/network-firewall/centralized-inspection-vpc-tgw-natgw.png)

#### Choosing between Regional and zonal NAT gateways

A [Regional NAT Gateway](https://docs.aws.amazon.com/vpc/latest/userguide/nat-gateways-regional.html) uses one return route table, which can require per-subnet routes to maintain [symmetric routing](https://docs.aws.amazon.com/network-firewall/latest/developerguide/asymmetric-routing.html) through Availability Zone-specific Network Firewall endpoints. At scale, this increases route-management overhead and route-table usage. Zonal NAT gateways use separate per-AZ route tables, allowing summarized routes and simpler symmetric routing. The AWS Networking Best Practices guide recommends Regional NAT gateways as the default for new deployments in general (see [Choose between Regional and zonal NAT gateway](https://aws.github.io/aws-networking-best-practices/connectivity/internet/#choose-between-regional-and-zonal-nat-gateway-ipv4)). When Network Firewall endpoints sit in the egress path, weigh that default against the routing overhead above and check [Cost considerations](../../cost-considerations/docs/index.md) for how NAT gateway charges apply to firewall-processed traffic.

### Centralizing with Cloud WAN and service insertion

[AWS Cloud WAN](https://aws.amazon.com/cloud-wan/) can serve as the routing hub instead of Transit Gateway. In this model, Network Firewall is deployed into an inspection VPC and Cloud WAN's [service insertion](https://docs.aws.amazon.com/network-manager/latest/cloudwan/cloudwan-policy-service-insertion.html) feature directs traffic through the firewall.

**When to use:**

* Organizations already using Cloud WAN as their global network backbone
* When you need Cloud WAN's global routing capabilities (multi-Region network segmentation, dynamic routing policies)

![Centralized Network Firewall inspection with Cloud WAN service insertion](../../../../images/network-firewall/centralized-cloud-wan.png)

For a detailed walkthrough of this pattern, see [Centralized outbound inspection architecture in AWS Cloud WAN](https://aws.amazon.com/blogs/networking-and-content-delivery/centralized-outbound-inspection-architecture-in-aws-cloud-wan/).

## Distributed deployment models

Distributed deployment places firewall endpoints directly in the VPCs that need inspection, keeping traffic local and avoiding Transit Gateway or Cloud WAN data processing charges.

### Distributed with dedicated firewall endpoints

Network Firewall is deployed into each individual VPC that requires inspection, with each VPC having its own firewall and firewall policy.

**When to use:**

* Single-account or few-account environments
* When specific workloads require dedicated inspection with independent failure domains
* When Transit Gateway data processing charges for a high-throughput workload exceed the cost of additional firewall endpoints
* When workloads have unique firewall policies that cannot share a centralized policy

Each VPC requires its own firewall endpoints (one per AZ for high availability), which results in higher total endpoint hourly costs in multi-VPC environments. Can be managed centrally via [AWS Firewall Manager](https://docs.aws.amazon.com/firewall-manager/latest/userguide/what-is-fms.html) for policy enforcement across accounts.

![Distributed deployment with dedicated firewall endpoints per VPC](../../../../images/network-firewall/distributed-deployment.png)

!!! warning "Cost at scale"
    In a multi-account environment with many VPCs, distributed deployment with dedicated firewalls becomes expensive. For example, 10 VPCs across 3 AZs requires 30 endpoints and 10 separate firewalls, compared to a centralized model with 3 endpoints (one per AZ). See the [Network Firewall pricing](https://aws.amazon.com/network-firewall/pricing/) page for current per-endpoint rates.

### Distributed with multiple VPC endpoint associations

The [multiple VPC endpoint associations](https://aws.amazon.com/about-aws/whats-new/2025/05/aws-network-firewall-multiple-vpc-endpoints/) feature solves the distributed model's cost and management problems by allowing up to 50 secondary endpoints per AZ to share a single primary firewall. This provides distributed endpoints (AZ-local inspection in each spoke VPC) with centralized management (one firewall, one policy, one rule set).

For a detailed walkthrough of architectural patterns with this feature, see [Deployment models for AWS Network Firewall: Transit Gateway attachment and multiple VPC endpoints](https://aws.amazon.com/blogs/networking-and-content-delivery/deployment-models-for-aws-network-firewall-transit-gateway-attachment-and-multiple-vpc-endpoints/).

A primary firewall is created in one account/VPC, and secondary endpoints are associated in other VPCs (same account or cross-account via AWS RAM). All endpoints share the same firewall policy and rule groups. Secondary endpoints are charged at a reduced hourly rate.

For [Route 53 Resolved IP Validation](#route-53-resolved-ip-validation-and-deployment-models) with secondary endpoints in other VPCs, list those VPCs' CIDR ranges in **Source IP ranges** so the scope is explicit.

![Distributed deployment with multiple VPC endpoint associations sharing a single firewall](../../../../images/network-firewall/multi-endpoint.png)

**Architectural constraint for egress:**

Multi-endpoint support is designed for **distributed egress** architectures where each account maintains its own internet egress infrastructure (NAT gateway + internet gateway). The shared firewall provides centralized inspection and policy enforcement, but the egress infrastructure remains account-specific.

* **Supported:** Spoke VPC > Firewall endpoint (secondary) > NAT gateway (spoke account) > internet gateway (spoke account)
* **Not supported:** Spoke VPC > Firewall endpoint (secondary) > NAT gateway (hub account) > internet gateway (hub account)

This constraint applies to a routed firewall. To share one egress point across VPCs, use a [NAT/Proxy firewall](#natproxy-firewall): traffic from its VPC endpoint associations leaves through the firewall's own NAT gateway in the same Availability Zone.

**Key limitations:**

* TLS inspection works on VPC endpoint associations in the same account as the firewall. A firewall can't have both a TLS inspection configuration and a VPC endpoint association in another account. See [VPC endpoint association considerations](https://docs.aws.amazon.com/network-firewall/latest/developerguide/firewall-and-firewall-endpoints-considerations.html).
* East-West inspection is limited to traffic within the same AZ
* All endpoints (primary + secondary) share combined throughput capacity per AZ
* Secondary endpoints can only be deployed in AZs where the primary firewall already has an endpoint

## Combined deployment models

A combined model runs a centralized firewall for East-West and egress traffic while also deploying separate firewalls in specific VPCs for internet ingress inspection. It appears in older deployment model guidance as a way to get centralized cost efficiency for most traffic and dedicated inspection where it is needed.

!!! tip "Best practice"
    We do not recommend a combined deployment model as a starting point. Running two deployment models side by side means two sets of endpoints to pay for, two sets of routing to reason about, and firewall policies that have to be kept coherent with each other. It also inherits the [limitations of a customer-managed inspection VPC](#centralizing-with-an-inspection-vpc), including the loss of flexible cost allocation for Network Firewall charges.

Before reaching for a combined model, check whether the requirement that is driving it can be met another way:

* **Web application ingress.** Amazon CloudFront with AWS WAF in front of your origin is the recommended architecture for HTTP and HTTPS ingress, and it does not require a firewall in the ingress path at all. See [Ingress patterns](../../../firewall-overview/ingress-patterns/docs/index.md).
* **Non-HTTP ingress inspection.** Centralized ingress inspection is one of the cases where a [customer-managed inspection VPC](#centralizing-with-an-inspection-vpc) is still appropriate, and it can handle both ingress and egress in a single centralized firewall.
* **A workload that needs its own policy or its own failure domain.** [Multiple VPC endpoint associations](#distributed-with-multiple-vpc-endpoint-associations) give you AZ-local endpoints in individual VPCs while keeping one firewall and one policy, which covers most of what people reach for a combined model to achieve.

If you do end up running more than one deployment model, keep the number of distinct firewall policies as small as possible and manage them from the same infrastructure as code repository so they cannot drift apart.

## Route 53 Resolved IP Validation and deployment models

!!! note "New: October 21, 2026"
    This section covers [Route 53 Resolved IP Validation](https://docs.aws.amazon.com/network-firewall/latest/developerguide/route53-resolved-ip-validation.html), which launched on October 21, 2026. See [Recent launches](../../recent-launches/docs/index.md#route-53-resolved-ip-validation).

Route 53 Resolved IP Validation is supported in two deployment models: **distributed**, with a firewall endpoint in each Availability Zone of the VPC it protects (including multiple VPC endpoint associations), and **centralized with a Transit Gateway native attachment** (a transit gateway-attached firewall).

Check these before you enforce:

* **Deployment model:** distributed with zone-aligned routing, or a transit gateway-attached firewall.
* **Dedicated rule group:** one DNS Firewall rule group for each firewall deployment, associated with every VPC whose clients the firewall checks, and with no others. See [Use one DNS Firewall rule group for each firewall deployment](#use-one-dns-firewall-rule-group-for-each-firewall-deployment).
* **Source IP ranges:** in a centralized deployment, or with secondary endpoints in other VPCs, list the client VPC CIDR ranges. See [Set Source IP ranges in a centralized deployment](../../firewall-policy-configuration/docs/index.md#set-source-ip-ranges-in-a-centralized-deployment).
* **Alert first:** keep **Action** at **Alert** for about 24 hours, until `DnsUnresolvedFlows` settles, then switch to **Drop** or **Reject**. See [Roll out in alert mode first](../../firewall-policy-configuration/docs/index.md#roll-out-in-alert-mode-first).
* **Clients that resolve elsewhere:** custom DNS servers, DNS over HTTPS, and hardcoded IP addresses fail validation. Exempt legitimate cases with **Bypass destination validation IP ranges** or **Source IP ranges**. See [Keep DNS on Route 53 Resolver](../../prerequisites/docs/index.md#keep-dns-on-route-53-resolver).
* **Availability Zones:** confirm `DnsAzUnavailableFlows` is zero before you add resolved-domain rules. See [Check Availability Zone support](#check-availability-zone-support).

**Why only these two.** Route 53 Resolver records each DNS answer only in the Availability Zone where it resolved the query. The firewall checks a connection against the answers recorded in one zone:

* A firewall attached natively to a transit gateway uses the **client's** zone, because the attachment carries it with the traffic.
* Every other model uses the **firewall endpoint's** zone. If a connection reaches an endpoint in another zone, the firewall doesn't find the client's lookup. The connection fails validation as unresolved, and the firewall applies your **Action**. **Drop** and **Reject** block it (fail closed). **Alert** passes it and logs the failure.

A distributed firewall keeps each client on its own zone's endpoint through zone-aligned routing. In a self-built inspection VPC or behind Cloud WAN, the transit gateway or core network chooses the endpoint, so a flow can land in another zone.

Match zones by Availability Zone ID (for example, `use1-az1`), not by name, because zone names map to different zones in different accounts.

In every centralized model, the DNS Firewall rule group must be associated with the spoke VPCs where clients resolve names. Associating it only with the inspection VPC doesn't record spoke lookups. If spokes resolve through a Route 53 Resolver inbound endpoint in a shared VPC, answers are recorded in the zone of the endpoint IP address that the client queried. Clients spread queries across all of the endpoint's addresses, so this doesn't keep lookups in the client's zone.

!!! tip "Find cross-zone paths before you enforce"
    In **Alert** mode, a connection that reaches an endpoint in another zone logs `route53_resolved_ip` as `false` in the flow logs, with the endpoint's zone in `availability_zone`, and counts in `DnsUnresolvedFlows`, not `DnsAzUnavailableFlows`. Compare the endpoint zone with the client's subnet zone to find routing that isn't zone-aligned.

For the service team's recommendations, see [Configuration recommendations for resolved IP validation](https://docs.aws.amazon.com/network-firewall/latest/developerguide/route53-resolved-ip-validation-recommendations.html). For where the feature fits in a layered egress design with DNS Firewall, see [Roll out resolved IP validation in alert mode](https://aws.github.io/aws-networking-best-practices/security/outbound/#roll-out-resolved-ip-validation-in-alert-mode) in the AWS Networking Best Practices guide.

### Use one DNS Firewall rule group for each firewall deployment

Every VPC that is associated with the [DNS Firewall rule group](../../../dns-firewall/index.md#use-a-dns-firewall-rule-group-for-network-firewall-route-53-resolved-ip-validation) adds its answers to one shared pool. An address that any of those VPCs resolved is valid for all of them. Associate the rule group with the VPCs behind one firewall deployment only, and use a separate rule group for each deployment. Don't use an organization-wide DNS Firewall rule group that [AWS Firewall Manager](#managing-across-accounts-with-aws-firewall-manager) associates with every VPC: every VPC it reaches joins the pool, which widens what the firewall accepts. Associate every VPC whose clients the firewall checks: lookups made in a VPC that isn't associated don't count, so its clients fail validation unless another associated VPC resolved the same address.

When the firewall is in a different account from the VPCs, share the rule group with [AWS RAM](#resource-sharing-with-aws-ram). [Route 53 Profiles](https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/profiles.html) can associate the rule group with VPCs in the same account. A Profile doesn't give another account access to the rule group, so it doesn't replace AWS RAM.

### Check Availability Zone support

Route 53 Resolved IP Validation isn't available in every Availability Zone. Traffic from an unsupported zone can't be validated. For a firewall with VPC endpoints, that is the zone of the firewall endpoint. For a firewall attached to a transit gateway, it is the client's zone. In an unsupported zone, the policy check treats connections as failing and applies your **Action**, and resolved-domain rules drop the traffic that they inspect, whatever the rule's own action.

!!! danger "Common misconfiguration"
    Confirm that `DnsAzUnavailableFlows` is zero for the firewall before you add resolved-domain rules or switch to enforcement. If it isn't, keep **Action** at **Alert** for that firewall, or leave the affected clients out of **Source IP ranges**, until the traffic comes from a supported zone.

## NAT/Proxy firewall

!!! note "New: November 19, 2026"
    This section covers the [NAT/Proxy firewall](https://docs.aws.amazon.com/network-firewall/latest/developerguide/nfw-proxy.html) (Network Firewall proxy with native NAT gateway integration), which became generally available on November 19, 2026. See [Recent launches](../../recent-launches/docs/index.md#natproxy-firewall).

When you create a firewall, you choose its capability: a **routed firewall** or a **NAT/Proxy firewall**. Every deployment model earlier on this page uses a routed firewall, where you send traffic to the firewall endpoint with route tables and the client's source IP address is preserved through inspection. A NAT/Proxy firewall adds two things to the same firewall: an explicit proxy for HTTP and HTTPS, and NAT gateways that the firewall creates in your account, one in each Availability Zone it runs in. One firewall policy governs both the proxied traffic and the routed traffic that passes through the firewall.

![Routed firewall: the firewall endpoint is a route target](../../../../images/network-firewall/nfw-proxy-source-preservation.png)

*Routed firewall: the firewall endpoint is a route target, and the source IP address is preserved.*

### How it works

* **Proxied traffic.** Clients send HTTP and HTTPS proxy requests (HTTP `CONNECT`) to the firewall's proxy hostname. Clients need proxy settings, such as the `http_proxy` and `https_proxy` environment variables, and no route table changes. The default listener ports are 3128 for HTTP and 8443 for HTTPS ([NAT/Proxy firewall concepts](https://docs.aws.amazon.com/network-firewall/latest/developerguide/nfw-proxy-concepts.html)). The proxy resolves the destination, the firewall inspects the request and the tunnel, and traffic leaves through the firewall's NAT gateway.
* **Routed traffic.** Traffic that you route to the firewall endpoint without proxy settings is inspected the same way that a routed firewall inspects it. By default the firewall also translates it through its NAT gateway (**Enable NAT on non-proxy traffic**).
* **Other VPCs.** Workload VPCs reach the firewall through [VPC endpoint associations](#distributed-with-multiple-vpc-endpoint-associations), not through a transit gateway attachment. Because the NAT gateway replaces the source address, VPCs with overlapping CIDR ranges can share one egress point and one set of egress IP addresses.
* **Rules.** With a Classic policy, the stateful engine evaluates proxy traffic and stateless rules don't inspect it. With a [Next Generation policy](https://docs.aws.amazon.com/network-firewall/latest/developerguide/firewall-policies-v2.html), the firewall engine and the IPS engine evaluate proxy traffic the same way as other traffic.

On Linux, proxy settings typically look like this:

```
export https_proxy="https://<proxy_hostname>:8443"
export http_proxy="https://<proxy_hostname>:8443"
```

!!! tip "Best practice"
    Use the `https://` scheme for both `http_proxy` and `https_proxy`, so the connection from the client to the proxy is always encrypted.

### Choose routed or NAT/Proxy at creation

You can't change the capability of an existing firewall, and several other settings are fixed when you create a NAT/Proxy firewall: the VPC, the NAT gateway connectivity type and IP addresses, the certificate and custom hostname, and **Enable NAT on non-proxy traffic**. You also can't associate an existing NAT gateway; the firewall creates its own. Decide these before you build. See [NAT/Proxy firewall considerations](https://docs.aws.amazon.com/network-firewall/latest/developerguide/nfw-proxy-considerations.html).

| Choose | When |
|---|---|
| NAT/Proxy firewall | You're replacing a self-managed forward proxy fleet such as Squid, workloads already use proxy settings, you want filtering and NAT in one resource, or VPCs with overlapping CIDR ranges need one centralized IPv4 egress point. |
| Routed firewall | The destination or your rules need the client's source IP address, you want to attach the firewall to a transit gateway (for example, for [context-aware rules](https://docs.aws.amazon.com/network-firewall/latest/developerguide/context-aware-rules.html) or [Route 53 Resolved IP Validation](#route-53-resolved-ip-validation-and-deployment-models) in a centralized model), or you inspect East-West or ingress traffic. |

!!! tip "Best practice"
    Run a NAT/Proxy firewall in every Availability Zone that has clients, and keep a dedicated subnet for the firewall endpoint, separate from the NAT subnet. The proxy hostname resolves only to the firewall endpoint in the client's own Availability Zone, and there's no failover to another zone.

### Write domain rules for both the DNS lookup and the tunnel

The proxy resolves each destination on the client's behalf, and that DNS query passes through the firewall too. Under a default drop policy, allow each domain at two points:

* A DNS rule, so the proxy can resolve the domain and open the `CONNECT` tunnel.
* A TLS SNI rule, so that a client can't open a tunnel to an allowed domain and then send a new TLS ClientHello with a different SNI inside it.

!!! tip "Best practice"
    Use a default drop policy with accept rules only for the domains you want to allow, and write each allowed domain as both a DNS rule and a TLS SNI rule. For the strongest protection against SNI spoofing inside the tunnel, use [TLS inspection](../../tls-inspection/docs/index.md): the firewall then checks the server certificate, so the SNI can't be spoofed. A NAT/Proxy firewall can scope decryption to selected domains, based on the host name in the `CONNECT` request.

If you use [Route 53 Resolved IP Validation](../../firewall-policy-configuration/docs/index.md#route-53-resolved-ip-validation) on the same firewall, add `169.254.169.253` to **Bypass destination validation IP ranges**, so the proxy's own DNS queries can reach Route 53 Resolver. See [Troubleshooting the NAT/Proxy firewall](https://docs.aws.amazon.com/network-firewall/latest/developerguide/troubleshooting-nfw-proxy.html).

### What carries over from a routed firewall

The proxy is part of Network Firewall, so the rest of this guide applies: Suricata rules, AWS managed rule groups, TLS inspection, domain and URL category filtering, container associations, and logging. Two differences to plan for:

* **Source IP address.** Destinations see the NAT gateway's addresses. If a partner allow lists your egress addresses, give them the firewall's NAT gateway IP addresses (up to 8 for each NAT gateway). To write rules for the VPC that traffic came from, use the `aws_firewall_endpoint_vpc` keyword. See [Filtering by endpoint VPC](https://docs.aws.amazon.com/network-firewall/latest/developerguide/stateful-rule-groups-endpoint-vpc.html).
* **TLS inspection across accounts.** TLS inspection works with proxy traffic and across endpoints in the same account, but not with VPC endpoint associations in other accounts.

Traffic reaches the firewall only through a firewall endpoint. Routing traffic directly to the firewall's NAT gateway doesn't apply your firewall policy.

For architecture patterns and a walkthrough, see [AWS Network Firewall proxy and native NAT gateway integration](https://aws.amazon.com/blogs/networking-and-content-delivery/aws-network-firewall-proxy-and-native-nat-gateway-integration/) and [NAT/Proxy firewalls](https://docs.aws.amazon.com/network-firewall/latest/developerguide/nfw-proxy.html) in the AWS Network Firewall Developer Guide. For where the NAT/Proxy firewall fits in a layered egress design, see [Outbound controls](https://aws.github.io/aws-networking-best-practices/security/outbound/) in the AWS Networking Best Practices guide.

## Plan capacity before you share a firewall

A centralized firewall, or one with many VPC endpoint associations, puts more traffic and more rules on one set of resources. Plan each capacity dimension before you consolidate: rule group capacity is fixed when you create the rule group, and firewall throughput and other quotas are set per firewall and per Availability Zone. Load test with production-like traffic, and watch the dropped-packet metrics during the test. See [Plan Network Firewall capacity by dimension](https://aws.github.io/aws-networking-best-practices/security/perimeter-inbound/#plan-network-firewall-capacity-by-dimension) in the AWS Networking Best Practices guide and [Network Firewall quotas](https://docs.aws.amazon.com/network-firewall/latest/developerguide/quotas.html).

## Automated internet firewall mode (preview)

!!! warning "Preview"
    Automated internet firewall mode is in [public preview](https://aws.amazon.com/about-aws/whats-new/2026/11/network-firewall-automated-internet/). Don't design production controls around it until it is generally available. For Regions and preview limitations, see [Automated internet firewall](https://docs.aws.amazon.com/network-firewall/latest/developerguide/internet-gateway-firewall.html) in the AWS Network Firewall Developer Guide.

Automated internet firewall mode runs Network Firewall at the internet gateway of each VPC in scope, with built-in NAT, and needs no route table changes. Only Network Security Manager (NSM) can create or change these firewalls, so they don't fit a deployment that you manage with Network Firewall APIs or AWS Firewall Manager. Use it for internet traffic of VPCs that have an internet gateway. Keep a transit gateway-attached firewall for traffic between VPCs and to on-premises networks, because this mode inspects only traffic that crosses the internet gateway.

During the preview, the mode doesn't work with Regional NAT gateways, ingress routing without NAT, ingress-only VPC Block Public Access, or NAT64. Check the developer guide for the current list before you pilot it.

For the NSM design, NSM policies that don't merge, subnet connectivity types, and rollout, see [Automated internet firewall mode](../../../network-security-manager/firewall-types/network-firewall/automated-internet-firewall/docs/index.md) in the NSM guide.

## Managing across accounts with AWS Firewall Manager

[AWS Firewall Manager](https://docs.aws.amazon.com/firewall-manager/latest/userguide/what-is-fms.html) provides centralized policy management for Network Firewall across multiple accounts. It automatically deploys firewall endpoints and policies to new accounts and VPCs, and monitors compliance.

Firewall Manager is most valuable for **distributed deployment models** where you need to deploy and manage separate firewalls across many VPCs and accounts. For centralized deployments, Firewall Manager adds limited value because you already have a single firewall managed in one account. Most customers with centralized deployments manage their firewall policy through infrastructure as code (CloudFormation, Terraform, CDK) in a Git repository and do not see significant benefit from adding Firewall Manager as an additional abstraction layer above an already centralized resource.

**Use Firewall Manager when:**

* You have a distributed deployment with firewalls in many VPCs across accounts
* You need automatic deployment of firewall endpoints to new VPCs/accounts as they are created
* You need compliance monitoring and automatic remediation of policy drift across distributed firewalls

**Use direct management (IaC) when:**

* You have a centralized deployment with one firewall (or a small number) managed in a security account
* Your team already manages infrastructure as code and prefers Git-based change control

## Resource sharing with AWS RAM

[AWS Resource Access Manager (AWS RAM)](https://docs.aws.amazon.com/network-firewall/latest/developerguide/sharing.html) is used in several Network Firewall deployment patterns to share resources across accounts.

### Centralized deployment pattern

A security team in a central account owns and operates the firewall. AWS RAM shares the Transit Gateway so spoke accounts can create attachments and route traffic to the inspection path. The firewall policy, rule groups, and firewall itself remain in the central account and are not shared. Spoke accounts only need to route traffic through Transit Gateway. The central security team manages the firewall policy via IaC in a Git repository with change control.

### Distributed deployment pattern

A security team creates the firewall policy and rule groups centrally, then shares them to spoke accounts so each account can create its own firewall that references the shared policy. This enforces a **centralized control plane** (policy defined once, centrally) with a **distributed data plane** (firewall endpoints deployed locally in each spoke VPC). The central account retains ownership and can update shared resources. Changes propagate automatically to all consumers.

### Multi-endpoint pattern

The primary firewall owner shares the **firewall** via AWS RAM so spoke accounts can create secondary VPC endpoint associations. Spoke accounts create endpoints in their VPCs that route traffic to the shared firewall. The firewall owner retains full control over the policy and rule groups.

### DNS Firewall rule group for Route 53 Resolved IP Validation

When a firewall uses Route 53 Resolved IP Validation and the VPCs it inspects are in other accounts, share the DNS Firewall rule group with AWS RAM so that each account can associate it with its VPCs. See [Use one DNS Firewall rule group for each firewall deployment](#use-one-dns-firewall-rule-group-for-each-firewall-deployment).

## What to read next

* [Firewall policy configuration](../../firewall-policy-configuration/docs/index.md) - Configure your firewall policy settings
* [Cost considerations](../../cost-considerations/docs/index.md) - Understand and optimize Network Firewall costs
* [Customer managed rules](../../customer-managed-rules/docs/index.md) - Write rules for your firewall policy
