<!--
AUTHORING NOTES (applies to every NSM page)
- Always qualify "rule" as "WAF rule" or "NSM rule". Never use "rule" on its own.
- Avoid the word "policy" unless it refers to an NSM policy, and then write "NSM policy". Qualify other policies, such as "Firewall Manager policy".
- Each firewall type's "Recommended Design" page uses the same table columns (Priority, Importance, NSM policy, Scopes, Business need, NSM rules), Importance values, write-up fields (Contains, Why it's its own NSM policy, Scope, Most common owner), and scopes from the shared Common scopes list.
- Copy this entire comment block to the top of any new NSM page.
-->

# AWS Network Firewall

## Overview

NSM deploys and manages AWS Network Firewall in [automated internet firewall mode](../automated-internet-firewall/docs/index.md), which is in preview. In this mode, Network Firewall is integrated with the internet gateway of each VPC in scope, and only NSM can create or change the firewall. NSM tracks this mode as its own firewall type (`IGW_FIREWALL`), and its NSM policies don't merge: the highest-priority NSM policy for a VPC applies in full.

For Network Firewall deployments that you manage directly, such as transit gateway-attached and distributed firewalls, see the [AWS Network Firewall Best Practices](../../../../network-firewall/index.md) guide.

<!-- TODO -->

## AWS Network Firewall sections

* [Automated internet firewall mode](../automated-internet-firewall/docs/index.md) (preview)
* [Recommended Design](../recommended-design/docs/index.md)
* [Rule Examples](../rule-examples/docs/index.md)

<!-- TODO: AWS Network Firewall-specific topics -->
