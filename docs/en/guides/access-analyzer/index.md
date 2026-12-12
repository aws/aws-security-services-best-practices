# AWS IAM Access Analyzer

## Introduction

Welcome to the AWS IAM Access Analyzer Best Practices Guide. The purpose of this guide is to provide prescriptive guidance for using IAM Access Analyzer to set, verify, and refine permissions on the path to least privilege. Publishing this guidance via GitHub will allow for quick iterations to enable timely recommendations that include service enhancements, as well as the feedback from the user community. This guide is designed to provide value whether you are enabling IAM Access Analyzer for the first time in a single account, or looking for ways to optimize an existing multi-account deployment.

## How to use this guide

This guide is geared towards security practitioners, cloud platform teams, and developers who are responsible for granting and reviewing access to AWS resources. The best practices are organized into categories for easier consumption. Each category includes a set of corresponding best practices that begin with a brief overview, followed by detailed steps for implementing the guidance. The topics do not need to be read in a particular order:

* [What is IAM Access Analyzer](#what-is-iam-access-analyzer)
* [Who is IAM Access Analyzer for](#who-is-iam-access-analyzer-for)
* [What are the benefits of IAM Access Analyzer](#what-are-the-benefits-of-iam-access-analyzer)
* [Getting started](#getting-started)
  * [Where to enable IAM Access Analyzer](#where-to-enable-iam-access-analyzer)
  * [Region considerations](#region-considerations)
* [Implementation](#implementation)
  * [External access analyzer](#external-access-analyzer)
  * [Unused access analyzer](#unused-access-analyzer)
  * [Internal access analyzer](#internal-access-analyzer)
* [Policy checks and policy generation](#policy-checks-and-policy-generation)
  * [Policy validation](#policy-validation)
  * [Custom policy checks](#custom-policy-checks)
  * [Policy generation](#policy-generation)
* [Operationalizing](#operationalizing)
  * [Recommended order of adoption](#recommended-order-of-adoption)
  * [Reducing finding noise with archive rules](#reducing-finding-noise-with-archive-rules)
  * [Prioritizing unused access findings](#prioritizing-unused-access-findings)
  * [Routing findings](#routing-findings)
* [Cost considerations](#cost-considerations)
* [Resources](#resources)

## What is IAM Access Analyzer?

[AWS IAM Access Analyzer](https://docs.aws.amazon.com/IAM/latest/UserGuide/what-is-access-analyzer.html) guides you toward least privilege by providing tools to set, verify, and refine permissions. It provides access analysis findings, policy checks, and policy generation. When you enable IAM Access Analyzer, you create an analyzer, which regularly checks your accounts or AWS organization for external access, internal access, and unused access.

For its policy-based analysis (external access, internal access, and policy checks), IAM Access Analyzer uses automated reasoning, a form of mathematical logic. Instead of matching policies against patterns, it evaluates every possible access path a policy allows, which gives a higher level of assurance than rule-based review. Unused access findings are based on recorded access activity.

IAM Access Analyzer capabilities map to three phases of the permissions lifecycle:

* **Set permissions**
  * [Policy validation](#policy-validation) checks a policy against IAM policy grammar and best practices while you author it. No additional charge.
  * [Policy generation](#policy-generation) builds a policy from an IAM role's or user's actual activity in AWS CloudTrail. No additional charge.
* **Verify access**
  * [Custom policy checks](#custom-policy-checks) verify, before deployment, that a policy meets your security standards. Paid.
  * [External access analyzer](#external-access-analyzer) finds resources shared outside your zone of trust. No additional charge.
  * [Internal access analyzer](#internal-access-analyzer) finds which principals inside your organization or account can access resources you choose. Paid.
* **Refine permissions**
  * [Unused access analyzer](#unused-access-analyzer) finds unused roles, credentials, and permissions. Paid.

## Who is IAM Access Analyzer for?

Security teams, cloud platform teams, and developers who grant, review, or remove access to AWS resources.

## What are the benefits of IAM Access Analyzer?

* **Provable results.** For policy-based analysis, automated reasoning evaluates all possible access paths, not a sample.
* **Coverage of the full lifecycle.** The same service helps you write policies, check them before deployment, monitor them after deployment, and remove access that is no longer used.
* **Organization-wide view.** An analyzer created in the management account or a delegated administrator account covers every member account.
* **Native integrations.** Findings are sent to [AWS Security Hub CSPM](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-securityhub-integration.html) and [Amazon EventBridge](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-eventbridge.html), so you can route them into existing workflows.
* **A free starting point.** External access analysis, policy validation, and policy generation have no additional charge.

## Getting started

### Where to enable IAM Access Analyzer

If you use AWS Organizations, [register a delegated administrator](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-settings.html) for IAM Access Analyzer. The [AWS Security Reference Architecture](https://docs.aws.amazon.com/prescriptive-guidance/latest/security-reference-architecture/security-tooling.html) uses the Security Tooling account as the delegated administrator. Create organization-level analyzers there. This keeps day-to-day security work out of the management account and gives one place to review findings for all member accounts.

The zone of trust determines what counts as a finding:

* **Organization as the zone of trust.** An organization-level external access analyzer reports access from outside the organization. Use this as your default.
* **Account as the zone of trust.** An account-level analyzer reports access from any other account, including accounts in the same organization. Use this for accounts that hold sensitive or regulated data and must stay isolated from the rest of the organization.

IAM Access Analyzer uses a service-linked role named `AWSServiceRoleForAccessAnalyzer` to read resource policies. The service creates it for you when you create an analyzer. To delegate administration of IAM Access Analyzer, use the AWS managed policies [IAMAccessAnalyzerFullAccess](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-getting-started.html) for administrators and IAMAccessAnalyzerReadOnlyAccess for reviewers.

### Region considerations

* **External and internal access analyzers are Regional.** You must create them in each Region where you want to monitor resources.
* **Unused access analyzers are not Regional.** IAM roles and users are global, so findings do not change based on Region. Create one unused access analyzer per account or organization, not one per Region.

## Implementation

### External access analyzer

The external access analyzer reviews resource-based policies and reports resources that are shared with a principal outside your zone of trust, including public access. It analyzes [supported resource types](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-resources.html) such as Amazon S3 buckets, AWS KMS keys, IAM role trust policies, AWS Lambda functions, Amazon SQS queues, and AWS Secrets Manager secrets.

Best practices:

* **Enable it everywhere, first.** It has no additional charge and gives you the most important answer: what is shared outside your organization today.
* **Review public findings before cross-account findings.** Public access carries the highest risk.
* **Keep a record of approved external accounts.** Use it to build archive rules for expected sharing, such as a third-party monitoring vendor or a partner account, and review it on a schedule. Findings for approved access stay visible in the archive.
* **Preview access before you deploy.** Use [access previews](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-access-preview.html) to see the findings a proposed resource policy would create before you apply it.
* **Pair findings with preventive controls.** When a finding shows sharing that should never happen, add a service control policy (SCP) or resource control policy (RCP) to prevent it, instead of only fixing the one resource.

### Unused access analyzer

The [unused access analyzer](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-findings.html) continuously monitors IAM roles and users and generates findings for:

* Unused roles, with no access activity in the tracking period.
* Unused IAM user access keys and passwords.
* Unused permissions: services and actions that an active role or user has not used.

Best practices:

* **Choose the tracking period on purpose.** You can [set a tracking period](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-create-unused.html) from 1 to 365 days. Only IAM entities that have existed for the entire tracking period are analyzed. A long period, such as 365 days, produces fewer findings, and each one is a strong candidate for removal. Shorter periods produce more findings. Start long, build your remediation process, then shorten the period.
* **Change the tracking period on the existing analyzer.** You can update the tracking period of an existing unused access analyzer with `UpdateAnalyzer` instead of deleting and recreating it, which charges again. See [Monitoring and optimizing the cost of the unused access analyzer](https://aws.amazon.com/blogs/security/monitoring-and-optimizing-the-cost-of-the-unused-access-analyzer-in-iam-access-analyzer/).
* **Pilot remediation in one account.** Filter the organization analyzer's findings by the [Resource Owner Account](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-reference-filter-keys.html) (`resourceOwnerAccount`) instead of creating a second analyzer, which is billed separately. Build and test the remediation process there before you scale to the organization.
* **Exclude known exceptions.** [Exclude specific accounts](https://aws.amazon.com/blogs/security/customize-the-scope-of-iam-access-analyzer-unused-access-analysis/), or IAM users and roles with specific tags, such as break-glass roles, to reduce noise.
* **Be careful with unused permissions.** Some permissions are needed but rarely used, such as permissions for a yearly process or a disaster recovery runbook. Confirm with the role owner before removing them.
* **Know what Security Hub already includes.** Security Hub creates a service-linked unused access analyzer at no additional cost, with a 90-day lookback that you cannot configure. See [Understanding unused access findings in Security Hub](https://docs.aws.amazon.com/securityhub/latest/userguide/unused-access-findings.html). An analyzer that you create is separate and is billed on its own.

### Internal access analyzer

The [internal access analyzer](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-create-internal.html) answers a question the external access analyzer cannot: which IAM roles and users inside your organization or account can access a resource. Use it for resources where access between your own accounts matters, such as an S3 bucket with customer data or a DynamoDB table with financial records. When the organization is the zone of trust, access that stays inside the organization never produces an external access finding, even when it was not intended.

Best practices:

* **Monitor only critical resources.** Internal access analysis is charged per resource monitored per Region per month, and you choose the resources. Start with a short list of high-risk resources.
* **Remove unused access first.** Fewer unused roles means fewer principals with access to review, so findings are easier to act on.
* **Know the limits.** You can create one organization-level internal access analyzer per organization per Region (see [IAM Access Analyzer quotas](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-quotas.html)), and it cannot generate findings for organizations with more than 70,000 principals (IAM users and roles combined).

## Policy checks and policy generation

### Policy validation

[Policy validation](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-policy-validation.html) checks a policy against IAM policy grammar and AWS best practices and returns four types of findings: errors, security warnings, general warnings, and suggestions. You can use it in the JSON policy editor in the IAM console, the AWS CLI, or the `ValidatePolicy` API. Policy validation has no additional charge.

Best practices:

* **Run it in your pipeline.** Use the [IAM Policy Validator for AWS CloudFormation](https://github.com/awslabs/aws-cloudformation-iam-policy-validator) or the [IAM Policy Validator for Terraform](https://github.com/awslabs/terraform-iam-policy-validator) to fail a build when a template has errors or security warnings.
* **Validate organization policies before you attach them.** A mistake in an SCP or RCP can affect every account in its scope.

### Custom policy checks

[Custom policy checks](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-custom-policy-checks.html) use automated reasoning to verify that a policy meets your security standards. They let security teams approve compliant policy changes automatically and spend review time on the ones that are not.

* `CheckNoNewAccess` checks whether an updated policy allows new access compared with the existing policy or a reference policy.
* `CheckAccessNotGranted` checks that a policy does not grant a list of critical actions, resources, or both that you define.
* `CheckNoPublicAccess` checks whether a resource policy can grant public access to a specified resource type.

Best practices:

* **Run policy validation first.** It is free and catches errors before you pay for a custom check.
* **Run checks only when a policy changes**, for example at the pull request stage, rather than on every pipeline run.
* **Keep a shared list of critical actions** for `CheckAccessNotGranted`, such as actions that turn off logging or delete encryption keys, and own it like any other security standard.
* **Use `CheckNoNewAccess` to protect tightened policies.** After you reduce a policy to least privilege, the check fails any change that expands it again.

### Policy generation

[Policy generation](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-policy-generation.html) reviews CloudTrail logs for an IAM role or user and generates a policy template that contains the permissions the entity used in a date range you choose. Policy generation has no additional charge.

Best practices:

* **Use it to move a workload from development to production.** Run the workload in a non-production account with broad permissions, generate a policy from that activity, then review and apply it in production.
* **Review the output before you apply it.** Add permissions the workload needs but did not use in the date range, and add resource-level restrictions where the template uses wildcards.
* **Check your trail first.** Policy generation does not support the CloudTrail trails that AWS Control Tower creates. If you use Control Tower, see [policy generation](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-policy-generation.html) for the supported options.

## Operationalizing

### Recommended order of adoption

1. Enable the **external access analyzer** at the organization level, in each Region where you use supported resources. Resolve or archive public and unexpected cross-account findings.
2. Enable the **unused access analyzer** with a long tracking period. Remove unused credentials and roles.
3. Enable the **internal access analyzer** for your most critical resources.
4. Add **policy validation** to the CI/CD pipelines that deploy IAM policies.
5. Add **custom policy checks** for your highest-risk policy changes.

Policy validation has no additional charge and can be added at any point.

Cleaning up external and unused access first means fewer roles to analyze and fewer findings to review in each later step.

### Reducing finding noise with archive rules

[Archive rules](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-archive-rules.html) automatically archive new findings that match criteria you define. You can also apply them to existing findings.

* Create archive rules for access you have reviewed and approved, such as a known vendor account.
* For the `AWSReservedSSO_` roles that IAM Identity Center creates, archive only their external access findings. Their unused access findings show which IAM Identity Center permission sets to tighten, so do not archive them.

### Prioritizing unused access findings

A first run of the unused access analyzer usually produces many findings. Remediate in this order:

1. Unused IAM user access keys. Long-term credentials are a common target.
2. Unused IAM user passwords.
3. Unused roles. Deleting them also lowers the cost of unused access analysis.
4. Unused permissions on active roles and users. Confirm with the owner first.

For unused permission findings, IAM Access Analyzer can recommend replacement policies. Policy recommendation is not supported for IAM Identity Center roles, for IAM users that are in a user group, or for permissions policies that include `NotAction`. See [Resolving unused permission findings](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-findings-remediate.html).

### Routing findings

* Use [Amazon EventBridge](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-eventbridge.html) to send new findings to the team that owns the resource, through a ticketing system or chat, or to start automated remediation.
* Use the [Security Hub CSPM integration](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-securityhub-integration.html) to see IAM Access Analyzer findings next to findings from other security services. Security Hub CSPM receives external and unused access findings. For cross-account access, it shows one external principal at a time, so view IAM Access Analyzer for the full list of external principals.
* Use consistent role names and tags, such as an application ID, so you can route a finding to its owner without investigation.

## Cost considerations

External access analysis, policy validation, and policy generation have no additional charge. Internal access analysis, unused access analysis, and custom policy checks are paid features. Each internal access analyzer and each unused access analyzer is billed separately. See [IAM Access Analyzer pricing](https://aws.amazon.com/iam/access-analyzer/pricing/) for current prices.

* **Internal access analyzer** is charged per resource monitored per Region per month. Monitor only critical resources, and remove resources from the analyzer when they no longer need monitoring.
* **Unused access analyzer** is charged per IAM role or user analyzed per month. Because roles and users are global, one analyzer covers all Regions. Deleting unused roles and users lowers the cost. Excluding accounts or tagged roles you do not need to review also lowers it.
* **Security Hub unused access analysis** is included with Security Hub at no additional cost, with a fixed 90-day lookback. See [Understanding unused access findings in Security Hub](https://docs.aws.amazon.com/securityhub/latest/userguide/unused-access-findings.html).
* **Custom policy checks** are charged per API call. Run free policy validation first, and run custom checks only when a policy changes.

## Resources

### Workshops and learning

* [IAM Access Analyzer resources](https://aws.amazon.com/iam/access-analyzer/resources/)
* [Refining IAM permissions sample code](https://github.com/aws-samples/aws-iam-refining-policy-permissions)

### Tools

* [IAM Policy Validator for AWS CloudFormation](https://github.com/awslabs/aws-cloudformation-iam-policy-validator)
* [IAM Policy Validator for AWS CloudFormation GitHub Action](https://github.com/aws-actions/cloudformation-aws-iam-policy-validator)
* [IAM Policy Validator for Terraform](https://github.com/awslabs/terraform-iam-policy-validator)
* [IAM Policy Validator for Terraform GitHub Action](https://github.com/aws-actions/terraform-aws-iam-policy-validator)

### Blogs

* [How to prioritize IAM Access Analyzer findings](https://aws.amazon.com/blogs/security/how-to-prioritize-iam-access-analyzer-findings/)
* [How to automatically archive expected IAM Access Analyzer findings](https://aws.amazon.com/blogs/security/how-to-automatically-archive-expected-iam-access-analyzer-findings/)
* [IAM Access Analyzer simplifies inspection of unused access in your organization](https://aws.amazon.com/blogs/security/iam-access-analyzer-simplifies-inspection-of-unused-access-in-your-organization/)
* [Customize the scope of IAM Access Analyzer unused access analysis](https://aws.amazon.com/blogs/security/customize-the-scope-of-iam-access-analyzer-unused-access-analysis/)
* [Monitoring and optimizing the cost of the unused access analyzer in IAM Access Analyzer](https://aws.amazon.com/blogs/security/monitoring-and-optimizing-the-cost-of-the-unused-access-analyzer-in-iam-access-analyzer/)
* [Verify internal access to critical AWS resources with new IAM Access Analyzer capabilities](https://aws.amazon.com/blogs/aws/verify-internal-access-to-critical-aws-resources-with-new-iam-access-analyzer-capabilities/)
* [Validate IAM policies in CloudFormation templates using IAM Access Analyzer](https://aws.amazon.com/blogs/security/validate-iam-policies-in-cloudformation-templates-using-iam-access-analyzer/)
* [How to implement IAM policy checks with Visual Studio Code and IAM Access Analyzer](https://aws.amazon.com/blogs/security/how-to-implement-iam-policy-checks-with-visual-studio-code-and-iam-access-analyzer/)
* [Use IAM Access Analyzer policy generation to grant fine-grained permissions for your AWS CloudFormation service roles](https://aws.amazon.com/blogs/security/use-iam-access-analyzer-policy-generation-to-grant-fine-grained-permissions-for-your-aws-cloudformation-service-roles/)

### Documentation

* [IAM Access Analyzer user guide](https://docs.aws.amazon.com/IAM/latest/UserGuide/what-is-access-analyzer.html)
* [IAM Access Analyzer supported resource types](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-resources.html)
* [IAM Access Analyzer pricing](https://aws.amazon.com/iam/access-analyzer/pricing/)
