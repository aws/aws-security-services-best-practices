---
title: Validate findings from other scanners
---

# Validate findings from other scanners

You can send the findings that your other security tools produce to Continuum for code vulnerabilities. Continuum checks each one against your code, confirms or discards it, rates it with your deployment context, and writes a patch for the ones it confirms. Your other tools keep running. Continuum gives their output a second opinion.

!!! tip "Best practice"

    Use this to shrink the queue of a tool you already trust, not to replace it. In our testing, Continuum added little detection beyond its own scan. The value was in checking findings, re-rating them, and producing tested patches. Start with a small sample from one tool before you automate a feed.

## When it helps

- A scanner produces more findings than your team can triage, and you want to know which are real.
- You run several tools, and the same flaw appears in each. Continuum folds findings about the same flaw into one issue and one patch.
- You want a rating based on where the code runs, and a patch to review, for findings that come from another tool.

It does not fit runtime findings, such as an alert about live traffic, or a finding that has no location in your source code.

## Before you start

| Requirement | Why |
|---|---|
| An environment that has completed at least one scan | Continuum checks each finding against the code in the latest successful build. A finding waits in `SUBMITTED` until a successful build contains its file. |
| The file path as it appears in the scanned source | With several repositories in one environment, start the path with the repository name. |
| Permission for `continuum:CreateCodeFinding` | The caller submits findings. |

## Supported OCSF classes

Continuum accepts findings in the [Open Cybersecurity Schema Framework](https://schema.ocsf.io/) (OCSF), as JSON, up to 256 KB each.

| Class | `class_uid` | Notes |
|---|---|---|
| Vulnerability Finding | `2002` | The usual choice for SAST output. |
| Application Security Posture Finding | `2007` | Accepted with the same required fields. |

Any other class is rejected with `unsupported finding class_uid`. This includes Detection Finding (`2004`), which describes runtime activity and not code.

## Required fields

These are the fields that validation required in our tests. A document that misses one is rejected, and the response lists each field that failed.

| Field | Notes |
|---|---|
| `activity_id`, `category_uid`, `class_uid`, `type_uid` | Use `1`, `2`, the class (`2002` or `2007`), and the class number times 100 plus 1 (`200201` or `200701`). |
| `severity_id` | A number. The examples use 4 for High. Continuum rates the issue itself, so this is the sender's view. |
| `time` | Milliseconds since the epoch. |
| `metadata.version` and `metadata.product.name` | The tool and the OCSF version. Our examples use `1.9.0`. The tool name appears in the **source** column of the Findings view. |
| `finding_info.uid` | A stable ID that you create. |
| `cloud.provider` | Required by the schema. Use `AWS`. |
| `osint` | Required by the schema. Use an empty list. |
| `vulnerabilities[0].affected_code[0].file` | `name` and `type_id` are required. Include `path` so Continuum can find the file. |
| `vulnerabilities[0].cwe` **or** `cve` | Exactly one of the two. A finding with both, or with neither, is rejected. |

`finding_info.title`, `finding_info.desc`, the vulnerability `title`, `start_line`, and `end_line` are optional in our tests. Include them anyway, because they give Continuum a better starting point.

## Walk through it

1. **Run a scan first.** Open the environment and check on the **Scans** tab that the latest scan succeeded.
2. **Map your tool's output to OCSF.** For a SARIF file, the usual mapping is: rule ID to `vulnerabilities[0].title`, the rule's short description to `finding_info.title`, the message to `finding_info.desc`, the file URI to `affected_code[0].file.path`, the region to `start_line` and `end_line`, and the rule's CWE tag to `cwe.uid`.
3. **Submit each finding.** Save the document as `finding.json` and run the following command. A `--client-token` makes a retry safe: the same token returns the same finding.

    ```bash
    aws continuum create-code-finding \
      --environment-id <ENVIRONMENT-ID> \
      --client-token <UNIQUE-TOKEN> \
      --ocsf-document file://finding.json \
      --region <REGION>
    ```

4. **Follow the status.** A finding moves from `SUBMITTED` to `VALIDATING` and ends as `CONFIRMED` or `DISCARDED`. In the console, a discarded finding shows as **Not actionable**. Check the status with `aws continuum get-code-finding`, or open the environment's **Findings** tab and use the **Submitted by you** filter.

    ![The Findings tab filtered to findings you submitted, showing one Confirmed and one Not actionable](../../../images/continuum/validate-findings-list.png)

5. **Read the result.** A confirmed finding becomes an issue with its own severity, evidence, and patch. A finding that is not actionable keeps a one-line status message. Open the finding and choose its lifecycle status to read it.

## Submit one finding from the console

For a single finding, choose **Create custom finding** on the environment's **Findings** tab. The **Form** tab asks for a title, a severity, an identifier (a CWE or a CVE), and the file path, with an optional description. For a build with several repositories, start the path with the repository name. The **JSON** tab accepts a full OCSF document.

![The Create custom finding form with title, severity, identifier, file path, and description](../../../images/continuum/validate-create-custom-finding.png)

The form says what happens if no build matches: the finding stays `Submitted`, and a later successful build can discard it if no repository matches the file path.

## An example: SARIF to Continuum

The script below reads a SARIF file, builds one OCSF document for each result, and submits it. It skips a result that has no CWE tag, because Continuum needs a CWE or a CVE. Run it with `--dry-run` first to print the documents.

```python
import hashlib, json, sys, time
import boto3

SEVERITY_ID = {"note": 2, "warning": 3, "error": 4}

def to_ocsf(result, rule, tool):
    loc = result["locations"][0]["physicalLocation"]
    path, region = loc["artifactLocation"]["uri"], loc.get("region", {})
    cwe = next((t.split("-")[1] for t in rule.get("properties", {}).get("tags", []) if t.startswith("CWE-")), None)
    if cwe is None:
        raise ValueError(f"{result['ruleId']}: no CWE tag")
    uid = hashlib.sha256(f"{tool}:{result['ruleId']}:{path}:{region.get('startLine')}".encode()).hexdigest()[:32]
    return {
        "activity_id": 1, "category_uid": 2, "class_uid": 2002, "type_uid": 200201,
        "severity_id": SEVERITY_ID.get(result.get("level", "warning"), 3),
        "time": int(time.time() * 1000),
        "metadata": {"version": "1.9.0", "product": {"name": tool, "vendor_name": tool}},
        "finding_info": {"uid": uid, "title": rule.get("shortDescription", {}).get("text", result["ruleId"]),
                         "desc": result["message"]["text"]},
        "cloud": {"provider": "AWS"}, "osint": [],
        "vulnerabilities": [{"title": result["ruleId"], "cwe": {"uid": cwe}, "affected_code": [{
            "file": {"path": path, "name": path.split("/")[-1], "type_id": 1},
            "start_line": region.get("startLine", 1), "end_line": region.get("endLine", region.get("startLine", 1))}]}],
    }

sarif_path, environment_id = sys.argv[1], sys.argv[2]
client = boto3.client("continuum")
for run in json.load(open(sarif_path))["runs"]:
    tool = run["tool"]["driver"]["name"]
    rules = {r["id"]: r for r in run["tool"]["driver"].get("rules", [])}
    for result in run["results"]:
        try:
            doc = to_ocsf(result, rules.get(result["ruleId"], {}), tool)
        except ValueError as err:
            print("skipped:", err)
            continue
        if "--dry-run" in sys.argv:
            print(json.dumps(doc, indent=2))
            continue
        out = client.create_code_finding(environmentId=environment_id, ocsfDocument=doc,
                                         clientToken=doc["finding_info"]["uid"])
        print(out["findingId"], out["status"], out["title"])
```

### What happened when we ran it


We sent three findings to a test environment that had a completed scan, two from a hand-written document and the SARIF file above. The test code contains a command injection in an admin console and no SQL injection in the file we named.

| Finding sent | Sent as | Result |
|---|---|---|
| Command injection in the diagnostics handler, from one tool | High | Confirmed, issue rated High |
| Command injection in the same handler, from a second tool | High | Confirmed, folded into the same issue, which now lists both findings |
| SQL injection in a file that has none | High | Discarded: "does not describe a security vulnerability in the code at the location it names" |

The first two findings waited in `SUBMITTED` until a new scan finished building the environment's source. After that, validation took a few minutes for each.

The issue that the two confirmed findings created is rated High, and its **Contributing findings** list shows both, one from each tool.

![The issue overview with a High severity from likelihood and impact](../../../images/continuum/validate-issue-overview.png)

![The issue's contributing findings, one from each tool](../../../images/continuum/validate-contributing-findings.png)

The discarded finding opens with the reason in its lifecycle status details.

![A Not actionable finding with the lifecycle status message that says it does not describe a vulnerability at that location](../../../images/continuum/validate-not-actionable-detail.png)

## What to expect

These results come from our own testing on deliberately vulnerable applications. They are not documented behavior, and yours will differ.

| Tool type | Findings sent | Confirmed |
|---|---|---|
| Open-source SAST | 12 | 12 |
| Commercial SAST (from exported results) | 17 | 16 |
| LLM-based scanner | 16 | 14 |
| Amazon Inspector code findings | 140 | 126 |
| Dependency scanner | 70 | 29 |

- **Severity often comes back lower.** Continuum rates each issue from its own analysis and your deployment context. Most of the Inspector code findings it confirmed were rated Low.
- **Package findings need the right line.** Dependency findings reported at line 1 of a manifest were nearly all discarded. Findings that pointed at the line declaring the package were nearly all confirmed. Map each package finding to the line that declares it.
- **Findings about the same flaw fold together.** Two tools that report the same line produced one issue and one patch.
- **A discard has one line of explanation.** There is no per-finding rationale.

## If a submission is rejected or stalls

| Symptom | Likely cause and fix |
|---|---|
| `ValidationException` that says the document violates the OCSF schema | A required field is missing or malformed. The response lists each field that failed. |
| `unsupported finding class_uid` | Use class `2002` or `2007`. |
| The finding stays `SUBMITTED` with a message about waiting for a successful build | The environment has no successful build that contains the file. Run a scan, and check the path. |
| **Not actionable** with the reason `SOURCE_REPO_NOT_FOUND` (status `DISCARDED`) | The finding's repository is not in the environment. Check the path prefix. |
| **Not actionable** because the file was not in the latest build | The file is excluded or does not exist in the scanned source. See [source eligibility](setup.md#2-check-source-eligibility). |
| **Not actionable** because it does not describe a vulnerability at that location | Continuum read the code and did not find the weakness. Review the finding in your tool. |
| **Not actionable** for text aimed at the reviewer | Do not put verdicts such as "confirmed" or "verified" in the description. Describe only the weakness. |

Continue to the [quick reference](quick-reference.md).
