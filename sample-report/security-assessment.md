# Security Assessment Report

**Synthetic demonstration · Prepared for human review · Report format 1**

## Executive summary

Review of 6 supplied authorization cases identified **3 confirmed synthetic findings**, 1 suspected, 1 no-finding, and 1 insufficient-evidence cases.

Confirmed means supported by the fixture assertions and permission matrix, not verified against a live system. The confirmed cases demonstrate object ownership, function permission, and tenant isolation failures in the bundled scenario. Prioritize server-side authorization enforcement and controlled regression validation. No production exposure, affected customer count, data sensitivity, or business loss is established.

The inventory contains 5 accepted assets and 3 quarantined records. Quarantine indicates scope exclusion, not a vulnerability.

## Scope and method

This offline assessment uses only the bundled synthetic authorization evidence, permission matrix, inventory exports, and allowlist listed in the evidence register. No scanning, DNS resolution, external enrichment, exploitation, or deployment was performed. The allowlist is a synthetic scope definition and does not authorize contact with any asset.

The authorization engine requires an explicit deny, observed subject success, and a comparable permitted positive control to confirm a finding. Missing controls leave a successful denied action suspected. Ambiguous observations or missing policy remain insufficient evidence. A no-finding result applies only to its case.

## Severity methodology

**High (provisional)** is a qualitative remediation priority for a confirmed violation of an explicit object, function, or tenant authorization boundary. It is not a CVSS score or a production risk rating. Critical impact is not established. Suspected and insufficient-evidence cases remain unrated; no-finding cases have no vulnerability severity. Reassess priority when data sensitivity, reachability, privileges, and business impact are known.

## Authorization findings and recommended actions

| Case | Classification | Severity |
| --- | --- | --- |
| `01-bola` | `confirmed` | High (provisional) |
| `02-function` | `confirmed` | High (provisional) |
| `03-tenant` | `confirmed` | High (provisional) |
| `04-suspected` | `suspected` | Unrated — validation required |
| `05-no-finding` | `no_finding` | Not applicable |
| `06-insufficient` | `insufficient_evidence` | Unrated — insufficient evidence |

### `01-bola` — action and validation

Enforce resource ownership or an explicit sharing grant server-side on every object access.

Owner: application engineering. Retest the exact operation and resource with the denied subject and comparable permitted control. Acceptance: subject denied, permitted control still succeeds; record policy and outcome references. These are recommendations, not completed fixes.

### `02-function` — action and validation

Enforce operation-specific role permissions server-side before applying changes.

Owner: application engineering. Retest the exact operation and resource with the denied subject and comparable permitted control. Acceptance: subject denied, permitted control still succeeds; record policy and outcome references. These are recommendations, not completed fixes.

### `03-tenant` — action and validation

Bind resource lookup and authorization to the authenticated tenant; reject cross-tenant access unless explicitly permitted.

Owner: application engineering. Retest the exact operation and resource with the denied subject and comparable permitted control. Acceptance: subject denied, permitted control still succeeds; record policy and outcome references. These are recommendations, not completed fixes.

### `04-suspected` — action and validation

Owner: assessment team. Obtain a comparable permitted positive control on this same resource and operation before confirming the finding. If confirmed: Enforce resource ownership or an explicit sharing grant server-side on every object access.

### `05-no-finding` — action and validation

Owner: application engineering. Retain this subject/control pair as a regression case. No remediation is established for this case; this is not assurance for other operations.

### `06-insufficient` — action and validation

Owner: assessment team. Obtain a decisive subject outcome and comparable permitted control for this operation and resource. Do not infer a vulnerability from an inconclusive response.

## Authorization evidence detail

### Case evidence

Synthetic evidence only.

### Summary

| Classification | Cases |
| --- | ---: |
| `confirmed` | 3 |
| `suspected` | 1 |
| `no_finding` | 1 |
| `insufficient_evidence` | 1 |

### `01-bola`

**`confirmed`**. A denied-by-policy subject succeeded and a comparable permitted control succeeded.

- Check and operation: `idor_bola` on `read-record`.
- Subject: `blair` (`member`, `tenant-a`).
- Resource: `record-a` (tenant `tenant-a`, owner `alex`).
- Subject relation and policy: `same_tenant_other`, `deny` (`p-read-peer`).
- Successful permitted controls: `ev-bola-control`.

| Evidence reference | Actor | Relation | Outcome | Policy |
| --- | --- | --- | --- | --- |
| `ev-bola-control` | `alex` | `own` | `allowed` | `allow` (`p-read-own`) |
| `ev-bola-subject` | `blair` | `same_tenant_other` | `allowed` | `deny` (`p-read-peer`) |

### `02-function`

**`confirmed`**. A denied-by-policy subject succeeded and a comparable permitted control succeeded.

- Check and operation: `broken_function_level_authorization` on `change-settings`.
- Subject: `blair` (`member`, `tenant-a`).
- Resource: `settings-a` (tenant `tenant-a`, owner `none`).
- Subject relation and policy: `tenant`, `deny` (`p-change-member`).
- Successful permitted controls: `ev-function-control`.

| Evidence reference | Actor | Relation | Outcome | Policy |
| --- | --- | --- | --- | --- |
| `ev-function-control` | `drew` | `tenant` | `allowed` | `allow` (`p-change-admin`) |
| `ev-function-subject` | `blair` | `tenant` | `allowed` | `deny` (`p-change-member`) |

### `03-tenant`

**`confirmed`**. A denied-by-policy subject succeeded and a comparable permitted control succeeded.

- Check and operation: `cross_tenant_access` on `read-settings`.
- Subject: `casey` (`member`, `tenant-b`).
- Resource: `settings-a` (tenant `tenant-a`, owner `none`).
- Subject relation and policy: `cross_tenant`, `deny` (`p-settings-cross`).
- Successful permitted controls: `ev-tenant-control`.

| Evidence reference | Actor | Relation | Outcome | Policy |
| --- | --- | --- | --- | --- |
| `ev-tenant-control` | `blair` | `tenant` | `allowed` | `allow` (`p-settings-tenant`) |
| `ev-tenant-subject` | `casey` | `cross_tenant` | `allowed` | `deny` (`p-settings-cross`) |

### `04-suspected`

**`suspected`**. A denied-by-policy subject succeeded without a comparable permitted control.

- Check and operation: `idor_bola` on `read-record`.
- Subject: `blair` (`member`, `tenant-a`).
- Resource: `record-b` (tenant `tenant-a`, owner `alex`).
- Subject relation and policy: `same_tenant_other`, `deny` (`p-read-peer`).
- Successful permitted controls: None.

| Evidence reference | Actor | Relation | Outcome | Policy |
| --- | --- | --- | --- | --- |
| `ev-suspected-subject` | `blair` | `same_tenant_other` | `allowed` | `deny` (`p-read-peer`) |

### `05-no-finding`

**`no_finding`**. The observed subject outcome matches explicit policy.

- Check and operation: `cross_tenant_access` on `view-record-summary`.
- Subject: `casey` (`member`, `tenant-b`).
- Resource: `record-a` (tenant `tenant-a`, owner `alex`).
- Subject relation and policy: `cross_tenant`, `deny` (`p-summary-cross`).
- Successful permitted controls: `ev-safe-control`.

| Evidence reference | Actor | Relation | Outcome | Policy |
| --- | --- | --- | --- | --- |
| `ev-safe-control` | `blair` | `same_tenant_other` | `allowed` | `allow` (`p-summary-peer`) |
| `ev-safe-subject` | `casey` | `cross_tenant` | `denied` | `deny` (`p-summary-cross`) |

### `06-insufficient`

**`insufficient_evidence`**. No decisive subject observation.

- Check and operation: `broken_function_level_authorization` on `review-settings`.
- Subject: `blair` (`member`, `tenant-a`).
- Resource: `settings-a` (tenant `tenant-a`, owner `none`).
- Subject relation and policy: `tenant`, `deny` (`p-review-member`).
- Successful permitted controls: None.

| Evidence reference | Actor | Relation | Outcome | Policy |
| --- | --- | --- | --- | --- |
| `ev-insufficient-subject` | `blair` | `tenant` | `inconclusive` | `deny` (`p-review-member`) |

## Asset inventory

Inventory assets and logical authorization resources are separate datasets. No fixture maps an authorization operation to a network endpoint; none is inferred.

### Accepted network assets

Accepted assets: 5; rejected records: 3

| Kind | Asset | Evidence references |
| --- | --- | --- |
| domain | api.example.test | dnsx:f031c01efe6db3136b60ecb1aba2e3bcd92c066a19f22e6f1a150b94df5e4740#1, httpx:6a2d0e74ae5a1edc97eedbd9cd0ddda110be82aaafb0d73ac356ef4fdf50695e#1, httpx:6a2d0e74ae5a1edc97eedbd9cd0ddda110be82aaafb0d73ac356ef4fdf50695e#2, subfinder:9f3d1210b9c8263f04d38deba4d55b2b4e21415e72cd4f246864aa5adf026237#1, subfinder:9f3d1210b9c8263f04d38deba4d55b2b4e21415e72cd4f246864aa5adf026237#2 |
| endpoint | https://api.example.test/ | httpx:6a2d0e74ae5a1edc97eedbd9cd0ddda110be82aaafb0d73ac356ef4fdf50695e#1 |
| endpoint | https://api.example.test/v1 | httpx:6a2d0e74ae5a1edc97eedbd9cd0ddda110be82aaafb0d73ac356ef4fdf50695e#2 |
| ip | 192.0.2.10 | dnsx:f031c01efe6db3136b60ecb1aba2e3bcd92c066a19f22e6f1a150b94df5e4740#1, httpx:6a2d0e74ae5a1edc97eedbd9cd0ddda110be82aaafb0d73ac356ef4fdf50695e#1, httpx:6a2d0e74ae5a1edc97eedbd9cd0ddda110be82aaafb0d73ac356ef4fdf50695e#2 |
| ip | 2001:db8::10 | dnsx:f031c01efe6db3136b60ecb1aba2e3bcd92c066a19f22e6f1a150b94df5e4740#1 |

### Rejected records

- {&quot;assets&quot;: [{&quot;kind&quot;: &quot;domain&quot;, &quot;value&quot;: &quot;outside.test&quot;}, {&quot;kind&quot;: &quot;endpoint&quot;, &quot;value&quot;: &quot;https://outside.test/&quot;}], &quot;reason&quot;: &quot;out_of_scope&quot;, &quot;record&quot;: 3, &quot;source&quot;: &quot;httpx:6a2d0e74ae5a1edc97eedbd9cd0ddda110be82aaafb0d73ac356ef4fdf50695e&quot;}
- {&quot;assets&quot;: [{&quot;kind&quot;: &quot;domain&quot;, &quot;value&quot;: &quot;outside.test&quot;}], &quot;reason&quot;: &quot;out_of_scope&quot;, &quot;record&quot;: 3, &quot;source&quot;: &quot;subfinder:9f3d1210b9c8263f04d38deba4d55b2b4e21415e72cd4f246864aa5adf026237&quot;}
- {&quot;assets&quot;: [{&quot;kind&quot;: &quot;ip&quot;, &quot;value&quot;: &quot;203.0.113.9&quot;}], &quot;reason&quot;: &quot;out_of_scope&quot;, &quot;record&quot;: 2, &quot;source&quot;: &quot;dnsx:f031c01efe6db3136b60ecb1aba2e3bcd92c066a19f22e6f1a150b94df5e4740&quot;}

### Logical resources

| Resource | Tenant | Owner |
| --- | --- | --- |
| `record-a` | `tenant-a` | `alex` |
| `record-b` | `tenant-a` | `alex` |
| `settings-a` | `tenant-a` | `none` |

### Actors

| Actor | Role | Tenant |
| --- | --- | --- |
| `alex` | `member` | `tenant-a` |
| `blair` | `member` | `tenant-a` |
| `casey` | `member` | `tenant-b` |
| `drew` | `admin` | `tenant-a` |

## Evidence register

Paths are relative to `fixtures/`. SHA-256 identifies original file bytes, not authenticity. Authorization references locate `cases[].observations[].ref` in `evidence.json`; policy IDs locate `rules[].id` in `policy.json`. Inventory references are tool:digest#record, using one-based record ordinals (not physical JSONL line numbers).

| Source | SHA-256 |
| --- | --- |
| `evidence.json` | `4af24cbcfae91ee561492ee7eb304954ef4fa45a9d74ff0de77b07db8f71e583` |
| `policy.json` | `ac7bce61d3a8aaa5fce37e7ba078d71f0e81d4f4558b52a877f69698d1445883` |
| `inventory/allowlist.json` | `dfbe56d3890309e5163bf760448e32625885a06c1a4a3fb32a80a8d33f3070bb` |
| `inventory/subfinder.jsonl` | `9f3d1210b9c8263f04d38deba4d55b2b4e21415e72cd4f246864aa5adf026237` |
| `inventory/dnsx.json` | `f031c01efe6db3136b60ecb1aba2e3bcd92c066a19f22e6f1a150b94df5e4740` |
| `inventory/httpx.jsonl` | `6a2d0e74ae5a1edc97eedbd9cd0ddda110be82aaafb0d73ac356ef4fdf50695e` |

## Assessment limitations

- Synthetic outcomes, identities, ownership, and provenance are trusted assertions, not independently verified facts.
- No claim is made about production systems, unobserved resources, operations, users, or tenants.
- The permission model has one role and tenant per actor, exact matches, and no inheritance, session state, or time-dependent permissions.
- Inventory imports only documented supported fields. HTTP status and technology metadata do not prove access or vulnerabilities.
- Scope exclusions are quarantined as whole records; excluded assets are not part of the accepted inventory.
- Evidence has no collection timestamps or chain-of-custody attestations; freshness and authenticity cannot be established.
- The contradictory-evidence fixture is a negative test input, not an additional finding; contradictory inputs are rejected by the engine.
- Remediation and severity are advisory. No fixes or retests against a deployed application were performed.

## Reproduction

From the repository root, run `python3 -m api_security_toolkit.client_report > sample-report/security-assessment.md`. Run `python3 -m unittest discover -s tests -v` to verify the toolkit and deterministic report. Output excludes timestamps and absolute paths; identical fixture bytes produce identical report bytes.
