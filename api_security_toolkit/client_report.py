"""Reproduce a client report from the repository's bundled synthetic fixtures only."""
import argparse
import hashlib
import os
import sys
import tempfile
from pathlib import Path

from .__main__ import load_json, markdown as authorization_markdown
from .assessment import InputError, assess
from .inventory import Scope, build, markdown as inventory_markdown

SOURCES = (
    'evidence.json', 'policy.json', 'inventory/allowlist.json',
    'inventory/subfinder.jsonl', 'inventory/dnsx.json', 'inventory/httpx.jsonl',
)
REMEDIATION = {
    'idor_bola': 'Enforce resource ownership or an explicit sharing grant server-side on every object access.',
    'broken_function_level_authorization': 'Enforce operation-specific role permissions server-side before applying changes.',
    'cross_tenant_access': 'Bind resource lookup and authorization to the authenticated tenant; reject cross-tenant access unless explicitly permitted.',
}


def rating(case):
    """Confidence and severity remain separate; do not rate unproven impact."""
    return {
        'confirmed': 'High (provisional)',
        'suspected': 'Unrated — validation required',
        'insufficient_evidence': 'Unrated — insufficient evidence',
        'no_finding': 'Not applicable',
    }[case['classification']]


def generate(root):
    """Read fixed fixture names, validate with existing engines, render without time/path data."""
    root = Path(root)
    evidence = load_json(root / 'evidence.json')
    report = assess(evidence, load_json(root / 'policy.json'))
    inventory = build(Scope(load_json(root / 'inventory/allowlist.json')), [
        (tool, root / 'inventory' / filename) for tool, filename in (
            ('subfinder', 'subfinder.jsonl'), ('dnsx', 'dnsx.json'), ('httpx', 'httpx.jsonl'))
    ])
    counts = report['summary']
    lines = [
        '# Security Assessment Report', '',
        '**Synthetic demonstration · Prepared for human review · Report format 1**', '',
        '## Executive summary', '',
        f"Review of {len(report['cases'])} supplied authorization cases identified "
        f"**{counts['confirmed']} confirmed synthetic findings**, {counts['suspected']} suspected, "
        f"{counts['no_finding']} no-finding, and {counts['insufficient_evidence']} insufficient-evidence cases.", '',
        'Confirmed means supported by the fixture assertions and permission matrix, not verified against a live system. '
        'Only cases classified as confirmed below establish a synthetic authorization violation. '
        'Prioritize server-side authorization enforcement and controlled regression validation. '
        'No production exposure, affected customer count, data sensitivity, or business loss is established.', '',
        f"The inventory contains {len(inventory['assets'])} accepted assets and {len(inventory['rejected'])} quarantined records. "
        'Quarantine indicates scope exclusion, not a vulnerability.', '',
        '## Scope and method', '',
        'This offline assessment uses only the bundled synthetic authorization evidence, permission matrix, '
        'inventory exports, and allowlist listed in the evidence register. No scanning, DNS resolution, '
        'external enrichment, exploitation, or deployment was performed. The allowlist is a synthetic '
        'scope definition and does not authorize contact with any asset.', '',
        'The authorization engine requires an explicit deny, observed subject success, and a comparable '
        'permitted positive control to confirm a finding. Missing controls leave a successful denied action suspected. '
        'Ambiguous observations or missing policy remain insufficient evidence. A no-finding result applies only to its case.', '',
        '## Severity methodology', '',
        '**High (provisional)** is a qualitative remediation priority for a confirmed violation of an explicit '
        'object, function, or tenant authorization boundary. It is not a CVSS score or a production risk rating. '
        'Critical impact is not established. Suspected and insufficient-evidence cases remain unrated; '
        'no-finding cases have no vulnerability severity. Reassess priority when data sensitivity, '
        'reachability, privileges, and business impact are known.', '',
        '## Authorization findings and recommended actions', '',
        '| Case | Classification | Severity |', '| --- | --- | --- |',
    ]
    lines.extend(f"| `{c['id']}` | `{c['classification']}` | {rating(c)} |" for c in report['cases'])
    for case in report['cases']:
        lines += ['', f"### `{case['id']}` — action and validation", '']
        classification = case['classification']
        if classification == 'confirmed':
            lines += [REMEDIATION[case['check']], '',
                      'Owner: application engineering. Retest the exact operation and resource with the denied subject '
                      'and comparable permitted control. Acceptance: subject denied, permitted control still succeeds; '
                      'record policy and outcome references. These are recommendations, not completed fixes.']
        elif classification == 'suspected':
            lines += ['Owner: assessment team. Obtain a comparable permitted positive control on this same resource '
                      'and operation before confirming the finding. If confirmed: ' + REMEDIATION[case['check']]]
        elif classification == 'insufficient_evidence':
            lines += ['Owner: assessment team. Obtain a decisive subject outcome and comparable permitted control '
                      'for this operation and resource. Do not infer a vulnerability from an inconclusive response.']
        else:
            lines += ['Owner: application engineering. Retain this subject/control pair as a regression case. '
                      'No remediation is established for this case; this is not assurance for other operations.']
    lines += ['', '## Authorization evidence detail', '',
              authorization_markdown(report).replace('# API Security Assessment', '### Case evidence', 1).replace('\n## ', '\n### ').rstrip(), '',
              '## Asset inventory', '',
              'Inventory assets and logical authorization resources are separate datasets. No fixture maps '
              'an authorization operation to a network endpoint; none is inferred.', '',
              inventory_markdown(inventory).replace('# Authorized asset inventory', '### Accepted network assets', 1).replace('\n## ', '\n### ').rstrip(), '',
              '### Logical resources', '', '| Resource | Tenant | Owner |', '| --- | --- | --- |']
    lines.extend(f"| `{r['id']}` | `{r['tenant']}` | `{r['owner'] or 'none'}` |"
                 for r in sorted(evidence['resources'], key=lambda r: r['id']))
    lines += ['', '### Actors', '', '| Actor | Role | Tenant |', '| --- | --- | --- |']
    lines.extend(f"| `{a['id']}` | `{a['role']}` | `{a['tenant']}` |"
                 for a in sorted(evidence['actors'], key=lambda a: a['id']))
    lines += ['', '## Evidence register', '',
              'Paths are relative to `fixtures/`. SHA-256 identifies original file bytes, not authenticity. '
              'Authorization references locate `cases[].observations[].ref` in `evidence.json`; policy IDs '
              'locate `rules[].id` in `policy.json`. Inventory references are tool:digest#record, '
              'using one-based record ordinals (not physical JSONL line numbers).', '',
              '| Source | SHA-256 |', '| --- | --- |']
    lines.extend(f"| `{name}` | `{hashlib.sha256((root / name).read_bytes()).hexdigest()}` |" for name in SOURCES)
    lines += ['', '## Assessment limitations', '',
              '- Synthetic outcomes, identities, ownership, and provenance are trusted assertions, not independently verified facts.',
              '- No claim is made about production systems, unobserved resources, operations, users, or tenants.',
              '- The permission model has one role and tenant per actor, exact matches, and no inheritance, session state, or time-dependent permissions.',
              '- Inventory imports only documented supported fields. HTTP status and technology metadata do not prove access or vulnerabilities.',
              '- Scope exclusions are quarantined as whole records; excluded assets are not part of the accepted inventory.',
              '- Evidence has no collection timestamps or chain-of-custody attestations; freshness and authenticity cannot be established.',
              '- The contradictory-evidence fixture is a negative test input, not an additional finding; contradictory inputs are rejected by the engine.',
              '- Remediation and severity are advisory. No fixes or retests against a deployed application were performed.', '',
              '## Reproduction', '',
              'From the repository root, run `python3 -m api_security_toolkit.client_report --output sample-report/security-assessment.md`. '
              'Run `python3 -m unittest discover -s tests -v` to verify the toolkit and deterministic report. '
              'Output excludes timestamps and absolute paths; identical fixture bytes produce identical report bytes.', '']
    return '\n'.join(lines)


def publish(destination, content):
    """Replace one report atomically after a complete UTF-8 write on the same filesystem."""
    destination = Path(destination)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(
            mode='w', encoding='utf-8', newline='\n',
            dir=destination.parent, prefix=f'.{destination.name}.', suffix='.tmp', delete=False,
        ) as stream:
            temporary = Path(stream.name)
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(destination)
        temporary = None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, help='Atomically replace this report (parent directory must exist)')
    args = parser.parse_args(argv)
    try:
        # Fixed repository fixtures: this is not a general evidence importer.
        root = Path(__file__).resolve().parent.parent / 'fixtures'
        if args.output is not None:
            destination = args.output.resolve()
            if destination == root.resolve() or root.resolve() in destination.parents:
                raise InputError('output must not overwrite fixture inputs')
        content = generate(root)
        if args.output is None:
            print(content, end='')
        else:
            publish(args.output, content)
    except (OSError, ValueError) as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
