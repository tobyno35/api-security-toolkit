# Safe regeneration and release acceptance

From the repository root, with Python 3.10 or newer:

```sh
python3 -m api_security_toolkit.client_report --output sample-report/security-assessment.md
python3 -m unittest discover -s tests -v
git diff --check
git diff -- sample-report/security-assessment.md
```

The output parent must already exist. The command validates and renders all fixed
synthetic fixtures before opening a temporary file beside the destination. It
writes UTF-8, flushes and fsyncs that file, closes it, then atomically replaces the
destination. Validation, temporary creation, writing, flushing, syncing, or
replacement failure returns exit code 2 and preserves existing report bytes (or
absence). Successful publication returns 0 and emits no stdout. Temporary files
are removed after ordinary failures when filesystem permissions permit cleanup.
Fixture destinations are rejected.

Without `--output`, the CLI still prints the report for inspection. **Do not use
shell redirection onto an existing report:** the shell truncates it before Python
can validate inputs. Use the explicit output option for regeneration.

Atomic replacement applies to this single client Markdown report, not the
assessment or inventory multi-file publishers. Readers see the old or new file.
This does not promise directory-entry durability after power loss. A process kill
may leave a hidden temporary file; remove it only after verifying no writer is
active. Concurrent successful writers use last-replacement-wins semantics. Keep
fixture inputs stable while generating; concurrent fixture mutation is unsupported.
The replacement uses a new file with temporary-file permissions (normally 0600),
not the prior file's permissions or inode. A destination symlink is replaced, not
followed during publication. Review filesystem permissions before sharing.

## Release acceptance checklist

- [ ] Review the feature diff against the approved base `01a15ac`.
- [ ] Preserve all 59 baseline tests and pass the full expanded suite offline.
- [ ] Verify failure injection for validation, creation, partial writing, flushing,
      syncing, and replacement preserves prior bytes or absence and removes temps.
- [ ] Verify repeat generation is byte identical and matches the committed sample.
- [ ] Verify missing/inconclusive controls lower confidence and remove High severity;
      missing policy or inconclusive subject evidence remains insufficient.
- [ ] Confirm summary, findings, evidence references, and severity agree.
- [ ] Review synthetic-only limitations, remediation recommendations, and source hashes.
- [ ] Check `git diff --check`; review all changed files and record test results.
- [ ] Obtain separate authorization before push, merge, deployment, or live activity.
