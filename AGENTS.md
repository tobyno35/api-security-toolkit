# Repository instructions

- Keep assessment and inventory processing offline. Use synthetic fixtures; do not scan, resolve DNS, or contact assets.
- Preserve explicit policy, comparable positive control, and evidence requirements. Confidence and severity are separate; downgraded evidence must never retain confirmed severity or claims.
- Client reports must fully validate and render before publication. Use a temporary file in the destination directory and one atomic replacement. Never truncate the existing report first.
- Use `python3 -m api_security_toolkit.client_report --output sample-report/security-assessment.md` to regenerate the bundled report. Never redirect stdout onto a report that must be preserved.
- Keep generated output deterministic, UTF-8, and free of timestamps and absolute paths.
- Run `python3 -m unittest discover -s tests -v` after changes. Preserve existing tests and add deterministic failure injection for publication changes.
- Follow `docs/release-acceptance.md` for release review. Do not push, merge, deploy, add infrastructure, or perform live scans without explicit authorization.
