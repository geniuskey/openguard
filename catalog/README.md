# Catalog data

| Path | Written by | Content |
|---|---|---|
| `records/<entry>/<run-id>.json` | `openguard catalog add` | Catalog record of one run ([schema](../schemas/catalog-record.schema.json)) |
| `reports/<entry>/<run-id>/` | `openguard catalog add` | Copies of `SECURITY_REPORT.md`, `report.json`, `NETWORK_REPORT.json`, `SHA256SUMS` |
| `reviews/<entry>/<run-id>.yaml` | **a person** | Review decision (see below) |
| `usage/<program>-<version>.yaml` | **a person** | How to use the builds of that version: shown on the entry pages and added to the release notes |
| `usage/<program>-<version>.<lang>.yaml` | **a person** | The same in another language of the site (e.g. `.ko.yaml`); pages of that language fall back to the English file |

`openguard catalog build` renders `site/` from these files, once per
language: English at `/`, Korean at `/ko/`. The site's own words are
translated (`internal/catalog/i18n.go`); text that comes from a report (check
titles, findings, limitations) stays in English, and the Korean pages say so.
The site has no JavaScript and loads no external resources.

Rules applied at build time:

- A run whose gate is `hold` can never be shown as approved, even if a
  review file says `approved`.
- Only a run with `decision: approved` shows a download link
  (`download_url`), and only while its review date has not passed.
- `revoked` entries stay in the history, marked prominently, without a
  download link.
- When a newer run of the same entry exists, older runs are marked
  `superseded`.

Review file:

```yaml
decision: approved            # approved | rejected | revoked
reviewer: <name>
date: 2026-12-19
license_and_trademark_check: <what was checked, e.g. Apache-2.0 §4 notices; project consent to the name>
note: <scope, accepted residual risks, exceptions>
download_url: <where the reviewed bundle is published>
```
