# CLAUDE.md

checkov-aws-baseline is an InSpec profile built from the checkov IaC checks for AWS. Changes that must reach every profile repository are filed once in sparc-validate, which manages the profile fleet.

## Work tracking

Work is tracked on the beads board for this repository (`bd`; embedded Dolt, synced through this
repository's `refs/dolt/data`). In a new clone, run `bd bootstrap` once to fetch the board, and
`git config beads.role maintainer` (or `contributor`). Run `bd prime` at the start of a session:
it prints the workflow and the board's memories, which carry the working agreements. Pull before
and push after claiming or closing a card (`bd dolt pull`, `bd dolt push`). GitHub issues are
imported to cards; pull requests still close them with `Closes #<n>`. If the session-start
`bd prime` output was too large to show and was saved to a file, read that file in full before
starting work.

## No AI-assistant attribution

Commit messages, PR titles and bodies, issue, PR and card comments, code comments and
documentation are written in the project's own voice. Do not name Claude, Claude Code, Anthropic
or any assistant, and do not emit `Generated with …` or `Co-Authored-By: <assistant>` trailers.
A tool default is not an exception: override it, and remove any line that slips through.

Machine-local notes go in `CLAUDE.local.md`, which is not tracked.
