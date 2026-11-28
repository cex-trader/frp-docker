# Security policy

Report suspected vulnerabilities privately through
[GitHub's vulnerability reporting form](https://github.com/cex-trader/frp-docker/security/advisories/new).
Include the affected image digest or full commit SHA, reproduction steps, and impact.
Do not post credentials, production configuration, or sensitive logs in public issues.

Use a currently validated `stable` image, or pin its digest for reproducible deployments.
Older commit tags are retained for rollback and are not automatically patched.

Only `cex-trader` may update `main`, manage version tags, or trigger image publication
in this repository. Publishing jobs require both the original actor and rerun actor
to be `cex-trader`, run only from this repository's `main`, and revalidate the scanned
image before publication. Public users may pull the GHCR image without authentication.

Actions and Docker base image updates are proposed by Dependabot. Updates require
the owner's review and merge; a dependency update PR never publishes an image.
