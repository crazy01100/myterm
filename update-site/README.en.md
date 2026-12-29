# MyTerm Update Site

[繁體中文](README.md) | **English**

This directory contains the static source for `https://mtus.lieniapp.work`.

- Cloudflare Pages uses Direct Upload without repository Git integration.
- The repository's `appcast.xml` preserves a signed historical feed and does not represent the latest online version. The deployed feed comes from the signed assets of the specified GitHub Release. Do not manually edit or re-sign a published feed.
- The primary development Mac creates the release ZIP, appcast, and release notes. GitHub Actions verifies and deploys them.
- If automatic deployment fails, the repository owner can redeploy an existing published version with the workflow's `release_tag` input. The workflow still uses only that release's signed assets.
- After deployment, an external GitHub runner downloads the homepage, appcast, release notes, and ZIP again to check the version, SHA-256, contents, and security headers. This prevents corporate-network DNS restrictions from masking public-site problems.
- Do not add Sparkle private keys, Cloudflare tokens, OAuth secrets, local Firebase configuration, or user data to this directory.

Before deployment, verify all five assets with a trusted public key, including the manifest, signed source/dependency metadata and signed release notes. Run `scripts/setup-security-tools.sh` first; independent distributors set `MYTERM_SPARKLE_PUBLIC_KEY_FILE`. Missing signed fields in older assets require a separate compatibility review. See [Security maintenance](../SECURITY_MAINTENANCE.en.md).

Release notes use the shared `scripts/render-release-notes.py` renderer and dedicated `assets/release-notes.css`, without homepage navigation or duplicate version headings. Write only user-relevant fixes, compatibility and required actions; retain test/maintenance records separately. See [Development](../DEVELOPMENT.en.md) for content policy. Published signed content is not rewritten.

The homepage and privacy copy distinguish app sync capability from access to the developer-hosted service: the free-plan hosted service is closed to new users, while existing users and self-hosted deployments retain sync. Copy changes appear online only after deployment through the standard workflow; existing signed release notes are not edited.

The deployment workflow is limited to the original repository; select `main` for manual runs. The job references `production`, whose approval rules and Secrets require separate administrator configuration. If an old tag lacks that binding, redeploy its original release_tag through current main without changing signed assets. See [production deployment protection](../DEVELOPMENT.en.md#production-deployment-protection) for environment setup, repository Secrets migration, and plan limitations.

## Development-tool risk decisions

Starting with version 2, deployment checks [licenses and credits](../THIRD_PARTY_NOTICES.en.md) directly in the signed ZIP after signature verification. Missing or mismatched notices stop deployment.

Shared entries check the general source policy, current tools and purpose-specific risks. Closed cases retain their history without dedicated rechecks. Redeployment verifies pinned tools, signed assets and current release evidence; prior publication is not a substitute for current validation. See [security maintenance](../SECURITY_MAINTENANCE.en.md).

Before Python security operations, run `scripts/setup-security-tools.sh` to bootstrap pip and both certifi copies from pinned official wheels/hashes. Monitoring covers source pins and current managed environments. These tools are not bundled in the App, so no App update is required. Reviewed CA trust is scoped to project security entries without changing system trust; see [security maintenance](../SECURITY_MAINTENANCE.en.md).

Deployment uses the exact Wrangler package in `Tools/Deployment/package-lock.json` via the project Node/npm entries, with installation scripts disabled. The workflow verifies the isolated graph and runs the current security audit before the step receiving Cloudflare credentials. Missing required coverage/signature/analysis evidence or unreviewed/blocking risk stops deployment. Reviewed tool alerts are revalidated under the cross-version purpose policy and remain tracked. It does not rebuild or replace existing signed App assets. See [security maintenance](../SECURITY_MAINTENANCE.en.md).


Release assets are downloaded through `scripts/project-gh.sh` after preparation and verification of the official isolated CLI, without falling back to the runner-provided gh.
