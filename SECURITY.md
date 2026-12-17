# Security policy

WP Strict CSP is a security plugin, so reports are taken seriously.

## Reporting a vulnerability

Please **do not open a public issue**. Report it privately through GitHub: on this repository's **Security** tab, choose **Report a vulnerability**. Include the WordPress and PHP versions, your config, and how to reproduce it.

## In scope

- A way to run injected script despite the policy (nonce leaks, nonce reuse across requests, bypasses of `strict-dynamic`)
- The output rewriter or style hoister adding a nonce to content it should not
- Integrity (SRI) pinning that can be tricked into trusting a changed script
- Anything that weakens the header on front-end requests

Known trade-off, not a vulnerability: compat mode (`rewrite_output`) nonces every inline script, including injected ones. The README explains why to keep it off.

## Supported versions

Fixes go into the latest release.
