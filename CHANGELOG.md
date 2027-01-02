# Changelog

Changes to `semitexa/auth` that a consuming application can notice. Sections are
`## <version> — <date>` (newest first); `## Unreleased` collects changes until the
next release tag. This file is machine-read by `update:changelog` and the OS
"What's new" surface — keep entries short and operator-facing.

It begins after 2026.11.17.0406; what earlier releases changed is in their tags and pull requests.

## 2027.01.02.0615 — 2027-01-02

### Added
- A port for signing in through an outside provider (OAuth 2.0, OpenID Connect). An adapter implements `ExternalSignInProviderInterface` and carries `#[AsExternalSignInProvider]`; `ExternalSignIn::begin()` and `finish()` keep the state, the nonce and the PKCE secret, and take an answer once, within ten minutes, from the browser that began. An identity always has an address the provider has verified. No provider is in this package, and nothing changes without one.
