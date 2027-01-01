# Semitexa Auth

User authentication with credential flows, sessions, and pluggable auth handlers.

## Install

Included in every project created by the installer (https://semitexa.com/install.sh).

## Purpose

Manages request-level authentication. Discovers auth handlers via `#[AsAuthHandler]`, chains them per strategy (first_match, collect, required), and stores the authenticated principal in coroutine-safe context.

## Role in Semitexa

Depends on `semitexa/core`. Depended on by `semitexa/authorization`, `semitexa/api`, and platform packages. Auth resolves identity; access control decisions are delegated to downstream packages.

## Key Features

- `#[AsAuthHandler]` attribute for automatic handler discovery
- Strategy-based handler chaining: first_match, collect, required
- `AuthBootstrapper` orchestrating per-request authentication
- Coroutine-safe `AuthContextStore` for Swoole environments
- `SessionAuthHandler` as the default implementation
- `AuthenticatableInterface` contract for principal types
- `ExternalSignIn`: signing in through an outside provider (OAuth 2.0, OpenID Connect). The port only: each provider is an adapter in a package of its own, and without one there is nothing to offer

## Sign in through an outside provider

An adapter is a service with `#[AsExternalSignInProvider]` that implements `ExternalSignInProviderInterface`: where the person agrees, and who they are for the code that comes back. The state, the nonce, the PKCE secret, that it is used once, within ten minutes and by the browser it was begun in, are `ExternalSignIn`'s:

```php
// The button: GET /sign-in/{provider}
return $resource->setExternalRedirect($this->externalSignIn->begin($this->session, $provider, $redirectUri));

// The address the provider sends the browser back to
$identity = $this->externalSignIn->finish($this->session, $provider, $state, $code, $error);
```

`$redirectUri` is stated by the project and registered at the provider; it is never made of the request's Host header. An `ExternalIdentity` always has an address the provider has verified, and it opens nothing by itself: a person is `issuer` and `subject`, and an account that merely has the same address is not theirs until they prove it. `semitexa/platform-user` keeps the accounts, `semitexa/os` has the pages.

`ProviderCall` and `IdToken` are there for adapters: a short call that is sent once and never redirected, and the checks of an ID token that came straight from the token endpoint.

## Notes

Auth resolves identity only. Access control decisions are handled by `semitexa/authorization`.

## Docs

https://semitexa.com/docs/auth
