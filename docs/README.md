# RuntimeApps.Authentication documentation

This is the documentation index. Start with the [main ReadMe](../ReadMe.md) for what the library is and a quick start, then read the feature documents below in the order that fits your project.

Every feature is opt-in. Read only the documents for the features you use.

## Reading order

Each document builds on the ones above it. A later document links to the earlier ones it depends on.

| Step | Group | Document | Read it when |
| --- | --- | --- | --- |
| 1 | Foundations | [Identity integration](identity-integration.md) | Always. It explains the managers, the user mapper and custom user types. |
| 1 | Foundations | [Entity Framework Core](entity-framework.md) | You store data with EF Core (most projects). |
| 1 | Foundations | [Authentication sessions](authentication-sessions.md) | Always. It describes login and what a session is. |
| 2 | Choose a credential | [JWT](jwt.md) | Your clients send a bearer token. |
| 2 | Choose a credential | [Cookie sessions](cookie-sessions.md) | Your clients use a browser cookie. Read this instead of JWT, or alongside it if you support both. |
| 3 | Keep sessions alive and safe | [Refresh tokens](refresh-tokens.md) | You want long sessions with short-lived access tokens. |
| 3 | Keep sessions alive and safe | [Account status and session revocation](account-status-and-session-revocation.md) | You need to block accounts or end sessions. Later documents refer to it. |
| 4 | Account lifecycle | [Verification](verification.md) | You use registration, password reset or email change. They share this workflow. |
| 4 | Account lifecycle | [Registration](registration.md) | Users create their own accounts. |
| 4 | Account lifecycle | [Forgot password](forgot-password.md) | Users can recover their own password. |
| 4 | Account lifecycle | [Email change](email-change.md) | Users or administrators change an email address. |
| 4 | Account lifecycle | [Account management](account-management.md) | Signed-in users manage their own account. |
| 5 | More ways to sign in | [External login](external-login.md) | You support Google, Facebook or Microsoft sign-in. |
| 5 | More ways to sign in | [Two-factor authentication](two-factor.md) | You require a second login step. |
| 6 | Harden and observe | [Rate limiting](rate-limiting.md) | Always recommended for a public API. |
| 6 | Harden and observe | [Authentication events](authentication-events.md) | You need an audit trail or security metrics. |
| 7 | Administration | [User and role management](user-and-role-management.md) | You manage users, roles and claims through the API. |

A typical API uses steps 1 and 2, then adds registration and rate limiting, and the rest as the product needs them.

## Cross-cutting documents

| Document | Contents |
| --- | --- |
| [Endpoint mapping](endpoint-mapping.md) | Every `Map...Api` method with its routes and namespace, and how to expose only some endpoints. |
| [API conventions](api-conventions.md) | The shared error format, validation errors, status codes, `429` and `Retry-After`, and cancellation. Feature documents link here instead of repeating it. |
| [Security](security.md) | The secure defaults, account enumeration, and what stays your responsibility. |
| [Extensibility](extensibility.md) | A catalog of every interface you can implement or replace, with links to the feature that owns it. |
| [Upgrading](upgrading.md) | Migration steps between versions. |
| [Samples](samples.md) | What each sample shows and how to run it. |
| [Changelog](../CHANGELOG.md) | What changed in each release. |
| [Release checklist](release-checklist.md) | For maintainers: compatibility, known limitations and publishing steps. |

## How each feature document is organized

Every feature document uses the same sections, so you can jump to what you need:

1. **Overview**: what the feature does, and when to use it.
2. **Requirements and dependencies**: the packages and other features it needs, with links.
3. **Quick start**: the registration and mapping code, and anything you must provide yourself.
4. **Endpoints**: each route, who may call it, the request and the responses.
5. **Notes for frontend developers**: the flow a client must implement and the responses it must handle.
6. **Configuration**: every option, its default and what it changes.
7. **Extensibility**: the interfaces you can implement, and what each is responsible for.
8. **Security notes**: points that matter for this feature.
9. **Related**: the matching sample and links to related documents.

## Conventions used in the documents

- Code uses `IdentityUser` with a `string` key. Replace the types with your own `TUser`, `TRole` and `TKey` where the document says so.
- Endpoint routes are shown relative to the route group you map them under. In the examples this is `api`, so `login` is `/api/login`.
- JSON examples use the default ASP.NET Core camelCase naming and may omit fields that are not relevant.
