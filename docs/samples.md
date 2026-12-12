# Samples

The `Samples` folder holds runnable applications. Each one shows a part of the library and has its own `ReadMe.md` with a file-by-file description. Read the sample next to the feature document it belongs to.

> The samples are demonstrations. They use development settings, seeded demo data and console output instead of real email. Do not deploy them as they are. See [Before you reuse sample code](#before-you-reuse-sample-code).

## Contents

- [Which sample to open](#which-sample-to-open)
- [What you need](#what-you-need)
- [Running a sample](#running-a-sample)
- [Sample reference](#sample-reference)
- [Before you reuse sample code](#before-you-reuse-sample-code)
- [Related](#related)

## Which sample to open

| You want to | Open | Feature document |
| --- | --- | --- |
| See most features working together | [Basic](../Samples/RuntimeApps.Authentication.Sample/) | [Authentication sessions](authentication-sessions.md), [Registration](registration.md), [External login](external-login.md), [Rate limiting](rate-limiting.md), [Authentication events](authentication-events.md) |
| Send real email for registration, password reset, email change and email codes | [Email verification](../Samples/RuntimeApps.Authentication.Sample.EmailVerification/) | [Verification](verification.md), [Forgot password](forgot-password.md), [Email change](email-change.md) |
| Add an authenticator app or email code as a second step | [Two-factor](../Samples/RuntimeApps.Authentication.Sample.TwoFactor/) | [Two-factor authentication](two-factor.md) |
| Use cookies instead of JWT, with refresh | [Cookie authentication](../Samples/RuntimeApps.Authentication.Sample.CookieAuthentication/) | [Cookie sessions](cookie-sessions.md), [Refresh tokens](refresh-tokens.md) |
| Protect management endpoints with roles | [Role authorize](../Samples/RuntimeApps.Authentication.Sample.RoleAuthorize/) | [User and role management](user-and-role-management.md) |
| Protect management endpoints with claims | [Claim authorize](../Samples/RuntimeApps.Authentication.Sample.ClaimAuthorize/) | [User and role management](user-and-role-management.md) |
| Use your own user or role classes | [Custom model](../Samples/RuntimeApps.Authentication.Sample.CustomModel/) | [Identity integration](identity-integration.md) |
| Add your own validators | [Custom validation](../Samples/RuntimeApps.Authentication.Sample.CustomValidation/) | [Identity integration](identity-integration.md) |
| Replace the Entity Framework stores | [Custom store](../Samples/RuntimeApps.Authentication.Sample.CustomStore/) | [Identity integration](identity-integration.md), [Entity Framework Core](entity-framework.md) |
| Add a claim to issued tokens | [Custom claim](../Samples/RuntimeApps.Authentication.Sample.CustomClaim/) | [JWT](jwt.md) |

## What you need

- A .NET 11 SDK. All samples target `net11.0`.
- A database. The newer samples (Basic, Email verification, Two-factor) use SQLite and need nothing installed. The older samples (Role authorize, Claim authorize, Cookie authentication, Custom model, Custom validation, Custom claim) use SQL Server and read the connection string `DefaultConnection`. Custom store keeps its data in memory.
- A signing key for JWT. It is never checked in; set it with user secrets or an environment variable.
- For the Email verification sample, a mail server. A local test server such as Mailpit works; the sample's `ReadMe.md` has the command.

## Running a sample

1. Open a terminal in the sample's folder.
2. Set the secrets that the sample asks for. The configuration key differs between samples:

   | Samples | Signing key setting |
   | --- | --- |
   | Basic, Email verification, Two-factor | `Authentication:Jwt:SigningKey` |
   | The older samples | `Jwt:Key` |

   ```
   dotnet user-secrets set "Authentication:Jwt:SigningKey" "<a random string of at least 32 characters>"
   ```

   The Email verification sample also reads `Seed:AdminPassword`, which creates a development administrator when set.
3. Run it:

   ```
   dotnet run
   ```
4. Call the endpoints with Swagger (where the sample enables it), or follow the `curl` examples in the sample's `ReadMe.md`. Development builds also print outgoing verification messages to the console in the samples that do not send real email.

If the application fails at startup, read the message. The library validates its configuration at startup (see [JWT](jwt.md)) and names the setting that is missing or unsafe.

## Sample reference

| Sample | Database | Notes |
| --- | --- | --- |
| Basic | SQLite, created with `EnsureCreated` | Connection string `Authentication`, default `authentication.db`. Registration with verification, forgot password, Google/Facebook/Microsoft login, rate limiting, an event sink that writes structured logs. |
| Email verification | SQLite, `EnsureCreated` | Connection string `Authentication`. Uses MailKit through `IVerificationSender` and `IEmailChangeNotifier`; MailKit is referenced by the sample only, not by the library. Seeds a development administrator for the administrator email change. |
| Two-factor | SQLite, `EnsureCreated` | Authenticator app plus an email code method that prints codes to the console, a challenge store and a cleanup worker. |
| Cookie authentication | SQL Server, migrations | Cookie sessions with refresh tokens. Run the migrations before using the refresh endpoints. |
| Role authorize | SQL Server | Roles `UserManager`, `UserViewer` and `OtherRole`; each group of endpoints has its own `RequireAuthorization`. |
| Claim authorize | SQL Server | A `UserManager` claim with five values and one policy per area. |
| Custom model | SQL Server | A custom user, DTO and role, and a user mapper. |
| Custom validation | SQL Server | User and password validators. |
| Custom store | In memory | Stores keyed by name; a pattern for your own database or ORM. |
| Custom claim | SQL Server, migrations | A `UserClaimsPrincipalFactory` that adds claims to the token. |

The older samples were written for earlier versions of the library. They are kept to show their topic, and their `ReadMe.md` files are shorter than those of the newer samples. When a sample and a feature document disagree, the feature document and the library source are the reference; please [open an issue](https://github.com/RuntimeApps/RuntimeApps.Authentication/issues) about the difference.

## Before you reuse sample code

- **Secrets.** Samples read the signing key and passwords from configuration. Keep real values in a secret store, not in `appsettings.json`.
- **Database creation.** `EnsureCreated` is for demos. Use EF Core migrations in a real application. See [Entity Framework Core](entity-framework.md).
- **Seeded users.** Samples create demo users and roles (for example an administrator). Do not seed fixed credentials in production.
- **Authorization.** The user and role endpoints require the `Administrator` role unless you pass a policy name. The role and claim samples register named policies and pass them to the endpoints. See [User and role management](user-and-role-management.md#security-notes).
- **Email.** Console output replaces email in most samples. Verification codes are secrets; do not log them in production.
- **Rate limiting, events and trusted origins** are off or minimal in some samples. Turn on what your deployment needs: [Rate limiting](rate-limiting.md), [Authentication events](authentication-events.md), [Cookie sessions](cookie-sessions.md).

## Related

- [ReadMe](../ReadMe.md): quick start and the list of samples.
- [Documentation index](README.md): every feature document in reading order.
- [Upgrading](upgrading.md): moving an application between versions.
