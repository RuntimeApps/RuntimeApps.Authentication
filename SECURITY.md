# Security policy

`RuntimeApps.Authentication` handles passwords, tokens and sessions, so security reports are taken seriously.

## Reporting a vulnerability

**Do not open a public issue for a security problem.**

Report it privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability** ([private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)).

Please include:

- the affected version and target framework;
- what you configured (session issuer, features enabled, any custom managers or stores);
- the steps to reproduce, ideally a minimal application or a failing test;
- what an attacker gains, and what they need first (an account, network position, a leaked token).

Do not include real user data, real credentials or production secrets.

You will get an acknowledgement and a status update as the report is triaged. A fix is released with a [changelog](CHANGELOG.md) entry that describes the problem and the affected versions; the reporter is credited unless they prefer not to be.

## Supported versions

Security fixes go into the latest major version. Upgrade guidance is in [Upgrading](docs/upgrading.md). Older major versions may receive a fix when the issue is severe and the change is small, but this is not guaranteed.

## Scope

In scope: the `RuntimeApps.Authentication` and `RuntimeApps.Authentication.EF` packages, for example:

- authentication or authorization bypass;
- account enumeration or other information disclosure through the library's endpoints;
- weaknesses in token, refresh token, cookie, verification code or two-factor handling;
- unsafe defaults that put an application using the library at risk;
- missing protection against replay, brute force or cross-site request forgery where the library claims to provide it.

Out of scope:

- the sample applications, which are demonstrations ([Samples](docs/samples.md#before-you-reuse-sample-code));
- problems in ASP.NET Core, ASP.NET Core Identity or other dependencies (report those to their owners; tell us if the library makes the impact worse);
- findings that depend on a deployment mistake that the documentation already warns about, such as mapping the user and role endpoints without authorization;
- denial of service by sheer volume of requests without a library-specific amplification;
- missing hardening that is documented as the application's responsibility.

## Documented limitations

The library is open about what it does and does not do. Before you report, check [Security](docs/security.md) and the "Security notes" section of the feature document. Known limitations are described there, among them:

- the user and role management endpoints rely on the `Administrator` role or the policy you pass, so their security is only as strong as that policy ([User and role management](docs/user-and-role-management.md#security-notes));
- the built-in rate limiter is per process and off by default ([Rate limiting](docs/rate-limiting.md));
- there are no two-factor recovery codes ([Two-factor authentication](docs/two-factor.md));
- role claim changes and role changes do not end existing sessions; access tokens keep the old role data until they expire ([Session revocation](docs/account-status-and-session-revocation.md)).

Reports about a documented limitation are still welcome when you can show that the documented behavior is more dangerous than described.

## Using the library safely

The most useful things an application can do are in [Security](docs/security.md): keep signing keys out of source control, apply `RequireAuthorization` to every management group, turn on rate limiting and an event sink in production, configure trusted origins for cookie sessions, and keep the Microsoft packages up to date.
