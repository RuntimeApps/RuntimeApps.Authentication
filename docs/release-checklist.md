# Release checklist

For maintainers. It records what a release supports, what it does not do, and the steps to publish it. Update it for each major version.

## Compatibility (3.0)

| Item | Support |
| --- | --- |
| Target frameworks | `net10.0`, `net11.0` |
| Tests in CI | `net11.0` only. The `net10.0` libraries are built but not tested. |
| Database providers tested | SQLite. SQL Server is used by some samples but not by the tests. Other providers are not tested. |
| Identity tables | Unchanged from 2.x. |
| New tables | Only for the features you enable. You create the migrations. See [Entity Framework Core](entity-framework.md). |
| Source and binary compatibility with 2.x | Breaking. See [Upgrading](upgrading.md). |

## Known limitations

- The built-in rate limiter is per process and off by default. See [Rate limiting](rate-limiting.md).
- Timing differences can still reveal whether an account exists. See [Account enumeration](security.md#account-enumeration).
- There are no two-factor recovery codes. See [Two-factor authentication](two-factor.md).
- Role and role claim changes do not end existing sessions by default. See [Account status and session revocation](account-status-and-session-revocation.md).
- There are no breached-password checks. Add one as an `IPasswordValidator<TUser>`.
- The code snippets in [Upgrading](upgrading.md) are not compiled by CI.

## Before tagging

- [ ] CI is green on `main`.
- [ ] `dotnet build -c Release` succeeds for the whole solution, including the samples.
- [ ] `dotnet pack -c Release` output has the readme, license, XML documentation and both target frameworks.
- [ ] [Changelog](../CHANGELOG.md) has the version, the release date and the compare link.
- [ ] [Upgrading](upgrading.md) covers every breaking change.
- [ ] The compatibility table and known limitations above are current.

## Publishing

- [ ] Create the tag on `main` as the bare version number, for example `3.0.0` (no `v`). Pushing it publishes both packages to NuGet, and a published version cannot be replaced.
- [ ] Check both package pages on nuget.org.
- [ ] Create the GitHub release from the changelog entry.
