# Contributing

Thank you for considering a contribution to `RuntimeApps.Authentication`. This guide explains how the project is organized and what a good change looks like. For a security problem, do not open an issue; follow [SECURITY.md](SECURITY.md).

## Contents

- [Before you start](#before-you-start)
- [Repository layout](#repository-layout)
- [Build and test](#build-and-test)
- [Design principles](#design-principles)
- [Pull requests](#pull-requests)
- [Documentation](#documentation)
- [Tests](#tests)
- [Releases](#releases)

## Before you start

Open an issue before you start a larger change (a new feature, a new abstraction, a change to a public API or to an HTTP status code) so the approach can be discussed first. Small fixes, documentation corrections and tests can go straight to a pull request.

Check the existing issues and the [Changelog](CHANGELOG.md): the thing you want may be planned, or may have been decided against.

## Repository layout

| Folder | Content |
| --- | --- |
| `RuntimeApps.Authentication` | The library: features, Identity integration, endpoints and dependency injection. |
| `RuntimeApps.Authentication.EF` | Entity Framework Core stores and entity configurations. |
| `Tests/RuntimeApps.Authentication.Test` | The test project. |
| `Samples` | Runnable sample applications. See [Samples](docs/samples.md). |
| `docs` | Feature documentation. Start at the [index](docs/README.md). |

Inside the library, code is organized by feature:

- `Identity`: ASP.NET Core Identity integration and customization.
- `Features/<Feature>`: contracts, models and services of one feature.
- `Endpoints`: HTTP exposure (minimal API mapping) only.
- `DependencyInjection`: service registration and options.
- `Shared`: code that is really shared between features.

Keep HTTP concerns in `Endpoints`. A feature service should not depend on `HttpContext` or on endpoint types unless the feature is about HTTP.

## Build and test

You need the .NET 10 and .NET 11 SDKs; the library targets both and the tests and samples target .NET 11.

```
dotnet build
dotnet test --configuration Release
```

The continuous integration workflow (`.github/workflows/publish.yml`) builds the library for `net10.0` and runs the tests. Run the same before you open a pull request. Say in the pull request what you ran; do not claim a result you did not see.

## Design principles

These come first when a change is reviewed:

1. **Security.** Ask of every change: what can an unauthenticated user do, what can an authenticated but unauthorized user do, does it reveal that an account exists, can it be abused by repeated requests, can concurrent requests leave inconsistent state, can a token or code be reused, does it leak anything sensitive, and is the default safe for people who use the library without reading everything.
2. **Correctness.**
3. **Consistency** with the existing architecture and conventions.
4. **Maintainability.**
5. **Backward compatibility.**
6. **Testability** and developer experience.

More specifically:

- **Build on ASP.NET Core Identity.** Do not reimplement what Identity provides. Respect generic user and role types, custom stores and custom managers.
- **No abstraction for its own sake.** Add an interface when it is a real extension point with a real use. Do not add empty modules or interfaces for features that do not exist yet.
- **HTTP status codes and response bodies are public contract.** Do not change them casually, and never in a way that discloses whether an account exists. See [API conventions](docs/api-conventions.md).
- **Do not expose internals.** No exception messages, Identity errors that reveal internals, stack traces or database details in responses. Never log passwords, tokens or verification codes.
- **Support cancellation.** Pass `CancellationToken` through asynchronous operations and do not treat cancellation as a failure of the operation.
- **Safe defaults.** A feature that is risky when misconfigured should fail at startup, not at the first request.
- **Preserve public APIs.** Consider source and binary compatibility, dependency injection registrations, custom implementations, existing endpoint behavior, configuration, database schema and EF migrations. A breaking change needs a reason, a note in the [Changelog](CHANGELOG.md), migration guidance in [Upgrading](docs/upgrading.md), updated samples and tests.
- **No schema changes by surprise.** A change that needs a new table or column is a design decision; discuss it first.

## Pull requests

1. Fork the repository and create a branch from `main`. A descriptive name such as `feature/short-title` or `fix/short-title` helps. Do not commit to `main`.
2. Keep the change focused. Do unrelated refactoring in a separate pull request.
3. Write clear commit messages that say what changed and why.
4. Add or update tests, documentation and, when behavior changes, the relevant sample.
5. Add an entry under `Unreleased` in the [Changelog](CHANGELOG.md) for every user-visible change.
6. In the pull request description, give the context, a summary of the change, the design decisions, the security considerations, the breaking changes (if any) and how you verified it.

A maintainer will review it. Reviews classify findings by severity; correctness, security and compatibility problems must be resolved, while matters of taste are suggestions. Pull requests are merged by a maintainer.

## Documentation

Documentation is part of the change, not an afterthought.

- Each feature has one document `docs/<feature>.md` with the same sections: overview, requirements and dependencies, quick start, how it works and endpoints, notes for frontend developers, configuration, extensibility, security notes and related documents. Copy the shape of an existing feature document.
- Describe actual behavior: option names, defaults, status codes and response bodies must match the code. Read the code before you write the sentence.
- Link between documents with relative links and make sure the anchors exist.
- Examples must be minimal, correct and safe. Do not show hard-coded secrets, disabled validation or an unprotected management endpoint as a recommended pattern.
- Say what you have not verified. A snippet you did not build is not described as tested.
- Keep the [ReadMe](ReadMe.md) short; detail belongs in `docs`.

## Tests

The tests use xUnit (v3) and run on the Microsoft Testing Platform. Follow the style of the tests next to the code you change.

- Test observable behavior and contracts, not implementation details.
- For endpoints, check both the status code and the response body.
- For authentication features, write the negative tests first: invalid, expired, reused and cross-user tokens and codes; locked, unconfirmed and blocked accounts; unauthenticated and forbidden callers; duplicate and concurrent requests; cancellation.
- When you change dependency injection, test that the expected interfaces resolve to the right shared instances and lifetimes, and that custom registrations still win.

## Releases

Maintainers publish releases. Versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html), and the [Changelog](CHANGELOG.md) follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). The NuGet package is built and published by the workflow in `.github/workflows/publish.yml` when a tag is pushed.

By contributing you agree that your contribution is licensed under the [MIT License](LICENSE) of this project.
