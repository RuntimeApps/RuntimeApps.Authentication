# Extensibility

This document lists every interface you can implement or replace, what it is responsible for, what the library registers by default, and how to register yours. Each feature document describes its own interfaces in more detail and links back here.

Most applications replace only a few of them. The ones you are most likely to need are marked in the [short list](#the-interfaces-most-applications-implement).

## Contents

- [How to replace a service](#how-to-replace-a-service)
- [The interfaces most applications implement](#the-interfaces-most-applications-implement)
- [Interfaces by feature](#interfaces-by-feature)
- [Examples](#examples)

## How to replace a service

The library registers its defaults with `TryAdd`, so **a service you register first is kept and the library's default is skipped**. Register your implementation before the call that would add the default:

```cs
// Your implementation first...
builder.Services.AddScoped<IAccountStatusPolicy<AppUser>, AppAccountStatusPolicy>();

// ...then the library. Its default for IAccountStatusPolicy<AppUser> is skipped.
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddRuntimeAppsAuthentication<AppUser, IdentityRole, string>();
```

A few seams use a dedicated builder method, and behave differently:

| Seam | How to add it | Behavior |
| --- | --- | --- |
| User mapper | `AddUserMapper<TDto, TMapper>()`, `AddUserMapper<TDto>(toDto, toUser)`, `AddDefaultUserMapper<TDto>()` | Registering a mapper for a DTO replaces any earlier one for that DTO, so the last call wins. |
| User manager | `AddUserManager<TManager>()` | Your manager must derive from `RuntimeAppsUserManager<TUser>`. All the focused manager interfaces then resolve to your instance. |
| Two-factor methods | `AddTwoFactorMethod<TMethod>()` or `AddTwoFactorMethod<TMethod, TProvider>(providerName)` | You can add several. Names must be unique. |
| Authentication event sinks | `AddAuthenticationEventSink<TSink>()` | You can add several; each receives every event. |
| External login providers | `AddGoogle...`, `AddFacebook...`, `AddMicrosoft...`, or `AddExternalLoginProvider<TProvider>()` for your own | One provider per name. A provider registered by hand, without `AddExternalLoginProvider`, fails startup. A custom provider must set `EmailTrustMode` on its result. See [External login](external-login.md#custom-providers). |
| Verification purpose handlers | Register an `IVerificationPurposeHandler<TUser, TKey>` **after** `AddVerificationServices` | When two handlers share a purpose, the last one registered is used. |
| Session issuers | `UseJwt` or `AddCookieSession` | A conflicting issuer for the same user type is refused at startup. |

Some services have no default, and you must register one before the feature works: `IVerificationSender` (it sends the email or SMS), and a store for each feature that persists data (the EF package provides them). The application refuses to start when a feature's required service is missing.

## The interfaces most applications implement

| Interface | Why you would implement it | Feature |
| --- | --- | --- |
| `IVerificationSender<TUser, TKey>` | Deliver verification codes by your email or SMS provider. **Required** for registration, forgot password and email change. | [Verification](verification.md) |
| `IUserMapper<TUser, TUserDto>` | Return your own DTO shape from the endpoints. | [Identity integration](identity-integration.md) |
| `IAccountStatusPolicy<TUser>` | Add your own sign-in rules, such as a disabled flag or a pending deletion. | [Account status and session revocation](account-status-and-session-revocation.md) |
| `IAuthenticationEventSink` | Record security events in your audit log or telemetry. | [Authentication events](authentication-events.md) |
| `ITwoFactorMethod<TUser>` | Add an email or SMS second factor (a base class does most of the work). | [Two-factor authentication](two-factor.md) |
| `IAuthenticationRateLimiter` | Share rate-limit counters between instances (for example in Redis). | [Rate limiting](rate-limiting.md) |
| `IEmailChangeNotifier<TUser>` | Tell the previous address that the email changed. | [Email change](email-change.md) |
| `IExternalLoginEmailTrustPolicy<TUser>` | Decide which providers' email addresses you trust. | [External login](external-login.md) |

## Interfaces by feature

Every interface is in the `Features/<Feature>/Contracts` folder of the `RuntimeApps.Authentication` package, except the Identity wrappers, which are in `Identity/Contracts`. "Default" is what the library registers when you do not.

### Identity integration

| Interface | Responsibility | Default |
| --- | --- | --- |
| `IUserManager<TUser>` | Create, update, delete and find users. | `RuntimeAppsUserManager<TUser>` |
| `IUserClaimManager<TUser>`, `IUserEmailManager<TUser>`, `IUserLockoutManager<TUser>`, `IUserLoginManager<TUser>`, `IUserPasswordManager<TUser>`, `IUserPhoneNumberManager<TUser>`, `IUserRoleManager<TUser>`, `IUserSecurityStampManager<TUser>`, `IUserTokenManager<TUser>`, `IUserTwoFactorManager<TUser>` | One focused area of user management each, so a service depends only on what it uses. All resolve to the same scoped `RuntimeAppsUserManager<TUser>` instance as `IUserManager<TUser>` and `UserManager<TUser>`. | `RuntimeAppsUserManager<TUser>` |
| `ISignInManager<TUser>` | Password and external sign-in checks (`CanSignInAsync` and friends). Kept separate from user management. | `RuntimeAppsSignInManager<TUser>` |
| `IRoleManager<TRole>` | Role management. | `RuntimeAppsRoleManager<TRole>` |
| `IUserMapper<TUser, TUserDto>` | Convert the user entity to the DTO the API returns (`ToDto`) and the registration DTO back to an entity (`ToUser`). | `DefaultIdentityUserMapper` for `IdentityUserDto<TKey>`; you register others. |
| `IJwtProvider<TUser>` | Create a signed JWT for a user. | `JwtProvider<TUser, TKey>` (added by `UseJwt`) |

### Authentication sessions

| Interface | Responsibility | Default |
| --- | --- | --- |
| `IUserAccountService<TUser>` | Password login, external login and completing a registration; produces the session. | `UserAccountService<TUser, TKey>` |
| `IAuthenticationSessionIssuer<TUser>` | Turns a signed-in user into a session: a JWT or a cookie. `Mode` says which. | `JwtAuthenticationSessionIssuer` or `CookieAuthenticationSessionIssuer` |

### Refresh tokens

| Interface | Responsibility | Default |
| --- | --- | --- |
| `IRefreshTokenService<TKey>` | Create, rotate and revoke sessions. | `RefreshTokenService<TUser, TKey>` |
| `IRefreshTokenStore<TKey>` | Persist refresh tokens. `TryRotateAsync` **must be atomic**: consume the old token and persist its replacement as one step. | EF store (`AddEfRefreshTokenStore`) |
| `IRefreshTokenCleanupStore<TKey>` | Optional capability of a store: delete inactive records in batches. | EF store |
| `IRefreshTokenCleanupService<TKey>` | Run one bounded cleanup batch. You schedule it. | `RefreshTokenCleanupService<TKey>` |

### Account status and session revocation

| Interface | Responsibility | Default |
| --- | --- | --- |
| `IAccountStatusPolicy<TUser>` | One decision about whether an account may sign in or keep a session, for every purpose (password login, external login, second step, refresh, session validation). Returns `Allowed`, `Temporary` or `Permanent`. | `DefaultAccountStatusPolicy<TUser, TKey>` |
| `ISessionRevocationService<TUser>` | The single place that ends sessions: revokes refresh tokens and rotates the security stamp. | `SessionRevocationService<TUser, TKey>` |

### Verification

| Interface | Responsibility | Default |
| --- | --- | --- |
| `IVerificationWorkflowService<TUser, TKey>` | Start, resend and verify a verification request. | `VerificationWorkflowService<TUser, TKey>` |
| `IVerificationSender<TUser, TKey>` | Deliver the code. | **None. You must register one.** |
| `IVerificationRequestStore<TKey>` | Persist requests. Every state-changing method **must be atomic** to prevent replay and races. | EF store (`AddVerificationRequestStore`) |
| `IVerificationCodeGenerator<TUser, TKey>` | Generate the code. | `RandomVerificationCodeGenerator` |
| `IVerificationCodeVerifier<TKey>` | Create and check the stored verifier for a code. | `DataProtectionVerificationCodeVerifier<TKey>` |
| `IVerificationPurposeHandler<TUser, TKey>` | Everything that differs between purposes (registration, password reset, email change, or your own). | One handler per built-in purpose |

### Registration

| Interface | Responsibility | Default |
| --- | --- | --- |
| `IRegistrationService<TUser, TKey>` | Register, verify and resend a registration. | `RegistrationService<TUser, TKey>` |

### Forgot password

| Interface | Responsibility | Default |
| --- | --- | --- |
| `IForgotPasswordService<TUser, TKey>` | Request a reset and apply the new password. | `ForgotPasswordService<TUser, TKey>` |
| `IForgotPasswordVerificationWorkflow<TUser, TKey>` | Extra verification capability used by recovery (check a credential without consuming it). | `VerificationWorkflowService<TUser, TKey>` |

### Email change

| Interface | Responsibility | Default |
| --- | --- | --- |
| `IEmailChangeService<TUser>` | Start, verify and resend a user's email change, and set an email as an administrator. | `EmailChangeService<TUser, TKey>` |
| `IEmailChangeNotifier<TUser>` | Optional. Tells the previous address about the change. Best-effort: a failure never undoes the change. | **None** |

### External login

| Interface | Responsibility | Default |
| --- | --- | --- |
| `IExternalLoginProvider<TUser>` | Validate a provider token and return the identity. `Provider` is the name clients send. `LoginInfo.ProviderKey` must be the provider's stable subject id. | Google, Facebook and Microsoft providers. Add your own with `AddExternalLoginProvider<TProvider>()`. |
| `IExternalLoginService<TUser>` | Resolve a local account for a validated identity, link, unlink and list logins. | `ExternalLoginService<TUser, TKey>` |
| `IExternalLoginEmailTrustPolicy<TUser>` | Decide whether a provider's email is trusted enough to link to an existing account. | `DefaultExternalLoginEmailTrustPolicy<TUser>`. It trusts a custom provider only when the provider sets `EmailTrustMode` to `Always`. |

### Two-factor authentication

| Interface | Responsibility | Default |
| --- | --- | --- |
| `ITwoFactorMethod<TUser>` | One second factor. It answers only "can this user use me" and "is this code valid"; the framework owns attempt counting, lockout, replay protection and throttling. | Authenticator app (`AuthenticatorTwoFactorMethod`). Email and SMS are added by you. |
| `ITwoFactorLoginService<TUser>` | The second login step: begin, send a code and complete. | `TwoFactorLoginService<TUser, TKey>` |
| `ITwoFactorManagementService<TUser>` | Status, setup, confirmation, disable and administrator reset. | `TwoFactorManagementService<TUser, TKey>` |
| `ITwoFactorChallengeStore<TKey>` | Persist challenges and the used-code ledger. State changes **must be atomic**. | EF store (`AddTwoFactorChallengeStore`) |
| `ITwoFactorCodeHasher` | Hash used codes for the ledger. Deterministic, at most 64 characters. | `TwoFactorCodeHasher` (SHA-256) |
| `ITwoFactorCleanupService<TKey>` | Run one bounded cleanup batch. You schedule it. | `TwoFactorCleanupService<TKey>` |

### Rate limiting

| Interface | Responsibility | Default |
| --- | --- | --- |
| `IAuthenticationRateLimiter` | Count attempts against the public endpoints and decide whether one may proceed. Must be safe for concurrent use, must not throw for unknown policy names, and must bound memory for the subject. | `InProcessAuthenticationRateLimiter` (added by `AddAuthenticationRateLimiter`) |

### Authentication events

| Interface | Responsibility | Default |
| --- | --- | --- |
| `IAuthenticationEventSink` | Receive events. Best-effort delivery within a time limit; must honor the cancellation token and must not block a thread. | **None.** Without a sink, nothing is published. |
| `IAuthenticationEventPublisher` | Deliver an event to every sink. Use it to publish your own events. | Added by `AddAuthenticationEvents` |

## Examples

### A sign-in rule: `IAccountStatusPolicy`

Deny accounts you have disabled, and keep the library's checks for everything else:

```cs
public class AppAccountStatusPolicy(
    DefaultAccountStatusPolicy<AppUser, string> defaults) : IAccountStatusPolicy<AppUser> {

    public async Task<AccountStatusResult> EvaluateAsync(
        AppUser user, AccountStatusPurpose purpose, CancellationToken cancellationToken = default) {
        if(user?.IsDisabled == true)
            return AccountStatusResult.Permanent("disabled");   // the reason goes to logs and events, never to the client

        return await defaults.EvaluateAsync(user, purpose, cancellationToken);
    }
}
```

Register it before the library, and register the default type it wraps:

```cs
builder.Services.AddScoped<DefaultAccountStatusPolicy<AppUser, string>>();
builder.Services.AddScoped<IAccountStatusPolicy<AppUser>, AppAccountStatusPolicy>();
```

### Sending a code: `IVerificationSender`

```cs
public class EmailVerificationSender : IVerificationSender<IdentityUser, string> {
    private readonly IEmailService _email;   // your mail client
    public EmailVerificationSender(IEmailService email) => _email = email;

    public Task SendAsync(
        VerificationCodeContext<IdentityUser, string> context, string code,
        DateTimeOffset expiresAt, CancellationToken cancellationToken = default) =>
        _email.SendAsync(context.Destination, "Your verification code", $"Your code is {code}", cancellationToken);
}

builder.Services.AddScoped<IVerificationSender<IdentityUser, string>, EmailVerificationSender>();
```

Do not log the code. The [email verification sample](../Samples/RuntimeApps.Authentication.Sample.EmailVerification/) shows a MailKit sender.

### Recording events: `IAuthenticationEventSink`

```cs
public class LoggingEventSink(ILogger<LoggingEventSink> logger) : IAuthenticationEventSink {
    public Task PublishAsync(AuthenticationEvent authenticationEvent, CancellationToken cancellationToken) {
        logger.LogInformation("{Event} {Outcome} for {Subject}",
            authenticationEvent.Name, authenticationEvent.Outcome, authenticationEvent.SubjectUserId);
        return Task.CompletedTask;
    }
}

// after AddAuthenticationEvents(...)
.AddAuthenticationEventSink<LoggingEventSink>(ServiceLifetime.Singleton)
```

### Your own DTO: `IUserMapper`

```cs
.AddUserMapper<AppUserDto>(
    toDto: user => new AppUserDto { Id = user.Id, UserName = user.UserName, Email = user.Email, DisplayName = user.DisplayName },
    toUser: dto => new AppUser { UserName = dto.UserName, Email = dto.Email, DisplayName = dto.DisplayName })
```

Or implement `IUserMapper<AppUser, AppUserDto>` in a class (with a mapping library if you prefer) and register it with `AddUserMapper<AppUserDto, AppUserMapper>()`.

### An email or SMS second factor

Derive from `CodeDeliveryTwoFactorMethod<TUser>`, which already handles enrollment, code generation and checking through an Identity token provider. You supply the method `Name`, the `TokenProvider` name, `IsDestinationConfirmedAsync` and `DeliverAsync`, then register it with `AddTwoFactorMethod<TMethod, TProvider>(providerName)`. The steps are in [Two-factor authentication](two-factor.md), and the [two-factor sample](../Samples/RuntimeApps.Authentication.Sample.TwoFactor/) shows a complete email method.
