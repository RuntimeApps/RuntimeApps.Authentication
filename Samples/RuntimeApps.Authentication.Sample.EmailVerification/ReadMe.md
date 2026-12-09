# Email verification sample
Every flow of `RuntimeApps.Authentication` that depends on an email message, with a real mail server: **registration**,
**forgot password**, **email change** (by the user and by an administrator) and the **email code as a second login factor**.
All messages are sent with [MailKit](https://github.com/jstedfast/MailKit). The sample uses `int` user keys, JWT and SQLite.

MailKit is referenced only by this sample. The library does not ship an email implementation: you implement
`IVerificationSender<TUser, TKey>` (and optionally `IEmailChangeNotifier<TUser>`) and register it.

## File descriptions

File | Usage
--- | ---
[Program](./Program.cs) | Verification services, forgot password, email change, two-factor with the email method, MailKit registration and the endpoint mapping.
[ApplicationDbContext](./ApplicationDbContext.cs) | Adds the verification request and two-factor challenge tables.
[Services/MailKitVerificationSender](./Services/MailKitVerificationSender.cs) | Sends registration, password reset and email change codes (or a reset link).
[Services/MailKitEmailChangeNotifier](./Services/MailKitEmailChangeNotifier.cs) | Tells the previous address that the email changed.
[Services/EmailTwoFactorMethod](./Services/EmailTwoFactorMethod.cs) | Sends the email second-factor code.
[Model/SmtpVerificationOptions](./Model/SmtpVerificationOptions.cs) | SMTP settings shared by all three classes.
[DevelopmentAdminSeeder](./DevelopmentAdminSeeder.cs) | Development only: creates one administrator so the admin email change can be tried.
[TwoFactorCleanupWorker](./TwoFactorCleanupWorker.cs) | Example scheduler for two-factor cleanup.

## Run it

1. Set the JWT signing key (32 or more random characters) and the development administrator's password, from this sample's folder:
   ```sh
   dotnet user-secrets set "Authentication:Jwt:SigningKey" "<a long random value>"
   dotnet user-secrets set "Seed:AdminPassword" "<a strong password>"
   ```
2. Start a mail server that accepts mail without TLS on `localhost:1025`, and open its inbox. For example Mailpit:
   `docker run --rm -p 1025:1025 -p 8025:8025 axllent/mailpit` (inbox at http://localhost:8025).
3. To use another server, change `Authentication:Verification:Smtp` (`Host`, `Port`, `SocketOptions`, `UserName`, `Password`,
   `FromAddress`) in user secrets or environment variables. Do not commit credentials.
4. Run the project. In Development it creates the SQLite database with `EnsureCreated` (real applications use EF Core
   migrations) and, when `Seed:AdminPassword` is set, an administrator `admin@example.com` (`Seed:AdminEmail`).

The commands use `https://localhost:7035`; add `-k` to curl if the development certificate is not trusted. JSON field names are case-insensitive.

## Walkthrough

### 1. Registration
```sh
curl -k -X POST https://localhost:7035/api/register -H "Content-Type: application/json" \
  -d '{"userInfo":{"userName":"alice@example.com","email":"alice@example.com"},"password":"Passw0rd!x"}'
```
The response has a `verificationHandle`; the code is in the mailbox. Confirm it (the result contains a token, `<token>` below):
```sh
curl -k -X POST https://localhost:7035/api/register/verify -H "Content-Type: application/json" \
  -d '{"verificationHandle":"<handle>","code":"<code>"}'
```
`POST /api/register/resend` with `{"verificationHandle":"..."}` sends a new code (60 second cooldown).

### 2. Forgot password
```sh
curl -k -X POST https://localhost:7035/api/forgot-password -H "Content-Type: application/json" -d '{"email":"alice@example.com"}'
curl -k -X POST https://localhost:7035/api/reset-password -H "Content-Type: application/json" \
  -d '{"verificationHandle":"<handle>","credential":"<code>","newPassword":"N3wPassw0rd!x"}'
```
The answer is the same whether or not the address has an account, so it cannot be used to find registered addresses.

### 3. Change your own email
Starting needs the current password (`EmailChangeOptions.RequireReauthentication`). The code goes to the **new** address:
```sh
curl -k -X POST https://localhost:7035/api/account/email/change -H "Authorization: Bearer <token>" -H "Content-Type: application/json" \
  -d '{"newEmail":"alice2@example.com","currentPassword":"N3wPassw0rd!x"}'
curl -k -X POST https://localhost:7035/api/account/email/change/verify -H "Authorization: Bearer <token>" -H "Content-Type: application/json" \
  -d '{"verificationHandle":"<handle>","code":"<code>"}'
```
The old address then receives a notice (no code or link in it). Every session of the account ends, so the old token stops
working and the user signs in again. Sign-in uses the user name, which follows the new email only when it was equal to the old one.

### 4. Change a user's email as an administrator
Sign in as the seeded administrator (`POST /api/login`), then:
```sh
curl -k -X PUT https://localhost:7035/api/admin/users/<userId>/email -H "Authorization: Bearer <admin token>" -H "Content-Type: application/json" \
  -d '{"newEmail":"alice3@example.com"}'
```
`204` on success. No code is sent to the new address because the administrator vouches for it; the old address gets the notice.

### 5. Email code as a second login factor
Setting up email 2FA needs a confirmed email and an enrolled method. Add the authenticator method first (see the
[two-factor sample](../RuntimeApps.Authentication.Sample.TwoFactor/ReadMe.md), sections 2 to 4); then `POST /api/login` answers `202` and
`POST /api/login/two-factor/send` with `{"challenge":"<handle>","method":"email"}` mails the code that
`POST /api/login/two-factor` accepts. The two-factor sample explains the whole flow.

## Things to know

- Run the mail server for every flow: without it sending fails and the request returns an error.
- The sample sender and notifier use the same SMTP options, and the SMTP defaults here (no TLS, no login) are for a local server only.
  Use TLS and secrets in production.
- Persist and share the ASP.NET Core Data Protection key ring across instances.
- The administrator seeding is for development; the `Admin` policy here is the role `Administrator`. Use a dedicated policy for email change in real applications.
