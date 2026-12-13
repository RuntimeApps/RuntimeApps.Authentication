using MailKit.Net.Smtp;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using MimeKit;
using RuntimeApps.Authentication.Features.TwoFactor.Services;
using RuntimeApps.Authentication.Identity.Contracts;
using RuntimeApps.Authentication.Sample.EmailVerification.Model;

namespace RuntimeApps.Authentication.Sample.EmailVerification.Services {
    /// <summary>
    /// Email as a second factor. The base class owns enrollment, code checking, attempt counting, replay protection and
    /// send throttling; this class only says where codes come from, whether the user has a confirmed email address, and
    /// how to send the message. Codes are produced by Identity's stock Email token provider, so they are never stored.
    /// </summary>
    public sealed class EmailTwoFactorMethod(
        IUserTwoFactorManager<IdentityUser<int>> twoFactorManager,
        IUserTokenManager<IdentityUser<int>> tokenManager,
        IOptions<SmtpVerificationOptions> smtpOptions): CodeDeliveryTwoFactorMethod<IdentityUser<int>>(twoFactorManager, tokenManager) {
        private readonly SmtpVerificationOptions _smtp = smtpOptions.Value;

        public override string Name => "email";

        // Must match the provider name passed to AddTwoFactorMethod<TMethod, TProvider>; startup fails otherwise.
        public override string TokenProvider => TokenOptions.DefaultEmailProvider;

        // Only a verified address can receive codes. An unconfirmed email never enrolls a user.
        protected override Task<bool> IsDestinationConfirmedAsync(IdentityUser<int> user, CancellationToken cancellationToken) =>
            Task.FromResult(user.EmailConfirmed && !string.IsNullOrWhiteSpace(user.Email));

        protected override async Task DeliverAsync(IdentityUser<int> user, string code, CancellationToken cancellationToken) {
            var message = new MimeMessage();
            message.From.Add(new MailboxAddress(_smtp.FromName, _smtp.FromAddress));
            message.To.Add(MailboxAddress.Parse(user.Email));
            message.Subject = $"{_smtp.ApplicationName} sign-in code";
            // Never log the code. The base class's codes stay valid for several minutes.
            message.Body = new TextPart("plain") {
                Text = $"Your sign-in code is: {code}\nIf you did not try to sign in, change your password."
            };

            using var client = new SmtpClient();
            await client.ConnectAsync(_smtp.Host, _smtp.Port, _smtp.SocketOptions, cancellationToken);
            if(!string.IsNullOrWhiteSpace(_smtp.UserName))
                await client.AuthenticateAsync(_smtp.UserName, _smtp.Password, cancellationToken);
            await client.SendAsync(message, cancellationToken);
            await client.DisconnectAsync(true, cancellationToken);
        }
    }
}
