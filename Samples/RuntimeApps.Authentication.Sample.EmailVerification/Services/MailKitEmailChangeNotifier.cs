using MailKit.Net.Smtp;
using Microsoft.Extensions.Options;
using MimeKit;
using RuntimeApps.Authentication.Features.EmailChange.Contracts;
using RuntimeApps.Authentication.Features.EmailChange.Models;
using RuntimeApps.Authentication.Sample.EmailVerification.Model;

namespace RuntimeApps.Authentication.Sample.EmailVerification.Services {
    /// <summary>
    /// Tells the previous address that the account's email was changed, so a hijacked change does not go unnoticed. The
    /// library calls it after the change is saved and ignores (and logs) a failure. It reuses the SMTP options of the
    /// verification sender.
    /// </summary>
    public sealed class MailKitEmailChangeNotifier<TUser>(IOptions<SmtpVerificationOptions> options): IEmailChangeNotifier<TUser>
        where TUser : class {
        private readonly SmtpVerificationOptions _options = options?.Value ?? throw new ArgumentNullException(nameof(options));

        public async Task NotifyEmailChangedAsync(TUser user,
                                                  string previousEmail,
                                                  string newEmail,
                                                  EmailChangeInitiator initiator,
                                                  CancellationToken cancellationToken = default) {
            var message = new MimeMessage();
            message.From.Add(new MailboxAddress(_options.FromName, _options.FromAddress));
            message.To.Add(MailboxAddress.Parse(previousEmail));
            message.Subject = $"{_options.ApplicationName}: your email address was changed";
            // Do not include any code or link here: this goes to an address that is no longer the account's.
            message.Body = new TextPart("plain") {
                Text = $"The email address of your {_options.ApplicationName} account was changed to {newEmail} " +
                       $"{(initiator == EmailChangeInitiator.Administrator ? "by an administrator" : "by the account owner")}. " +
                       "All sessions were signed out. If you did not expect this, contact support."
            };

            using var client = new SmtpClient();
            await client.ConnectAsync(_options.Host, _options.Port, _options.SocketOptions, cancellationToken);
            if(!string.IsNullOrWhiteSpace(_options.UserName))
                await client.AuthenticateAsync(_options.UserName, _options.Password, cancellationToken);
            await client.SendAsync(message, cancellationToken);
            await client.DisconnectAsync(true, cancellationToken);
        }
    }
}
