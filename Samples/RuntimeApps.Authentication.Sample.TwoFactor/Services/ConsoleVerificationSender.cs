using RuntimeApps.Authentication.Features.Verification.Contracts;
using RuntimeApps.Authentication.Features.Verification.Models;
namespace RuntimeApps.Authentication.Sample.TwoFactor.Services {
    /// <summary>
    /// Prints every verification message to the console instead of sending it, so the sample can be run and tested
    /// without a mail server: copy the code from the console window into the next request.
    /// </summary>
    /// <remarks>
    /// This writes live credentials (codes and reset links) in clear text. It is for local development only, and
    /// Program.cs stops the application outside the Development environment. It uses Console.WriteLine rather than
    /// ILogger on purpose, so a code never reaches a configured logging provider. In a real application implement
    /// IVerificationSender with your delivery provider (see the EmailVerification sample for MailKit).
    /// </remarks>
    public sealed class ConsoleVerificationSender<TUser, TKey>: IVerificationSender<TUser, TKey>
        where TKey : IEquatable<TKey> {
        public Task SendAsync(VerificationCodeContext<TUser, TKey> context,
                              string code,
                              DateTimeOffset expiresAt,
                              CancellationToken cancellationToken = default) {
            ArgumentNullException.ThrowIfNull(context);
            ArgumentException.ThrowIfNullOrWhiteSpace(context.Destination);
            ArgumentException.ThrowIfNullOrWhiteSpace(code);

            var purpose = context.Purpose switch {
                VerificationPurpose.PasswordReset => "Password reset",
                VerificationPurpose.EmailChange => "Confirm new email address",
                _ => "Verification code"
            };
            var isLink = context.Purpose == VerificationPurpose.PasswordReset &&
                         context.TokenGeneratorType == VerificationTokenGeneratorType.Link;

            Console.WriteLine();
            Console.WriteLine("=== Email (printed to the console, nothing is sent) ===");
            Console.WriteLine($"To:      {context.Destination}");
            Console.WriteLine($"Subject: {purpose}");
            Console.WriteLine(isLink
                ? $"Link:    {context.CreateVerificationUrl(code)}"
                : $"Code:    {code}");
            Console.WriteLine($"Expires: {expiresAt:O}");
            Console.WriteLine("=======================================================");
            return Task.CompletedTask;
        }
    }
}
