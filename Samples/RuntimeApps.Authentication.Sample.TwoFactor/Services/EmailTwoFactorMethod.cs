using Microsoft.AspNetCore.Identity;
using RuntimeApps.Authentication.Features.TwoFactor.Services;
using RuntimeApps.Authentication.Identity.Contracts;

namespace RuntimeApps.Authentication.Sample.TwoFactor.Services {
    /// <summary>
    /// Email as a second factor. The base class owns enrollment, code checking, attempt counting, replay protection and
    /// send throttling; this class only says where codes come from, whether the user has a confirmed email address, and
    /// how to deliver the code (here: print it to the console). Codes are produced by Identity's stock Email token provider, so they are never stored.
    /// </summary>
    public sealed class EmailTwoFactorMethod(
        IUserTwoFactorManager<IdentityUser<int>> twoFactorManager,
        IUserTokenManager<IdentityUser<int>> tokenManager): CodeDeliveryTwoFactorMethod<IdentityUser<int>>(twoFactorManager, tokenManager) {
        public override string Name => "email";

        // Must match the provider name passed to AddTwoFactorMethod<TMethod, TProvider>; startup fails otherwise.
        public override string TokenProvider => TokenOptions.DefaultEmailProvider;

        // Only a verified address can receive codes. An unconfirmed email never enrolls a user.
        protected override Task<bool> IsDestinationConfirmedAsync(IdentityUser<int> user, CancellationToken cancellationToken) =>
            Task.FromResult(user.EmailConfirmed && !string.IsNullOrWhiteSpace(user.Email));

        // Prints the code to the console so the sample runs without a mail server. A real method sends it by email or SMS and
        // must never log it; see the EmailVerification sample for a MailKit implementation. Program.cs stops this sample
        // outside Development.
        protected override Task DeliverAsync(IdentityUser<int> user, string code, CancellationToken cancellationToken) {
            Console.WriteLine();
            Console.WriteLine("=== Email (printed to the console, nothing is sent) ===");
            Console.WriteLine($"To:      {user.Email}");
            Console.WriteLine("Subject: Sign-in code");
            Console.WriteLine($"Code:    {code}");
            Console.WriteLine("=======================================================");
            return Task.CompletedTask;
        }
    }
}
