namespace RuntimeApps.Authentication.Features.EmailChange.Models {
    public sealed class EmailChangeVerificationResponse {
        /// <summary>
        /// A generic client-facing message. It deliberately does not say whether the address can be used, whether another
        /// account holds it, or whether a message was sent.
        /// </summary>
        public string Message { get; init; } = "If this email address can be used, check its inbox for a verification message.";

        public string VerificationHandle { get; init; }

        public DateTimeOffset ExpiresAt { get; init; }
    }
}
