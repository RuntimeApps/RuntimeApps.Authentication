namespace RuntimeApps.Authentication.Features.Verification.Models {
    /// <summary>How a purpose wants its credential presented to the <c>IVerificationSender</c>.</summary>
    public sealed class VerificationDelivery {
        /// <summary>Plain codes: no token type, no handle, no URL.</summary>
        public static VerificationDelivery Default { get; } = new();

        /// <summary>Whether the credential is a code or a link token. Null leaves it unset.</summary>
        public VerificationTokenGeneratorType? TokenType { get; init; }

        /// <summary>When true the public handle is placed on the context so the sender can build a link.</summary>
        public bool IncludeHandle { get; init; }

        /// <summary>The frontend page that receives a link credential.</summary>
        public string FrontendUrl { get; init; }
    }
}
