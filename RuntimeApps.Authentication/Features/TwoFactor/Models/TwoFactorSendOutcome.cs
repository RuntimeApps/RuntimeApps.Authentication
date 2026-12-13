namespace RuntimeApps.Authentication.Features.TwoFactor.Models {
    /// <summary>The outcome of asking for a login code to be delivered. It deliberately says little about why a request was rejected.</summary>
    public enum TwoFactorSendOutcome {
        /// <summary>A code was handed to the delivery channel.</summary>
        Sent = 0,

        /// <summary>The challenge, method or account is not eligible. The reason is not reported, so the caller learns nothing about accounts.</summary>
        Rejected = 1,

        /// <summary>A send limit or cooldown applies; try again later.</summary>
        Throttled = 2
    }
}
