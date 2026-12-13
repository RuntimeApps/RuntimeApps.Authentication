namespace RuntimeApps.Authentication.Features.EmailChange.Models {
    /// <summary>Options of the self-service email change.</summary>
    public sealed class EmailChangeOptions {
        /// <summary>
        /// When <c>true</c> (the default) starting a change needs fresh proof of control: the current password, or a fresh
        /// token of a linked provider. When <c>false</c> a valid access token or session is enough to start it.
        /// </summary>
        /// <remarks>
        /// The new address still has to be verified with a code before the email changes, and a locked account is still
        /// refused. But without re-authentication anyone holding a stolen token who also controls an inbox can move the
        /// account to it and then recover the password. Turn this off only when the application accepts that risk (for
        /// example accounts that have no password and no linked provider to prove control with).
        /// </remarks>
        public bool RequireReauthentication { get; set; } = true;
    }
}
