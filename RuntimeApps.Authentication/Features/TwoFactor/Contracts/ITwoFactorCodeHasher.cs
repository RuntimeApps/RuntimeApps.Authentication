namespace RuntimeApps.Authentication.Features.TwoFactor.Contracts {
    /// <summary>
    /// Computes the value stored in the used-code ledger so raw codes are never persisted. The default implementation
    /// (<c>TwoFactorCodeHasher</c>) is SHA-256; replace it, for example with a keyed hash, by registering your own
    /// implementation before <c>AddTwoFactor</c>.
    /// </summary>
    /// <remarks>
    /// An implementation must be deterministic for the same inputs, must produce different output for different
    /// combinations of user, method and code (including inputs that differ only in where a delimiter falls), and must
    /// return at most 64 characters, which is the width of the ledger column. Changing the algorithm on a running system
    /// only stops recognizing codes recorded before the change, which expire within <c>UsedCodeRetention</c>.
    /// </remarks>
    public interface ITwoFactorCodeHasher {
        /// <summary>Hashes the user key, method name and already-normalized code. None of the arguments may be empty.</summary>
        string Compute(string userKey, string method, string code);
    }
}
