using RuntimeApps.Authentication.Features.EmailChange.Models;

namespace RuntimeApps.Authentication.Features.EmailChange.Contracts {
    /// <summary>
    /// Optional seam: tells the previous address that the account's email was changed, so a hijacked change does not go
    /// unnoticed. The library ships no implementation; register one to send the message.
    /// </summary>
    /// <remarks>
    /// It runs after the change has been saved and the sessions ended, and it is best-effort: an exception is logged and
    /// never fails or undoes the change. Do not put secrets in the message.
    /// </remarks>
    public interface IEmailChangeNotifier<TUser> where TUser : class {
        Task NotifyEmailChangedAsync(TUser user,
                                     string previousEmail,
                                     string newEmail,
                                     EmailChangeInitiator initiator,
                                     CancellationToken cancellationToken = default);
    }
}
