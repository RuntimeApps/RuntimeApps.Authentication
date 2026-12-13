using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Routing;

namespace RuntimeApps.Authentication.Endpoints.Security {
    /// <summary>The authorization every user and role management endpoint group has unless the caller names a policy.</summary>
    internal static class AdministratorAuthorizationExtensions {
        /// <summary>
        /// Requires the <c>Administrator</c> role, or the named policy when one is given. This is the same rule as
        /// <c>MapAdminUserApi</c>. Authorization of a parent group still applies on top of it.
        /// </summary>
        internal static RouteGroupBuilder RequireAdministratorOrPolicy(this RouteGroupBuilder group, string authorizationPolicy) {
            if(string.IsNullOrWhiteSpace(authorizationPolicy))
                group.RequireAuthorization(new AuthorizeAttribute { Roles = "Administrator" });
            else
                group.RequireAuthorization(authorizationPolicy);
            return group;
        }
    }
}
