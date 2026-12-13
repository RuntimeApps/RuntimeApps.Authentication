using Microsoft.AspNetCore.Identity;
using RuntimeApps.Authentication.Identity.Contracts;

namespace RuntimeApps.Authentication.Sample.EmailVerification {
    /// <summary>
    /// Development only: creates the "Administrator" role and one confirmed administrator so the administrator email change
    /// can be tried. The password is never stored in the repository; set it in user secrets (Seed:AdminPassword). Without
    /// it nothing is created. A real application provisions administrators through its own process.
    /// </summary>
    public static class DevelopmentAdminSeeder {
        public const string AdministratorRole = "Administrator";

        public static async Task SeedAsync(IServiceProvider services, IConfiguration configuration, ILogger logger) {
            var password = configuration["Seed:AdminPassword"];
            var email = configuration["Seed:AdminEmail"];
            if(string.IsNullOrWhiteSpace(password) || string.IsNullOrWhiteSpace(email)) {
                logger.LogInformation("Seed:AdminPassword is not set, so no administrator was created. See the ReadMe.");
                return;
            }

            var users = services.GetRequiredService<IUserManager<IdentityUser<int>>>();
            var roles = services.GetRequiredService<IRoleManager<IdentityRole<int>>>();
            var userRoles = services.GetRequiredService<IUserRoleManager<IdentityUser<int>>>();

            if(!await roles.RoleExistsAsync(AdministratorRole))
                await roles.CreateAsync(new IdentityRole<int>(AdministratorRole));

            var admin = await users.FindByNameAsync(email);
            if(admin == null) {
                admin = new IdentityUser<int>(email) {
                    Email = email,
                    EmailConfirmed = true
                };
                var created = await users.CreateAsync(admin, password);
                if(!created.Succeeded) {
                    logger.LogWarning("The administrator could not be created: {Errors}", string.Join("; ", created.Errors.Select(e => e.Description)));
                    return;
                }
            }
            if(!await userRoles.IsInRoleAsync(admin, AdministratorRole))
                await userRoles.AddToRoleAsync(admin, AdministratorRole);
            logger.LogInformation("Administrator {UserName} is ready.", admin.UserName);
        }
    }
}
