using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using RuntimeApps.Authentication.EF.Features.TwoFactor.Configurations;
using RuntimeApps.Authentication.EF.Features.Verification.Configurations;

namespace RuntimeApps.Authentication.Sample.EmailVerification {
    public class ApplicationDbContext(DbContextOptions<ApplicationDbContext> options)
        : IdentityDbContext<IdentityUser<int>, IdentityRole<int>, int>(options) {
        protected override void OnModelCreating(ModelBuilder modelBuilder) {
            base.OnModelCreating(modelBuilder);
            modelBuilder.AddVerificationRequestEntity<int>();
            // Pending second-factor login challenges and the used-code ledger.
            modelBuilder.AddTwoFactorChallengeEntity<int>();
        }
    }
}
