using System.Text;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using RuntimeApps.Authentication.DependencyInjection;
using RuntimeApps.Authentication.EF.DependencyInjection;
using RuntimeApps.Authentication.Endpoints.Account;
using RuntimeApps.Authentication.Endpoints.Authentication;
using RuntimeApps.Authentication.Endpoints.Password;
using RuntimeApps.Authentication.Endpoints.Registration;
using RuntimeApps.Authentication.Endpoints.Users;
using RuntimeApps.Authentication.Features.PasswordRecovery.Models;
using RuntimeApps.Authentication.Features.Verification.Contracts;
using RuntimeApps.Authentication.Identity.Models;
using RuntimeApps.Authentication.Sample.TwoFactor;
using RuntimeApps.Authentication.Sample.TwoFactor.Services;
using RuntimeApps.Authentication.Shared.Extensions;

var builder = WebApplication.CreateBuilder(args);

// The console senders print codes and reset links in clear text, so this sample must never run outside Development.
if(!builder.Environment.IsDevelopment())
    throw new InvalidOperationException("This sample prints verification codes to the console and only runs in the Development environment.");

builder.Services.AddDbContext<ApplicationDbContext>(options =>
    options.UseSqlite(builder.Configuration.GetConnectionString("Authentication") ?? "Data Source=authentication-twofactor.db"));

builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddRuntimeAppsAuthentication<IdentityUser<int>, IdentityRole<int>, int>()
    // Registration and email confirmation. A confirmed email is required before a delivery-based
    // second factor (email) can be enrolled.
    .AddVerificationServices(builder.Configuration)
    .AddForgotPassword(builder.Configuration, options => {
        options.Method = ForgotPasswordMethod.VerificationCode;
    })
    .AddEfStores<ApplicationDbContext, IdentityUser<int>, IdentityRole<int>, int>()
    .AddDefaultUserMapper<IdentityUserDto<int>>()
    .UseJwt(JwtBearerDefaults.AuthenticationScheme, builder.Configuration, option => {
        var jwtSigningKey = builder.Configuration["Authentication:Jwt:SigningKey"]
            ?? throw new InvalidOperationException("Configure Authentication:Jwt:SigningKey through user secrets or an environment variable.");
        SymmetricSecurityKey signingKey = new(Encoding.ASCII.GetBytes(jwtSigningKey));
        option.SaveToken = true;
        option.RequireHttpsMetadata = false;
        option.TokenValidationParameters.IssuerSigningKey = signingKey;
    })
    .AddValidators()
    // Two-factor authentication. Options are bound from Authentication:TwoFactor; the Issuer is required and
    // is the name shown in authenticator apps. Without this call no two-factor behavior exists at all.
    // The authenticator-app method is built in. Without any other code, users who enable it sign in with a
    // 6-digit app code. The email method below is added on top of it.
    .AddTwoFactor(builder.Configuration, options => {
        // For applications whose external providers are fully trusted, set
        // options.ExternalLoginPolicy = TwoFactorExternalLoginPolicy.TrustProvider to skip the local second
        // factor after an external login. The default (RequireWhenEnabled) keeps it required. This sample has
        // no external providers.
    })
    // Email second factor: Identity's stock Email token provider generates and checks the codes, and
    // EmailTwoFactorMethod delivers them. Startup fails if the provider is missing.
    .AddTwoFactorMethod<EmailTwoFactorMethod, EmailTokenProvider<IdentityUser<int>>>(TokenOptions.DefaultEmailProvider);

builder.Services.AddVerificationRequestStore<ApplicationDbContext, int>();
// Persistent store for login challenges and the used-code ledger. It also needs
// modelBuilder.AddTwoFactorChallengeEntity<int>() in ApplicationDbContext and a migration in real applications.
builder.Services.AddTwoFactorChallengeStore<ApplicationDbContext, int>();
// Cleanup is scheduled by the application, never by the library.
builder.Services.AddHostedService<TwoFactorCleanupWorker>();

builder.Services.AddScoped<IVerificationSender<IdentityUser<int>, int>,
    ConsoleVerificationSender<IdentityUser<int>, int>>();

builder.Services.AddAuthorization(options => options.AddPolicy("Admin", policy => policy.RequireRole("Administrator")));

builder.Services.AddControllers()
    .AddJsonOptions(option => {
        option.JsonSerializerOptions.DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull;
        option.JsonSerializerOptions.PropertyNameCaseInsensitive = true;
    });

builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen();

var app = builder.Build();

if(app.Environment.IsDevelopment()) {
    using(var scope = app.Services.CreateScope()) {
        var services = scope.ServiceProvider;
        try {
            var context = services.GetRequiredService<ApplicationDbContext>();
            // The sample has no checked-in migrations. EnsureCreated creates its demo schema
            // directly from the EF model; real applications should use EF Core migrations.
            context.Database.EnsureCreated();
        }
        catch(Exception ex) {
            var logger = services.GetRequiredService<ILogger<Program>>();
            logger.LogError(ex, "An error occurred while initializing the sample database.");
        }
    }

    app.UseSwagger();
    app.UseSwaggerUI();
}

app.UseRouting();
app.UseAuthentication();
app.UseAuthorization();

// MapAuthenticationApi maps POST login/two-factor and login/two-factor/send because AddTwoFactor is registered.
app.MapGroup("api")
    .WithTags("Authentication APIs")
    .MapAuthenticationApi<IdentityUser<int>, IdentityUserDto<int>, int>()
    .MapRegistrationApi<IdentityUser<int>, IdentityUserDto<int>, int>()
    .MapVerificationApi<IdentityUser<int>, IdentityUserDto<int>, int>()
    .MapPasswordRecoveryApi<IdentityUser<int>, int>();

// Administrator APIs. Also maps DELETE api/admin/users/{userId}/two-factor, which removes a user's second
// factor and revokes refresh tokens. It is restricted by the same "Admin" policy as the rest of the group.
// Pass mapTwoFactorReset: false to leave it out, or call MapAdminTwoFactorApi<IdentityUser<int>>("Admin")
// yourself under a different policy.
app.MapGroup("api")
    .WithTags("Administrator APIs")
    .MapAdminUserApi<IdentityUser<int>, IdentityUserDto<int>, int>("Admin");

// MapAccountManagementApi also maps GET/POST api/account/two-factor/... for setup, confirm and disable.
app.MapGroup("api/account")
    .WithTags("Account APIs")
    .MapAccountManagementApi<IdentityUser<int>, IdentityUserDto<int>, int>();

app.MapControllerRoute(
    name: "default",
    pattern: "{controller}/{action=Index}/{id?}");

app.Run();
