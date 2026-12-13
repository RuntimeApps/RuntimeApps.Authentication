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
using RuntimeApps.Authentication.Endpoints.EmailChange;
using RuntimeApps.Authentication.Endpoints.Password;
using RuntimeApps.Authentication.Endpoints.Registration;
using RuntimeApps.Authentication.Endpoints.Users;
using RuntimeApps.Authentication.Features.EmailChange.Contracts;
using RuntimeApps.Authentication.Features.PasswordRecovery.Models;
using RuntimeApps.Authentication.Features.Verification.Contracts;
using RuntimeApps.Authentication.Identity.Models;
using RuntimeApps.Authentication.Sample.EmailVerification;
using RuntimeApps.Authentication.Sample.EmailVerification.Model;
using RuntimeApps.Authentication.Sample.EmailVerification.Services;
using RuntimeApps.Authentication.Shared.Extensions;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddDbContext<ApplicationDbContext>(options =>
    options.UseSqlite(builder.Configuration.GetConnectionString("Authentication") ?? "Data Source=authentication-emailverification.db"));

builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddRuntimeAppsAuthentication<IdentityUser<int>, IdentityRole<int>, int>()
    // Registration, password recovery and email change all run on the verification workflow.
    .AddVerificationServices(builder.Configuration)
    .AddForgotPassword(builder.Configuration, options => {
        // Choose Link and configure FrontendResetUrl to send frontend-hosted reset links instead of codes.
        options.Method = ForgotPasswordMethod.VerificationCode;
    })
    // Optional: verified email change. RequireReauthentication (default true) needs the current password to start one.
    .AddEmailChange(options => options.RequireReauthentication = true)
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
    // Two-factor sign-in. The authenticator app is built in; email codes are added below.
    .AddTwoFactor(builder.Configuration)
    .AddTwoFactorMethod<EmailTwoFactorMethod, EmailTokenProvider<IdentityUser<int>>>(TokenOptions.DefaultEmailProvider);

builder.Services.AddVerificationRequestStore<ApplicationDbContext, int>();
builder.Services.AddTwoFactorChallengeStore<ApplicationDbContext, int>();
builder.Services.AddHostedService<TwoFactorCleanupWorker>();

// Everything that sends mail uses MailKit and the same SMTP settings (Authentication:Verification:Smtp).
builder.Services.AddOptions<SmtpVerificationOptions>()
    .BindConfiguration(SmtpVerificationOptions.SectionName)
    .Validate(options => options.IsValid(), "SMTP verification options are invalid.")
    .ValidateOnStart();
builder.Services.AddScoped<IVerificationSender<IdentityUser<int>, int>,
    MailKitVerificationSender<IdentityUser<int>, int>>();
// Optional: tells the previous address when an email change happens.
builder.Services.AddScoped<IEmailChangeNotifier<IdentityUser<int>>, MailKitEmailChangeNotifier<IdentityUser<int>>>();

builder.Services.AddAuthorization(options => options.AddPolicy("Admin", policy => policy.RequireRole(DevelopmentAdminSeeder.AdministratorRole)));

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
        var logger = services.GetRequiredService<ILogger<Program>>();
        try {
            // The sample has no checked-in migrations. EnsureCreated creates its demo schema
            // directly from the EF model; real applications should use EF Core migrations.
            services.GetRequiredService<ApplicationDbContext>().Database.EnsureCreated();
            await DevelopmentAdminSeeder.SeedAsync(services, app.Configuration, logger);
        }
        catch(Exception ex) {
            logger.LogError(ex, "An error occurred while initializing the sample database.");
        }
    }

    app.UseSwagger();
    app.UseSwaggerUI();
}

app.UseRouting();
app.UseAuthentication();
app.UseAuthorization();

// Login (with the second step when 2FA is on), registration, email confirmation and forgot password.
app.MapGroup("api")
    .WithTags("Authentication APIs")
    .MapAuthenticationApi<IdentityUser<int>, IdentityUserDto<int>, int>()
    .MapRegistrationApi<IdentityUser<int>, IdentityUserDto<int>, int>()
    .MapVerificationApi<IdentityUser<int>, IdentityUserDto<int>, int>()
    .MapPasswordRecoveryApi<IdentityUser<int>, int>();

app.MapGroup("api")
    .WithTags("Administrator APIs")
    .MapAdminUserApi<IdentityUser<int>, IdentityUserDto<int>, int>("Admin")
    // PUT api/admin/users/{userId}/email. Anyone who passes this policy can move any account to an address they
    // control, so use a dedicated policy in a real application.
    .MapUpdateUserEmailApi<IdentityUser<int>>("Admin");

// The signed-in user changes their own email: POST email/change, email/change/verify, email/change/resend.
app.MapGroup("api/account")
    .WithTags("Account APIs")
    .MapUpdateEmailApi<IdentityUser<int>, int>();

// Password change and the two-factor setup endpoints (api/account/two-factor/...).
app.MapGroup("api/account")
    .WithTags("Account APIs")
    .MapAccountManagementApi<IdentityUser<int>, IdentityUserDto<int>, int>();

app.MapControllerRoute(
    name: "default",
    pattern: "{controller}/{action=Index}/{id?}");

app.Run();
