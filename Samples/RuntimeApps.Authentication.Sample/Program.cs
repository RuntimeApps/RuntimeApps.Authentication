using System.Text;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using RuntimeApps.Authentication.Sample.Services;
using Microsoft.IdentityModel.Tokens;
using RuntimeApps.Authentication.Endpoints.Account;
using RuntimeApps.Authentication.Endpoints.Authentication;
using RuntimeApps.Authentication.Endpoints.Password;
using RuntimeApps.Authentication.Endpoints.Registration;
using RuntimeApps.Authentication.Endpoints.Roles;
using RuntimeApps.Authentication.Endpoints.Users;
using RuntimeApps.Authentication.EF.Features.RefreshTokens.Configurations;
using RuntimeApps.Authentication.EF.Features.Verification.Configurations;
using RuntimeApps.Authentication.EF.DependencyInjection;
using RuntimeApps.Authentication.DependencyInjection;
using RuntimeApps.Authentication.Shared.Extensions;
using RuntimeApps.Authentication.Features.Account.Models;
using RuntimeApps.Authentication.Features.ExternalLogin.Models;
using RuntimeApps.Authentication.Features.PasswordRecovery.Models;
using RuntimeApps.Authentication.Features.RefreshTokens.Models;
using RuntimeApps.Authentication.Features.Registration.Models;
using RuntimeApps.Authentication.Features.Verification.Models;
using RuntimeApps.Authentication.Identity.Models;
using RuntimeApps.Authentication.Shared.Models;
using RuntimeApps.Authentication.Sample;
using RuntimeApps.Authentication.Features.Account.Contracts;
using RuntimeApps.Authentication.Features.ExternalLogin.Contracts;
using RuntimeApps.Authentication.Features.PasswordRecovery.Contracts;
using RuntimeApps.Authentication.Features.RefreshTokens.Contracts;
using RuntimeApps.Authentication.Features.Registration.Contracts;
using RuntimeApps.Authentication.Features.Verification.Contracts;
using RuntimeApps.Authentication.Identity.Contracts;
var builder = WebApplication.CreateBuilder(args);

// The console senders print codes and reset links in clear text, so this sample must never run outside Development.
if(!builder.Environment.IsDevelopment())
    throw new InvalidOperationException("This sample prints verification codes to the console and only runs in the Development environment.");

builder.Services.AddDbContext<ApplicationDbContext>(options =>
    options.UseSqlite(builder.Configuration.GetConnectionString("Authentication") ?? "Data Source=authentication.db"));

builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    //Add default services of RuntimeApps application
    .AddRuntimeAppsAuthentication<IdentityUser<int>, IdentityRole<int>, int>()
    .AddVerificationServices(builder.Configuration)
    .AddVerificationServices(options => {
        // This code override takes precedence over Authentication:Verification:CodeLength.
        options.CodeLength = 6;
    })
    .AddForgotPassword(builder.Configuration, options => {
        // Choose Link and configure FrontendResetUrl to enable frontend-hosted reset links.
        options.Method = ForgotPasswordMethod.VerificationCode;
    })
    //Add implemetation of entity framework core user stores.
    .AddEfStores<ApplicationDbContext, IdentityUser<int>, IdentityRole<int>, int>()
    // Add default mapper between IdentityUser and IdentityUserDto
    .AddDefaultUserMapper<IdentityUserDto<int>>()
    //Add Jwt authentication serices to application
    .UseJwt(JwtBearerDefaults.AuthenticationScheme, builder.Configuration, option => {
        var jwtSigningKey = builder.Configuration["Authentication:Jwt:SigningKey"]
            ?? throw new InvalidOperationException("Configure Authentication:Jwt:SigningKey through user secrets or an environment variable.");
        SymmetricSecurityKey signingKey = new(Encoding.ASCII.GetBytes(jwtSigningKey));
        // Overrides Authentication:Jwt:SaveToken while keeping the other bound values.
        option.SaveToken = true;
        option.RequireHttpsMetadata = false;
        option.TokenValidationParameters.IssuerSigningKey = signingKey;
    })
    // Optional: publish authentication events (logins, session revocation, password and role changes, ...).
    // Without these two calls the library publishes nothing. IncludeClientAddress is off by default because an
    // address is personal data; turn it on only with a retention rule for the log.
    .AddAuthenticationEvents(builder.Configuration, options => options.IncludeClientAddress = false)
    // Any number of sinks can be added; each receives every event. This one writes structured log entries.
    .AddAuthenticationEventSink<StructuredLoggingEventSink>(ServiceLifetime.Singleton)
    //Add basic validations which is implemeted by ASP.Net core identity
    .AddValidators()
    // Optional: count attempts per client address and per account. Limits are configurable under
    // Authentication:RateLimiting; see the "Rate limiting and brute-force protection" section of the ReadMe.
    .AddAuthenticationRateLimiter(builder.Configuration)
    //Add validator services of google authentication
    .AddGoogleExternalLogin(builder.Configuration, option => {
        // Mapper of google model to user model
        option.Mapper = (data) => GoogleExternalLoginOption<IdentityUser<int>>.UserIdentityMapper<IdentityUser<int>, int>(data);
    })
    //Add validator services of facebook authentication
    .AddFacebookExternalLogin(builder.Configuration, option => {
        // Mapper of facebook model to user model
        option.Mapper = (data) => FacebookExternalLoginOption<IdentityUser<int>>.UserIdentityMapper<IdentityUser<int>, int>(data);
    })
    //Add validator services of microsoft authentication
    .AddMicrosoftExternalLogin(builder.Configuration, option => {
        // Mapper of microsot model to user model
        option.Mapper = (data) => MicrosoftExternalLoginOption<IdentityUser<int>>.UserIdentityMapper<IdentityUser<int>, int>(data);
    });

builder.Services.AddVerificationRequestStore<ApplicationDbContext, int>();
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

app.MapGroup("api")
    .WithTags("Authentication APIs")
    .MapAuthenticationApi<IdentityUser<int>, IdentityUserDto<int>, int>()
    .MapRegistrationApi<IdentityUser<int>, IdentityUserDto<int>, int>()
    .MapVerificationApi<IdentityUser<int>, IdentityUserDto<int>, int>()
    .MapPasswordRecoveryApi<IdentityUser<int>, int>();

app.MapGroup("api")
    .WithTags("Administrator APIs")
    .MapAdminUserApi<IdentityUser<int>, IdentityUserDto<int>, int>("Admin");

app.MapGroup("api/account")
    .WithTags("Account APIs")
    .MapAccountManagementApi<IdentityUser<int>, IdentityUserDto<int>, int>();

app.MapControllerRoute(
    name: "default",
    pattern: "{controller}/{action=Index}/{id?}");

app.Run();
