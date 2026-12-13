using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using RuntimeApps.Authentication.DependencyInjection;
using RuntimeApps.Authentication.EF.DependencyInjection;
using RuntimeApps.Authentication.Endpoints.Account;
using RuntimeApps.Authentication.Endpoints.Authentication;
using RuntimeApps.Authentication.Endpoints.Roles;
using RuntimeApps.Authentication.Endpoints.Users;
using RuntimeApps.Authentication.Identity.Contracts;
using RuntimeApps.Authentication.Identity.Models;
using RuntimeApps.Authentication.Sample.ClaimAuthorize;
using System.Text;
using System.Text.Json.Serialization;
var builder = WebApplication.CreateBuilder(args);

var connectionString = builder.Configuration.GetConnectionString("DefaultConnection");
builder.Services.AddDbContext<ApplicationDbContext>(options => options.UseSqlServer(connectionString));

builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddRuntimeAppsAuthentication<IdentityUser<int>, IdentityRole<int>, int>()
    .AddEfStores<ApplicationDbContext, IdentityUser<int>, IdentityRole<int>, int>()
    .AddDefaultUserMapper<IdentityUserDto<int>>()
    .UseJwt(JwtBearerDefaults.AuthenticationScheme, option => {
        var jwtSigningKey = builder.Configuration["Jwt:Key"]
            ?? throw new InvalidOperationException("Configure Jwt:Key through user secrets or an environment variable.");
        SymmetricSecurityKey signingKey = new(Encoding.ASCII.GetBytes(jwtSigningKey));
        option.RequireHttpsMetadata = false;
        option.SaveToken = true;
        option.RefreshOnIssuerKeyNotFound = false;
        option.RefreshInterval = TimeSpan.FromMinutes(int.Parse(builder.Configuration["Jwt:ExpireInMinute"]));
        option.TokenValidationParameters = new TokenValidationParameters {
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = signingKey,
            ValidateIssuer = true,
            ValidIssuer = builder.Configuration["Jwt:Issuer"],
            ValidateAudience = true,
            ValidAudience = builder.Configuration["Jwt:Audience"],
            ValidateLifetime = true,
            ClockSkew = TimeSpan.Zero,
            RequireExpirationTime = true,
        };
    })
    .AddValidators();

builder.Services.AddAuthorization(option => {
    foreach(var item in PolicyConsts.GetAllPolicies()) {
        if(item.ClaimValues?.Any() == true)
            option.AddPolicy(item.PolicyName, policy => policy.RequireClaim(item.ClaimType, item.ClaimValues));
        else
            option.AddPolicy(item.PolicyName, policy => policy.RequireClaim(item.ClaimType));
    }
});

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
            var dbContext = services.GetRequiredService<ApplicationDbContext>();
            var userManager = services.GetRequiredService<IUserManager<IdentityUser<int>>>();
            var userRoleManager = services.GetRequiredService<IUserRoleManager<IdentityUser<int>>>();
            var roleManager = services.GetRequiredService<IRoleManager<IdentityRole<int>>>();
            DbInitializer.Initialize(dbContext, userManager, userRoleManager, roleManager);
        }
        catch(Exception ex) {
            var logger = services.GetRequiredService<ILogger<Program>>();
            logger.LogError(ex, "An error occurred while seeding the database.");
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
    .MapAuthenticationApi<IdentityUser<int>, IdentityUserDto<int>, int>();

app.MapGroup("api/account")
    .WithTags("Account APIs")
    .MapAccountManagementApi<IdentityUser<int>, IdentityUserDto<int>, int>();

app.MapGroup("api/user")
    .WithTags("User View")
    .MapUserGetApi<IdentityUser<int>, IdentityUserDto<int>>(PolicyConsts.ViewUserPolicy);

app.MapGroup("api/user")
    .WithTags("User Manage")
    .MapUserClaimGetApi<IdentityUser<int>>(PolicyConsts.ManageUserRolePolicy)
    .MapUserClaimManageApi<IdentityUser<int>>(PolicyConsts.ManageUserRolePolicy)
    .MapUserRoleGetApi<IdentityUser<int>>(PolicyConsts.ManageUserRolePolicy)
    .MapUserRoleManageApi<IdentityUser<int>, IdentityRole<int>>(PolicyConsts.ManageUserRolePolicy);

app.MapGroup("api/role")
    .WithTags("Role Claim")
    .MapRoleClaimGetApi<IdentityRole<int>>(PolicyConsts.ManageRoleClaimPolicy)
    .MapRoleClaimManageApi<IdentityRole<int>>(PolicyConsts.ManageRoleClaimPolicy);

app.MapGroup("api/role")
    .WithTags("Role")
    .MapRoleGetApi<IdentityRole<int>>(PolicyConsts.ManageRolePolicy)
    .MapRoleManageApi<IdentityRole<int>>(PolicyConsts.ManageRolePolicy);

app.MapGet("api/claim", () => ClaimConsts.GetAllClaimData());

app.MapControllerRoute(
    name: "default",
    pattern: "{controller}/{action=Index}/{id?}");

app.Run();
