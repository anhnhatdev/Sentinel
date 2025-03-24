using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using FluentAssertions;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Sentinel.Application.DTOs.Auth;
using Sentinel.Domain.Entities;
using Sentinel.Infrastructure.Persistence;
using Xunit;

namespace Sentinel.Tests.IntegrationTests;

public class CustomWebApplicationFactory : WebApplicationFactory<Program>
{
    private readonly string _dbName = Guid.NewGuid().ToString();

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.ConfigureServices(services =>
        {
            // Remove existing DbContext registration
            var descriptor = services.SingleOrDefault(
                d => d.ServiceType == typeof(DbContextOptions<AppDbContext>));

            if (descriptor != null)
            {
                services.Remove(descriptor);
            }

            // Register InMemory database for integration tests
            services.AddDbContext<AppDbContext>(options =>
            {
                options.UseInMemoryDatabase(_dbName);
            });

            var sp = services.BuildServiceProvider();
            using var scope = sp.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
            db.Database.EnsureCreated();
        });
    }
}

public class AuthIntegrationTests : IClassFixture<CustomWebApplicationFactory>
{
    private readonly HttpClient _client;
    private readonly CustomWebApplicationFactory _factory;

    public AuthIntegrationTests(CustomWebApplicationFactory factory)
    {
        _factory = factory;
        _client = factory.CreateClient();
    }

    [Fact]
    public async Task CompleteAuthenticationLifecycle_ShouldRegisterLoginRefreshAndLogoutAll()
    {
        var email = $"integ-{Guid.NewGuid():N}@sentinel.local";
        var password = "SecureP@ssword123!";

        // 1. Register User
        var registerRequest = new RegisterRequest
        {
            Email = email,
            Password = password,
            FullName = "Integration Tester"
        };

        var regResponse = await _client.PostAsJsonAsync("/api/auth/register", registerRequest);
        regResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        // 2. Login User
        var loginRequest = new LoginRequest
        {
            Email = email,
            Password = password
        };

        var loginResponse = await _client.PostAsJsonAsync("/api/auth/login", loginRequest);
        loginResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        var loginResult = await loginResponse.Content.ReadFromJsonAsync<AuthResponse>();
        loginResult.Should().NotBeNull();
        loginResult!.AccessToken.Should().NotBeNullOrWhiteSpace();
        loginResult.RefreshToken.Should().NotBeNullOrWhiteSpace();

        var initialAccessToken = loginResult.AccessToken!;
        var initialRefreshToken = loginResult.RefreshToken!;

        // 3. Rotate Refresh Token
        var refreshRequest = new RefreshTokenRequest
        {
            RefreshToken = initialRefreshToken
        };

        var refreshResponse = await _client.PostAsJsonAsync("/api/auth/refresh", refreshRequest);
        refreshResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        var refreshResult = await refreshResponse.Content.ReadFromJsonAsync<AuthResponse>();
        refreshResult.Should().NotBeNull();
        refreshResult!.AccessToken.Should().NotBeNullOrWhiteSpace();
        refreshResult.RefreshToken.Should().NotBeNullOrWhiteSpace();
        refreshResult.RefreshToken.Should().NotBe(initialRefreshToken);

        var rotatedAccessToken = refreshResult.AccessToken!;

        // 4. Logout All Sessions (Global Revocation)
        var logoutReq = new HttpRequestMessage(HttpMethod.Post, "/api/auth/logout-all");
        logoutReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", rotatedAccessToken);

        var logoutResponse = await _client.SendAsync(logoutReq);
        logoutResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        // 5. Verify that previous tokens cannot refresh anymore
        var postLogoutRefresh = await _client.PostAsJsonAsync("/api/auth/refresh", new RefreshTokenRequest
        {
            RefreshToken = refreshResult.RefreshToken!
        });
        postLogoutRefresh.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }
}
