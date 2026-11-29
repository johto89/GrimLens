using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using OpenCodeReview.Models;

namespace OpenCodeReview.Services;

/// <summary>
/// OAuth authentication service for Codex and Copilot providers.
/// Ported from RedTeamAgents' OAuthService.
///
/// Codex: OAuth callback flow via auth.openai.com → http://localhost:1455/auth/callback
/// Copilot: GitHub device code flow via github.com/login/device
///
/// Tokens are persisted in ~/.grimlens/auth/subscriptions.json
/// </summary>
public sealed class OAuthService : IDisposable
{
    private static readonly string AuthDir =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".grimlens", "auth");
    private static readonly string SubscriptionsPath = Path.Combine(AuthDir, "subscriptions.json");

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    private readonly HttpClient _httpClient;
    private OAuthSubscriptions _subscriptions;

    // Copilot device flow constants
    private const string CopilotClientId = "Iv1.b507a08c87ecfe98";
    private const string CopilotDeviceCodeUrl = "https://github.com/login/device/code";
    private const string CopilotTokenUrl = "https://github.com/login/oauth/access_token";
    private const string CopilotScope = "read:user";

    public OAuthService(HttpClient? httpClient = null)
    {
        _httpClient = httpClient ?? new HttpClient();
        _subscriptions = LoadSubscriptions();
    }

    /// <summary>
    /// Gets the stored OAuth token for a provider type, or null if not authenticated.
    /// Checks expiry and returns null if expired.
    /// </summary>
    public string? GetToken(ProviderType type)
    {
        var key = type.ToString().ToLowerInvariant();
        if (!_subscriptions.Tokens.TryGetValue(key, out var token))
            return null;

        // Check expiry
        if (token.ExpiresAt.HasValue && token.ExpiresAt.Value < DateTimeOffset.UtcNow)
            return null;

        return token.AccessToken;
    }

    /// <summary>
    /// Checks if a provider type has a valid OAuth token.
    /// </summary>
    public bool IsAuthenticated(ProviderType type)
    {
        return !string.IsNullOrEmpty(GetToken(type));
    }

    /// <summary>
    /// Applies OAuth token to a ModelProviderConfig if it's an OAuth provider.
    /// Call this before making API requests with Codex/Copilot providers.
    /// </summary>
    public void ApplyToken(ModelProviderConfig provider)
    {
        if (!provider.IsOAuth) return;

        var token = GetToken(provider.Type);
        if (!string.IsNullOrEmpty(token))
        {
            provider.ApiKey = token;
        }
    }

    /// <summary>
    /// Runs GitHub Copilot device code flow.
    /// User visits github.com/login/device and enters the code shown.
    /// </summary>
    public async Task<bool> LoginCopilotAsync(CancellationToken ct = default)
    {
        try
        {
            // Step 1: Request device code
            var deviceRequest = new FormUrlEncodedContent(new[]
            {
                new KeyValuePair<string, string>("client_id", CopilotClientId),
                new KeyValuePair<string, string>("scope", CopilotScope)
            });

            using var deviceResponse = await _httpClient.PostAsync(CopilotDeviceCodeUrl, deviceRequest, ct);
            deviceResponse.EnsureSuccessStatusCode();

            var deviceBody = await deviceResponse.Content.ReadAsStringAsync(ct);
            var deviceJson = JsonNode.Parse(deviceBody);
            if (deviceJson == null) return false;

            var userCode = deviceJson["user_code"]?.GetValue<string>();
            var deviceCode = deviceJson["device_code"]?.GetValue<string>();
            var verificationUri = deviceJson["verification_uri"]?.GetValue<string>();
            var interval = deviceJson["interval"]?.GetValue<int>() ?? 5;
            var expiresIn = deviceJson["expires_in"]?.GetValue<int>() ?? 900;

            if (string.IsNullOrEmpty(userCode) || string.IsNullOrEmpty(deviceCode))
                return false;

            // Step 2: Show user the code
            Console.WriteLine();
            Console.ForegroundColor = ConsoleColor.Yellow;
            Console.WriteLine($"  Open: {verificationUri ?? "https://github.com/login/device"}");
            Console.WriteLine($"  Enter code: {userCode}");
            Console.ResetColor();
            Console.WriteLine("  Waiting for authorization...");

            // Step 3: Poll for token
            var deadline = DateTimeOffset.UtcNow.AddSeconds(expiresIn);
            while (DateTimeOffset.UtcNow < deadline)
            {
                ct.ThrowIfCancellationRequested();
                await Task.Delay(TimeSpan.FromSeconds(interval), ct);

                var tokenRequest = new FormUrlEncodedContent(new[]
                {
                    new KeyValuePair<string, string>("client_id", CopilotClientId),
                    new KeyValuePair<string, string>("device_code", deviceCode),
                    new KeyValuePair<string, string>("grant_type", "urn:ietf:params:oauth:grant-type:device_code")
                });

                using var tokenResponse = await _httpClient.PostAsync(CopilotTokenUrl, tokenRequest, ct);
                var tokenBody = await tokenResponse.Content.ReadAsStringAsync(ct);
                var tokenJson = JsonNode.Parse(tokenBody);
                if (tokenJson == null) continue;

                var error = tokenJson["error"]?.GetValue<string>();
                if (error == "authorization_pending")
                    continue;
                if (error == "slow_down")
                {
                    interval += 5;
                    continue;
                }
                if (error != null)
                {
                    Console.ForegroundColor = ConsoleColor.Red;
                    Console.WriteLine($"  Auth error: {error}");
                    Console.ResetColor();
                    return false;
                }

                var accessToken = tokenJson["access_token"]?.GetValue<string>();
                if (string.IsNullOrEmpty(accessToken)) continue;

                // Success — store token
                StoreToken(ProviderType.Copilot, accessToken, expiresInSeconds: null);

                Console.ForegroundColor = ConsoleColor.Green;
                Console.WriteLine("  ✓ GitHub Copilot authenticated");
                Console.ResetColor();
                return true;
            }

            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine("  Authorization timed out.");
            Console.ResetColor();
            return false;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine($"  Copilot login failed: {ex.Message}");
            Console.ResetColor();
            return false;
        }
    }

    /// <summary>
    /// Stores an OAuth token for the given provider type.
    /// Also used by external OAuth callback handler (Codex).
    /// </summary>
    public void StoreToken(ProviderType type, string accessToken, int? expiresInSeconds)
    {
        var key = type.ToString().ToLowerInvariant();
        _subscriptions.Tokens[key] = new OAuthToken
        {
            AccessToken = accessToken,
            ExpiresAt = expiresInSeconds.HasValue
                ? DateTimeOffset.UtcNow.AddSeconds(expiresInSeconds.Value)
                : null,
            CreatedAt = DateTimeOffset.UtcNow
        };
        SaveSubscriptions();
    }

    /// <summary>
    /// Removes stored OAuth token for the given provider type.
    /// </summary>
    public bool Logout(ProviderType type)
    {
        var key = type.ToString().ToLowerInvariant();
        var removed = _subscriptions.Tokens.Remove(key);
        if (removed) SaveSubscriptions();
        return removed;
    }

    /// <summary>
    /// Gets authentication status summary for all OAuth providers.
    /// </summary>
    public Dictionary<string, bool> GetAuthStatus()
    {
        return new Dictionary<string, bool>
        {
            ["codex"] = IsAuthenticated(ProviderType.Codex),
            ["copilot"] = IsAuthenticated(ProviderType.Copilot)
        };
    }

    // ─── Persistence ────────────────────────────────────────────────────────

    private OAuthSubscriptions LoadSubscriptions()
    {
        if (!File.Exists(SubscriptionsPath))
            return new OAuthSubscriptions();

        try
        {
            var json = File.ReadAllText(SubscriptionsPath);
            return JsonSerializer.Deserialize<OAuthSubscriptions>(json, JsonOpts) ?? new OAuthSubscriptions();
        }
        catch
        {
            return new OAuthSubscriptions();
        }
    }

    private void SaveSubscriptions()
    {
        try
        {
            Directory.CreateDirectory(AuthDir);

            var tmpPath = SubscriptionsPath + ".tmp";
            var json = JsonSerializer.Serialize(_subscriptions, JsonOpts);
            File.WriteAllText(tmpPath, json);
            File.Move(tmpPath, SubscriptionsPath, overwrite: true);

            // Restrictive file permissions — tokens are sensitive
            if (!OperatingSystem.IsWindows())
            {
                try
                {
                    File.SetUnixFileMode(SubscriptionsPath,
                        UnixFileMode.UserRead | UnixFileMode.UserWrite);
                }
                catch (PlatformNotSupportedException) { }
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[warn] Failed to save auth tokens: {ex.Message}");
        }
    }

    public void Dispose()
    {
        _httpClient.Dispose();
    }
}

// ─── Persistence models ────────────────────────────────────────────────────

public sealed class OAuthSubscriptions
{
    public Dictionary<string, OAuthToken> Tokens { get; set; } = new();
}

public sealed class OAuthToken
{
    public string AccessToken { get; set; } = string.Empty;
    public DateTimeOffset? ExpiresAt { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
}
