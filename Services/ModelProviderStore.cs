using System.Text.Json;
using OpenCodeReview.Models;

namespace OpenCodeReview.Services;

/// <summary>
/// Manages LLM provider configurations with JSON file persistence.
/// Adapted from RedTeamAgents' ModelProviderStore pattern.
/// Settings are stored at ~/.grimlens/model-settings.json.
/// </summary>
public sealed class ModelProviderStore
{
    private static readonly string SettingsDir =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".grimlens");
    private static readonly string SettingsPath = Path.Combine(SettingsDir, "model-settings.json");

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    private readonly List<ModelProviderConfig> _providers;
    private ModelSettingsFile _settings;

    public ModelProviderStore()
    {
        _providers = GetDefaultProviders();
        _settings = LoadSettings();
        ApplySettings();
    }

    /// <summary>All known providers (enabled and disabled).</summary>
    public IReadOnlyList<ModelProviderConfig> AllProviders => _providers;

    /// <summary>Only enabled providers with a valid API key.</summary>
    public IReadOnlyList<ModelProviderConfig> AvailableProviders =>
        _providers.Where(p => p.Enabled && !string.IsNullOrEmpty(p.ApiKey)).ToList();

    /// <summary>Name of the last selected provider, if any.</summary>
    public string? LastSelectedProvider => _settings.LastSelectedProvider;

    /// <summary>
    /// Sets the API key for all providers in the given group.
    /// </summary>
    public void SetGroupKey(string group, string apiKey)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(group);
        _settings.ApiKeys[group] = apiKey;
        foreach (var p in _providers.Where(p => p.Group.Equals(group, StringComparison.OrdinalIgnoreCase)))
        {
            p.ApiKey = apiKey;
        }
        SaveSettings();
    }

    /// <summary>
    /// Toggles a provider's enabled state.
    /// </summary>
    public void SetEnabled(string name, bool enabled)
    {
        var provider = _providers.FirstOrDefault(p => p.Name.Equals(name, StringComparison.OrdinalIgnoreCase));
        if (provider == null) return;

        provider.Enabled = enabled;
        _settings.Enabled[name] = enabled;
        SaveSettings();
    }

    /// <summary>
    /// Records the last selected provider name.
    /// </summary>
    public void SetLastSelected(string name)
    {
        _settings.LastSelectedProvider = name;
        SaveSettings();
    }

    /// <summary>
    /// Retrieves a provider by name.
    /// </summary>
    public ModelProviderConfig? GetProvider(string name)
    {
        return _providers.FirstOrDefault(p => p.Name.Equals(name, StringComparison.OrdinalIgnoreCase));
    }

    // ─── Persistence ────────────────────────────────────────────────────────

    private ModelSettingsFile LoadSettings()
    {
        if (!File.Exists(SettingsPath))
            return new ModelSettingsFile();

        try
        {
            var json = File.ReadAllText(SettingsPath);
            return JsonSerializer.Deserialize<ModelSettingsFile>(json, JsonOpts) ?? new ModelSettingsFile();
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[warn] Failed to load settings: {ex.Message}. Using defaults.");
            return new ModelSettingsFile();
        }
    }

    private void SaveSettings()
    {
        try
        {
            Directory.CreateDirectory(SettingsDir);

            // Atomic write: temp file + rename (prevents corruption on crash)
            var tmpPath = SettingsPath + ".tmp";
            var json = JsonSerializer.Serialize(_settings, JsonOpts);
            File.WriteAllText(tmpPath, json);
            File.Move(tmpPath, SettingsPath, overwrite: true);

            // Set restrictive permissions (owner-only) on Unix-like systems.
            // API keys are stored as plaintext; this reduces exposure from other local users.
            try
            {
                File.SetUnixFileMode(SettingsPath,
                    UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }
            catch (PlatformNotSupportedException)
            {
                // Windows: ACLs are inherited from user profile directory (acceptable).
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[warn] Failed to save settings: {ex.Message}");
        }
    }

    private void ApplySettings()
    {
        // Apply API keys from settings
        foreach (var (group, apiKey) in _settings.ApiKeys)
        {
            foreach (var p in _providers.Where(p => p.Group.Equals(group, StringComparison.OrdinalIgnoreCase)))
            {
                p.ApiKey = apiKey;
            }
        }

        // Apply enabled overrides
        foreach (var (name, enabled) in _settings.Enabled)
        {
            var provider = _providers.FirstOrDefault(
                p => p.Name.Equals(name, StringComparison.OrdinalIgnoreCase));
            if (provider != null)
            {
                provider.Enabled = enabled;
            }
        }
    }

    // ─── Default providers ──────────────────────────────────────────────────

    private static List<ModelProviderConfig> GetDefaultProviders()
    {
        return
        [
            // OpenAI models
            new ModelProviderConfig
            {
                Name = "gpt-4o",
                Type = ProviderType.OpenAi,
                BaseUrl = "https://api.openai.com/v1",
                ModelId = "gpt-4o",
                Group = "openai",
                Temperature = 0.2,
                MaxTokens = 4096
            },
            new ModelProviderConfig
            {
                Name = "gpt-4o-mini",
                Type = ProviderType.OpenAi,
                BaseUrl = "https://api.openai.com/v1",
                ModelId = "gpt-4o-mini",
                Group = "openai",
                Temperature = 0.2,
                MaxTokens = 4096
            },
            new ModelProviderConfig
            {
                Name = "o3-mini",
                Type = ProviderType.OpenAi,
                BaseUrl = "https://api.openai.com/v1",
                ModelId = "o3-mini",
                Group = "openai",
                Temperature = 1.0,
                MaxTokens = 16384
            },

            // Anthropic models
            new ModelProviderConfig
            {
                Name = "claude-sonnet",
                Type = ProviderType.Anthropic,
                BaseUrl = "https://api.anthropic.com",
                ModelId = "claude-sonnet-4-20250514",
                Group = "anthropic",
                Temperature = 0.2,
                MaxTokens = 4096
            },
            new ModelProviderConfig
            {
                Name = "claude-haiku",
                Type = ProviderType.Anthropic,
                BaseUrl = "https://api.anthropic.com",
                ModelId = "claude-haiku-4-20250514",
                Group = "anthropic",
                Temperature = 0.2,
                MaxTokens = 4096
            },
            new ModelProviderConfig
            {
                Name = "claude-opus",
                Type = ProviderType.Anthropic,
                BaseUrl = "https://api.anthropic.com",
                ModelId = "claude-opus-4-20250514",
                Group = "anthropic",
                Temperature = 0.2,
                MaxTokens = 4096
            },

            // Ollama (local)
            new ModelProviderConfig
            {
                Name = "ollama",
                Type = ProviderType.OpenAi,
                BaseUrl = "http://localhost:11434/v1",
                ModelId = "llama3.1",
                Group = "ollama",
                Enabled = false,
                Temperature = 0.2,
                MaxTokens = 4096
            },

            // LM Studio (local)
            new ModelProviderConfig
            {
                Name = "lm-studio",
                Type = ProviderType.OpenAi,
                BaseUrl = "http://localhost:1234/v1",
                ModelId = "default",
                Group = "lmstudio",
                Enabled = false,
                Temperature = 0.2,
                MaxTokens = 4096
            }
        ];
    }
}
