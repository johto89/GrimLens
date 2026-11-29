using System.Text.Json;
using OpenCodeReview.Models;

namespace OpenCodeReview.Services;

/// <summary>
/// Manages LLM provider configurations with JSON file persistence.
/// Ported from RedTeamAgents' ModelProviderStore — supports 8 provider types,
/// group-based API key management, and default selection order:
///   OpenCode free → LM Studio → Ollama → provider with ApiKey → any enabled
///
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

    /// <summary>
    /// Detects which local providers (Ollama, LM Studio, OpenCode, local GGUF) are
    /// actually reachable and enables/disables them accordingly.
    /// </summary>
    public async Task DetectLocalProvidersAsync(CancellationToken ct = default)
    {
        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(3) };

        var ollamaAvailable = await TryGetAsync(http, "http://localhost:11434/v1/models", ct);
        SetLocalAvailability(ProviderType.Ollama, ollamaAvailable);
        if (ollamaAvailable)
        {
            await DiscoverOllamaModelsAsync(http, ct);
        }

        var lmStudioAvailable = await TryGetAsync(http, "http://localhost:1234/v1/models", ct);
        SetLocalAvailability(ProviderType.LmStudio, lmStudioAvailable);

        var openCodeAvailable = await TryGetAsync(http, "http://localhost:4096/global/health", ct);
        SetLocalAvailability(ProviderType.OpenCode, openCodeAvailable);

        // Scan for local .gguf models
        ScanLocalModels();

        SaveSettings();
    }

    private static async Task<bool> TryGetAsync(HttpClient http, string url, CancellationToken ct)
    {
        try
        {
            using var response = await http.GetAsync(url, ct);
            return response.IsSuccessStatusCode;
        }
        catch
        {
            return false;
        }
    }

    private async Task DiscoverOllamaModelsAsync(HttpClient http, CancellationToken ct)
    {
        try
        {
            using var response = await http.GetAsync("http://localhost:11434/v1/models", ct);
            if (!response.IsSuccessStatusCode) return;
            var json = await response.Content.ReadAsStringAsync(ct);
            using var doc = JsonDocument.Parse(json);
            if (!doc.RootElement.TryGetProperty("data", out var data)) return;
            foreach (var item in data.EnumerateArray())
            {
                var id = item.TryGetProperty("id", out var idProp) ? idProp.GetString() : null;
                if (string.IsNullOrWhiteSpace(id)) continue;

                var name = $"ollama/{id}";
                if (_providers.Any(p => p.Name.Equals(name, StringComparison.OrdinalIgnoreCase)))
                    continue;

                _providers.Add(new ModelProviderConfig
                {
                    Name = name,
                    Type = ProviderType.Ollama,
                    BaseUrl = "http://localhost:11434",
                    ModelId = id,
                    Group = "ollama",
                    Enabled = true,
                    Temperature = 0.2,
                    MaxTokens = 4096
                });
            }
        }
        catch
        {
            // ignore discovery failures
        }
    }

    private void SetLocalAvailability(ProviderType type, bool available)
    {
        foreach (var p in _providers.Where(p => p.Type == type))
        {
            p.Enabled = available;
            _settings.Enabled[p.Name] = available;
        }
    }

    /// <summary>All known providers (enabled and disabled).</summary>
    public IReadOnlyList<ModelProviderConfig> AllProviders => _providers;

    /// <summary>
    /// Providers available for use: enabled AND either has API key,
    /// is a local provider (Ollama/LmStudio/LlamaSharp/OpenCode),
    /// or has OAuth token (Codex/Copilot).
    /// </summary>
    public IReadOnlyList<ModelProviderConfig> AvailableProviders =>
        _providers.Where(p => p.Enabled && (
            !string.IsNullOrEmpty(p.ApiKey) ||
            p.IsLocal ||
            p.IsOAuth
        )).ToList();

    /// <summary>Name of the last selected provider, if any.</summary>
    public string? LastSelectedProvider => _settings.LastSelectedProvider;

    /// <summary>
    /// Gets the best default provider following RedTeamAgents selection order:
    ///   1. OpenCode free (if available/enabled)
    ///   2. LM Studio (if running)
    ///   3. Ollama (if running)
    ///   4. First provider with an API key
    ///   5. Any enabled provider
    /// </summary>
    public ModelProviderConfig? GetDefaultProvider()
    {
        // If user selected one before, prefer it
        if (!string.IsNullOrEmpty(LastSelectedProvider))
        {
            var last = GetProvider(LastSelectedProvider);
            if (last != null && AvailableProviders.Contains(last))
                return last;
        }

        var available = AvailableProviders;
        if (available.Count == 0) return null;

        // 1. OpenCode free
        var openCodeFree = available.FirstOrDefault(p =>
            p.Type == ProviderType.OpenCode && p.ModelId.Contains("free", StringComparison.OrdinalIgnoreCase));
        if (openCodeFree != null) return openCodeFree;

        // 2. Ollama
        var ollama = available.FirstOrDefault(p => p.Type == ProviderType.Ollama);
        if (ollama != null) return ollama;

        // 3. LM Studio
        var lmStudio = available.FirstOrDefault(p => p.Type == ProviderType.LmStudio);
        if (lmStudio != null) return lmStudio;

        // 4. Provider with API key
        var keyed = available.FirstOrDefault(p => !string.IsNullOrEmpty(p.ApiKey));
        if (keyed != null) return keyed;

        // 5. Any enabled
        return available.FirstOrDefault();
    }

    /// <summary>
    /// Gets distinct API key groups from all providers.
    /// Groups with IsLocal/IsOAuth types are marked so CLI can skip API key prompts.
    /// </summary>
    public IReadOnlyList<string> GetApiKeyGroups()
    {
        return _providers
            .Where(p => p.RequiresApiKey)
            .Select(p => p.Group)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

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

    /// <summary>
    /// Adds a dynamically discovered provider (e.g. local GGUF model).
    /// </summary>
    public void AddProvider(ModelProviderConfig provider)
    {
        // Avoid duplicates
        var existing = _providers.FirstOrDefault(p => p.Name.Equals(provider.Name, StringComparison.OrdinalIgnoreCase));
        if (existing != null) return;
        _providers.Add(provider);
    }

    /// <summary>
    /// Scans local directories for .gguf model files and registers them as LlamaSharp providers.
    /// Directories scanned: local/, models/, and app directory.
    /// </summary>
    public List<ModelProviderConfig> ScanLocalModels()
    {
        var found = new List<ModelProviderConfig>();
        var searchDirs = new[]
        {
            Path.Combine(AppContext.BaseDirectory, "local"),
            Path.Combine(AppContext.BaseDirectory, "models"),
            AppContext.BaseDirectory
        };

        foreach (var dir in searchDirs)
        {
            if (!Directory.Exists(dir)) continue;
            foreach (var ggufFile in Directory.GetFiles(dir, "*.gguf"))
            {
                var fileName = Path.GetFileNameWithoutExtension(ggufFile);
                var providerName = $"llamasharp/{fileName}";

                // Skip if already registered
                if (_providers.Any(p => p.Name.Equals(providerName, StringComparison.OrdinalIgnoreCase)))
                    continue;

                var provider = new ModelProviderConfig
                {
                    Name = providerName,
                    Type = ProviderType.LlamaSharp,
                    BaseUrl = "local",
                    ModelId = fileName,
                    ModelPath = ggufFile,
                    Group = "local-gguf",
                    Enabled = true,
                    Temperature = 0.2,
                    MaxTokens = 2048,
                    ContextSize = 8192
                };

                _providers.Add(provider);
                found.Add(provider);
            }
        }
        return found;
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
            if (!OperatingSystem.IsWindows())
            {
                try
                {
                    File.SetUnixFileMode(SettingsPath,
                        UnixFileMode.UserRead | UnixFileMode.UserWrite);
                }
                catch (PlatformNotSupportedException)
                {
                    // Non-Windows platforms that still do not support it are acceptable.
                }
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

    // ─── Default providers (ported from RedTeamAgents) ──────────────────────

    private static List<ModelProviderConfig> GetDefaultProviders()
    {
        return
        [
            // ── Anthropic ───────────────────────────────────────────────
            new() { Name = "claude-sonnet", Type = ProviderType.Anthropic, BaseUrl = "https://api.anthropic.com",
                    ModelId = "claude-sonnet-4-20250514", Group = "anthropic", Temperature = 0.2, MaxTokens = 4096 },

            // ── Codex (OAuth — ChatGPT Plus/Pro subscription) ───────────
            new() { Name = "codex", Type = ProviderType.Codex,
                    BaseUrl = "https://chatgpt.com/backend-api/codex/v1", ModelId = "gpt-5.3-codex",
                    Group = "codex", Enabled = false, Temperature = 0.2, MaxTokens = 16384 },

            // ── Deep Hat V3 (Kindo) ─────────────────────────────────────
            new() { Name = "deephat-v3", Type = ProviderType.OpenAi,
                    BaseUrl = "https://api.kindo.ai/v1", ModelId = "deephat-v3",
                    Group = "kindo", Enabled = false, Temperature = 0.2, MaxTokens = 8192 },

            // ── GitHub Copilot (device code flow) ───────────────────────
            new() { Name = "copilot", Type = ProviderType.Copilot,
                    BaseUrl = "https://api.githubcopilot.com/v1", ModelId = "gpt-5.4",
                    Group = "copilot", Enabled = false, Temperature = 0.2, MaxTokens = 4096 },

            // ── Groq (Free) ─────────────────────────────────────────────
            new() { Name = "groq/llama-3.1-8b", Type = ProviderType.OpenAi,
                    BaseUrl = "https://api.groq.com/openai/v1", ModelId = "llama-3.1-8b-instant",
                    Group = "groq", Enabled = false, Temperature = 0.2, MaxTokens = 4096 },

            // ── LM Studio (local — supports ModelId "auto") ─────────────
            new() { Name = "lm-studio", Type = ProviderType.LmStudio,
                    BaseUrl = "http://localhost:1234/v1", ModelId = "auto",
                    Group = "lmstudio", Enabled = false, Temperature = 0.2, MaxTokens = 4096 },


            // ── OpenAI ──────────────────────────────────────────────────
            new() { Name = "gpt-4o-mini", Type = ProviderType.OpenAi, BaseUrl = "https://api.openai.com/v1",
                    ModelId = "gpt-4o-mini", Group = "openai", Temperature = 0.2, MaxTokens = 4096 },

            // ── OpenCode Free (6 models — no API key needed) ────────────
            // NOTE: opencode serve exposes /chat/completions directly (no /v1 prefix)
            new() { Name = "opencode/beam-free", Type = ProviderType.OpenCode,
                    BaseUrl = "http://localhost:4096", ModelId = "opencode/beam-free",
                    Group = "opencode-free", Enabled = true, Temperature = 0.2, MaxTokens = 8192 },
            new() { Name = "opencode/deepseek-free", Type = ProviderType.OpenCode,
                    BaseUrl = "http://localhost:4096", ModelId = "opencode/deepseek-v4.1-flash-free",
                    Group = "opencode-free", Enabled = true, Temperature = 0.2, MaxTokens = 8192 },
            new() { Name = "opencode/flint-free", Type = ProviderType.OpenCode,
                    BaseUrl = "http://localhost:4096", ModelId = "opencode/flint-40b-free",
                    Group = "opencode-free", Enabled = true, Temperature = 0.2, MaxTokens = 8192 },
            new() { Name = "opencode/glm-free", Type = ProviderType.OpenCode,
                    BaseUrl = "http://localhost:4096", ModelId = "opencode/glm-5.3-flash-free",
                    Group = "opencode-free", Enabled = true, Temperature = 0.2, MaxTokens = 8192 },
            new() { Name = "opencode/mimo-free", Type = ProviderType.OpenCode,
                    BaseUrl = "http://localhost:4096", ModelId = "opencode/mimo-v2.6-flash-free",
                    Group = "opencode-free", Enabled = true, Temperature = 0.2, MaxTokens = 8192 },
            new() { Name = "opencode/nemotron-free", Type = ProviderType.OpenCode,
                    BaseUrl = "http://localhost:4096", ModelId = "opencode/nemotron-3.5-super-vl-free",
                    Group = "opencode-free", Enabled = true, Temperature = 0.2, MaxTokens = 8192 },

            // ── OpenCode Local (codex/copilot fallback) ─────────────────
            new() { Name = "opencode/codex", Type = ProviderType.OpenCode,
                    BaseUrl = "http://localhost:4096", ModelId = "opencode/codex",
                    Group = "opencode-local", Enabled = true, Temperature = 0.2, MaxTokens = 8192 },
            new() { Name = "opencode/copilot", Type = ProviderType.OpenCode,
                    BaseUrl = "http://localhost:4096", ModelId = "opencode/copilot",
                    Group = "opencode-local", Enabled = true, Temperature = 0.2, MaxTokens = 8192 },

            // ── OpenCode Go (16 models — requires opencode CLI auth) ────
            new() { Name = "opencode-go/beam", Type = ProviderType.OpenCode,
                    BaseUrl = "http://localhost:4096", ModelId = "opencode-go/beam-free",
                     Group = "opencode-go", Enabled = false, Temperature = 0.2, MaxTokens = 8192 },
            new() { Name = "opencode-go/claude-haiku", Type = ProviderType.OpenCode,
                    BaseUrl = "http://localhost:4096", ModelId = "opencode-go/claude-haiku-5-5",
                     Group = "opencode-go", Enabled = false, Temperature = 0.2, MaxTokens = 8192 },
            new() { Name = "opencode-go/deepseek-v4-pro", Type = ProviderType.OpenCode,
                    BaseUrl = "http://localhost:4096", ModelId = "opencode-go/deepseek-v4-pro",
                     Group = "opencode-go", Enabled = false, Temperature = 0.2, MaxTokens = 8192 },
            new() { Name = "opencode-go/deepseek-v4.1-flash", Type = ProviderType.OpenCode,
                    BaseUrl = "http://localhost:4096", ModelId = "opencode-go/deepseek-v4.1-flash",
                     Group = "opencode-go", Enabled = false, Temperature = 0.2, MaxTokens = 8192 },
            new() { Name = "opencode-go/glm-5.3", Type = ProviderType.OpenCode,
                    BaseUrl = "http://localhost:4096", ModelId = "opencode-go/glm-5.3",
                     Group = "opencode-go", Enabled = false, Temperature = 0.2, MaxTokens = 8192 },
            new() { Name = "opencode-go/glm-5.3-flash", Type = ProviderType.OpenCode,
                    BaseUrl = "http://localhost:4096", ModelId = "opencode-go/glm-5.3-flash",
                     Group = "opencode-go", Enabled = false, Temperature = 0.2, MaxTokens = 8192 },
            new() { Name = "opencode-go/gpt-6-luna", Type = ProviderType.OpenCode,
                    BaseUrl = "http://localhost:4096", ModelId = "opencode-go/gpt-6-luna",
                     Group = "opencode-go", Enabled = false, Temperature = 0.2, MaxTokens = 8192 },
            new() { Name = "opencode-go/grok-4.7", Type = ProviderType.OpenCode,
                    BaseUrl = "http://localhost:4096", ModelId = "opencode-go/grok-4.7",
                     Group = "opencode-go", Enabled = false, Temperature = 0.2, MaxTokens = 8192 },
            new() { Name = "opencode-go/iceman-free", Type = ProviderType.OpenCode,
                    BaseUrl = "http://localhost:4096", ModelId = "opencode-go/iceman-contributor-free",
                     Group = "opencode-go", Enabled = false, Temperature = 0.2, MaxTokens = 8192 },
            new() { Name = "opencode-go/kimi-k2.7-code", Type = ProviderType.OpenCode,
                    BaseUrl = "http://localhost:4096", ModelId = "opencode-go/kimi-k2.7-code",
                     Group = "opencode-go", Enabled = false, Temperature = 0.2, MaxTokens = 8192 },
            new() { Name = "opencode-go/kimi-k3", Type = ProviderType.OpenCode,
                    BaseUrl = "http://localhost:4096", ModelId = "opencode-go/kimi-k3",
                     Group = "opencode-go", Enabled = false, Temperature = 0.2, MaxTokens = 8192 },
            new() { Name = "opencode-go/longcat-2.0", Type = ProviderType.OpenCode,
                    BaseUrl = "http://localhost:4096", ModelId = "opencode-go/longcat-2.0",
                     Group = "opencode-go", Enabled = false, Temperature = 0.2, MaxTokens = 8192 },
            new() { Name = "opencode-go/mimo-v2.6-flash", Type = ProviderType.OpenCode,
                    BaseUrl = "http://localhost:4096", ModelId = "opencode-go/mimo-v2.6-flash",
                     Group = "opencode-go", Enabled = false, Temperature = 0.2, MaxTokens = 8192 },
            new() { Name = "opencode-go/minimax-m3.1-flash", Type = ProviderType.OpenCode,
                    BaseUrl = "http://localhost:4096", ModelId = "opencode-go/minimax-m3.1-flash",
                     Group = "opencode-go", Enabled = false, Temperature = 0.2, MaxTokens = 8192 },
            new() { Name = "opencode-go/qwen3.8-flash", Type = ProviderType.OpenCode,
                    BaseUrl = "http://localhost:4096", ModelId = "opencode-go/qwen3.8-flash",
                     Group = "opencode-go", Enabled = false, Temperature = 0.2, MaxTokens = 8192 },
            new() { Name = "opencode-go/step-5-preview", Type = ProviderType.OpenCode,
                    BaseUrl = "http://localhost:4096", ModelId = "opencode-go/step-5-preview",
                     Group = "opencode-go", Enabled = false, Temperature = 0.2, MaxTokens = 8192 },

            // ── OpenRouter (Free) ───────────────────────────────────────
            new() { Name = "openrouter/llama-3.1-8b", Type = ProviderType.OpenAi,
                    BaseUrl = "https://openrouter.ai/api/v1", ModelId = "meta-llama/llama-3.1-8b-instruct:free",
                    Group = "openrouter", Enabled = false, Temperature = 0.2, MaxTokens = 4096 },
        ];
    }
}
