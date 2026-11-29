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

        // 2. LM Studio
        var lmStudio = available.FirstOrDefault(p => p.Type == ProviderType.LmStudio);
        if (lmStudio != null) return lmStudio;

        // 3. Ollama
        var ollama = available.FirstOrDefault(p => p.Type == ProviderType.Ollama);
        if (ollama != null) return ollama;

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
                var providerName = $"local/{fileName}";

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
                    MaxTokens = 4096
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

    // ─── Default providers (ported from RedTeamAgents) ──────────────────────

    private static List<ModelProviderConfig> GetDefaultProviders()
    {
        return
        [
            // ── OpenAI ──────────────────────────────────────────────────
            new() { Name = "gpt-4o", Type = ProviderType.OpenAi, BaseUrl = "https://api.openai.com/v1",
                    ModelId = "gpt-4o", Group = "openai", Temperature = 0.2, MaxTokens = 4096 },
            new() { Name = "gpt-4o-mini", Type = ProviderType.OpenAi, BaseUrl = "https://api.openai.com/v1",
                    ModelId = "gpt-4o-mini", Group = "openai", Temperature = 0.2, MaxTokens = 4096 },
            new() { Name = "o3-mini", Type = ProviderType.OpenAi, BaseUrl = "https://api.openai.com/v1",
                    ModelId = "o3-mini", Group = "openai", Temperature = 1.0, MaxTokens = 16384 },

            // ── Anthropic ───────────────────────────────────────────────
            new() { Name = "claude-sonnet", Type = ProviderType.Anthropic, BaseUrl = "https://api.anthropic.com",
                    ModelId = "claude-sonnet-4-20250514", Group = "anthropic", Temperature = 0.2, MaxTokens = 4096 },
            new() { Name = "claude-haiku", Type = ProviderType.Anthropic, BaseUrl = "https://api.anthropic.com",
                    ModelId = "claude-haiku-4-20250514", Group = "anthropic", Temperature = 0.2, MaxTokens = 4096 },
            new() { Name = "claude-opus", Type = ProviderType.Anthropic, BaseUrl = "https://api.anthropic.com",
                    ModelId = "claude-opus-4-20250514", Group = "anthropic", Temperature = 0.2, MaxTokens = 4096 },

            // ── OpenCode Free (6 models — no API key needed) ────────────
            new() { Name = "opencode/deepseek-free", Type = ProviderType.OpenCode,
                    BaseUrl = "http://localhost:4096/v1", ModelId = "opencode/deepseek-v4.1-flash-free",
                    Group = "opencode-free", Enabled = true, Temperature = 0.2, MaxTokens = 8192 },
            new() { Name = "opencode/beam-free", Type = ProviderType.OpenCode,
                    BaseUrl = "http://localhost:4096/v1", ModelId = "opencode/beam-free",
                    Group = "opencode-free", Enabled = true, Temperature = 0.2, MaxTokens = 8192 },
            new() { Name = "opencode/flint-free", Type = ProviderType.OpenCode,
                    BaseUrl = "http://localhost:4096/v1", ModelId = "opencode/flint-40b-free",
                    Group = "opencode-free", Enabled = true, Temperature = 0.2, MaxTokens = 8192 },
            new() { Name = "opencode/glm-free", Type = ProviderType.OpenCode,
                    BaseUrl = "http://localhost:4096/v1", ModelId = "opencode/glm-5.3-flash-free",
                    Group = "opencode-free", Enabled = true, Temperature = 0.2, MaxTokens = 8192 },
            new() { Name = "opencode/mimo-free", Type = ProviderType.OpenCode,
                    BaseUrl = "http://localhost:4096/v1", ModelId = "opencode/mimo-v2.6-flash-free",
                    Group = "opencode-free", Enabled = true, Temperature = 0.2, MaxTokens = 8192 },
            new() { Name = "opencode/nemotron-free", Type = ProviderType.OpenCode,
                    BaseUrl = "http://localhost:4096/v1", ModelId = "opencode/nemotron-3.5-super-vl-free",
                    Group = "opencode-free", Enabled = true, Temperature = 0.2, MaxTokens = 8192 },

            // ── OpenCode Go (16 models — requires opencode CLI auth) ────
            new() { Name = "opencode-go/deepseek-v3", Type = ProviderType.OpenCode,
                    BaseUrl = "https://opencode.ai/inference/go/openai/v1", ModelId = "deepseek-chat",
                    Group = "opencode-go", Enabled = false, Temperature = 0.2, MaxTokens = 8192 },
            new() { Name = "opencode-go/deepseek-r1", Type = ProviderType.OpenCode,
                    BaseUrl = "https://opencode.ai/inference/go/openai/v1", ModelId = "deepseek-reasoner",
                    Group = "opencode-go", Enabled = false, Temperature = 0.2, MaxTokens = 8192 },
            new() { Name = "opencode-go/gpt-4.1-mini", Type = ProviderType.OpenCode,
                    BaseUrl = "https://opencode.ai/inference/go/openai/v1", ModelId = "gpt-4.1-mini",
                    Group = "opencode-go", Enabled = false, Temperature = 0.2, MaxTokens = 8192 },
            new() { Name = "opencode-go/gpt-4.1-nano", Type = ProviderType.OpenCode,
                    BaseUrl = "https://opencode.ai/inference/go/openai/v1", ModelId = "gpt-4.1-nano",
                    Group = "opencode-go", Enabled = false, Temperature = 0.2, MaxTokens = 8192 },
            new() { Name = "opencode-go/o4-mini", Type = ProviderType.OpenCode,
                    BaseUrl = "https://opencode.ai/inference/go/openai/v1", ModelId = "o4-mini",
                    Group = "opencode-go", Enabled = false, Temperature = 1.0, MaxTokens = 16384 },
            new() { Name = "opencode-go/claude-sonnet", Type = ProviderType.OpenCode,
                    BaseUrl = "https://opencode.ai/inference/go/openai/v1", ModelId = "claude-sonnet-4-20250514",
                    Group = "opencode-go", Enabled = false, Temperature = 0.2, MaxTokens = 8192 },
            new() { Name = "opencode-go/gemini-2.5-flash", Type = ProviderType.OpenCode,
                    BaseUrl = "https://opencode.ai/inference/go/openai/v1", ModelId = "gemini-2.5-flash-preview-04-17",
                    Group = "opencode-go", Enabled = false, Temperature = 0.2, MaxTokens = 8192 },
            new() { Name = "opencode-go/gemini-2.5-pro", Type = ProviderType.OpenCode,
                    BaseUrl = "https://opencode.ai/inference/go/openai/v1", ModelId = "gemini-2.5-pro-preview-05-06",
                    Group = "opencode-go", Enabled = false, Temperature = 0.2, MaxTokens = 8192 },
            new() { Name = "opencode-go/llama-4-scout", Type = ProviderType.OpenCode,
                    BaseUrl = "https://opencode.ai/inference/go/openai/v1", ModelId = "meta-llama/Llama-4-Scout-17B-16E-Instruct",
                    Group = "opencode-go", Enabled = false, Temperature = 0.2, MaxTokens = 8192 },
            new() { Name = "opencode-go/llama-4-maverick", Type = ProviderType.OpenCode,
                    BaseUrl = "https://opencode.ai/inference/go/openai/v1", ModelId = "meta-llama/Llama-4-Maverick-17B-128E-Instruct-FP8",
                    Group = "opencode-go", Enabled = false, Temperature = 0.2, MaxTokens = 8192 },
            new() { Name = "opencode-go/qwen-3-235b", Type = ProviderType.OpenCode,
                    BaseUrl = "https://opencode.ai/inference/go/openai/v1", ModelId = "Qwen/Qwen3-235B-A22B",
                    Group = "opencode-go", Enabled = false, Temperature = 0.2, MaxTokens = 8192 },
            new() { Name = "opencode-go/qwen-3-30b", Type = ProviderType.OpenCode,
                    BaseUrl = "https://opencode.ai/inference/go/openai/v1", ModelId = "Qwen/Qwen3-30B-A3B",
                    Group = "opencode-go", Enabled = false, Temperature = 0.2, MaxTokens = 8192 },
            new() { Name = "opencode-go/codex-mini", Type = ProviderType.OpenCode,
                    BaseUrl = "https://opencode.ai/inference/go/openai/v1", ModelId = "codex-mini-latest",
                    Group = "opencode-go", Enabled = false, Temperature = 0.2, MaxTokens = 16384 },
            new() { Name = "opencode-go/o3", Type = ProviderType.OpenCode,
                    BaseUrl = "https://opencode.ai/inference/go/openai/v1", ModelId = "o3",
                    Group = "opencode-go", Enabled = false, Temperature = 1.0, MaxTokens = 16384 },
            new() { Name = "opencode-go/o3-mini", Type = ProviderType.OpenCode,
                    BaseUrl = "https://opencode.ai/inference/go/openai/v1", ModelId = "o3-mini",
                    Group = "opencode-go", Enabled = false, Temperature = 1.0, MaxTokens = 16384 },
            new() { Name = "opencode-go/grok-3-mini", Type = ProviderType.OpenCode,
                    BaseUrl = "https://opencode.ai/inference/go/openai/v1", ModelId = "grok-3-mini-fast-latest",
                    Group = "opencode-go", Enabled = false, Temperature = 0.2, MaxTokens = 8192 },

            // ── Deep Hat V3 (Kindo) ─────────────────────────────────────
            new() { Name = "deephat-v3", Type = ProviderType.OpenAi,
                    BaseUrl = "https://api.kindo.ai/v1", ModelId = "deephat-v3",
                    Group = "kindo", Enabled = false, Temperature = 0.2, MaxTokens = 8192 },

            // ── Groq ────────────────────────────────────────────────────
            new() { Name = "groq/llama-3.3-70b", Type = ProviderType.OpenAi,
                    BaseUrl = "https://api.groq.com/openai/v1", ModelId = "llama-3.3-70b-versatile",
                    Group = "groq", Enabled = false, Temperature = 0.2, MaxTokens = 4096 },

            // ── OpenRouter ──────────────────────────────────────────────
            new() { Name = "openrouter/auto", Type = ProviderType.OpenAi,
                    BaseUrl = "https://openrouter.ai/api/v1", ModelId = "openrouter/auto",
                    Group = "openrouter", Enabled = false, Temperature = 0.2, MaxTokens = 4096 },

            // ── Ollama (local — BaseUrl has NO /v1) ─────────────────────
            new() { Name = "ollama", Type = ProviderType.Ollama,
                    BaseUrl = "http://localhost:11434", ModelId = "llama3.1",
                    Group = "ollama", Enabled = false, Temperature = 0.2, MaxTokens = 4096 },

            // ── LM Studio (local — supports ModelId "auto") ─────────────
            new() { Name = "lm-studio", Type = ProviderType.LmStudio,
                    BaseUrl = "http://localhost:1234/v1", ModelId = "auto",
                    Group = "lmstudio", Enabled = false, Temperature = 0.2, MaxTokens = 4096 },

            // ── Codex (OAuth — no API key) ──────────────────────────────
            new() { Name = "codex", Type = ProviderType.Codex,
                    BaseUrl = "https://chatgpt.com/backend-api/codex/v1", ModelId = "codex-mini-latest",
                    Group = "codex", Enabled = false, Temperature = 0.2, MaxTokens = 16384 },

            // ── GitHub Copilot (device code flow — no API key) ──────────
            new() { Name = "copilot", Type = ProviderType.Copilot,
                    BaseUrl = "https://api.githubcopilot.com/v1", ModelId = "gpt-4o",
                    Group = "copilot", Enabled = false, Temperature = 0.2, MaxTokens = 4096 },
        ];
    }
}
