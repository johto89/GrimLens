using System.Text;
using LLama;
using LLama.Common;
using LLama.Sampling;
using OpenCodeReview.Models;

namespace OpenCodeReview.Services;

public sealed class LocalLlamaService : IDisposable
{
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly Dictionary<string, LoadedModel> _models = new(StringComparer.OrdinalIgnoreCase);
    private bool _disposed;

    // ChatML markers for Qwen/DeepHat
    private const string ImStart = "<|im_start|>";
    private const string ImEnd = "<|im_end|>";

    public async Task<string> CompleteAsync(
        string systemPrompt,
        IReadOnlyList<ChatMessage> messages,
        ModelProviderConfig provider,
        CancellationToken ct = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        var modelPath = ResolveModelPath(provider);
        if (modelPath.Length == 0 || !File.Exists(modelPath))
        {
            throw new FileNotFoundException(
                $"Local GGUF model not found for '{provider.Name}'. " +
                $"Put the .gguf file in the local/ or models/ folder. Expected: {modelPath}",
                modelPath);
        }

        var contextSize = Math.Clamp(provider.ContextSize <= 0 ? 8192 : provider.ContextSize, 512, 131072);
        var maxTokens = Math.Clamp(provider.MaxTokens <= 0 ? 2048 : provider.MaxTokens, 16, 8192);
        var prompt = BuildChatMlPrompt(systemPrompt, messages, contextSize, maxTokens);

        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var model = await GetOrLoadAsync(modelPath, provider, contextSize, ct).ConfigureAwait(false);
            var sampling = new DefaultSamplingPipeline
            {
                Temperature = (float)Math.Clamp(provider.Temperature, 0, 2)
            };
            var inference = new InferenceParams
            {
                MaxTokens = maxTokens,
                AntiPrompts = new[] { ImEnd },
                SamplingPipeline = sampling
            };

            var builder = new StringBuilder();
            await foreach (var token in model.Executor.InferAsync(prompt, inference, ct).ConfigureAwait(false))
            {
                builder.Append(token);
            }

            var text = builder.ToString()
                .Replace(ImEnd, string.Empty, StringComparison.Ordinal)
                .Trim();

            if (text.Length == 0)
            {
                throw new InvalidOperationException(
                    $"Local model '{provider.ModelId}' returned an empty response.");
            }

            return text;
        }
        finally
        {
            _gate.Release();
        }
    }

    public static string ResolveModelPath(ModelProviderConfig provider)
    {
        var configured = (provider.ModelPath ?? string.Empty).Trim();
        if (configured.Length == 0) return string.Empty;

        configured = Environment.ExpandEnvironmentVariables(configured);
        if (Path.IsPathRooted(configured))
            return Path.GetFullPath(configured);

        var candidates = new[]
        {
            Path.Combine(AppContext.BaseDirectory, configured),
            Path.Combine(Directory.GetCurrentDirectory(), configured)
        };
        var existing = candidates.FirstOrDefault(File.Exists);
        return Path.GetFullPath(existing ?? candidates[0]);
    }

    private async Task<LoadedModel> GetOrLoadAsync(
        string modelPath, ModelProviderConfig provider, int contextSize, CancellationToken ct)
    {
        var key = $"{modelPath}|{contextSize}|{provider.GpuLayers}";
        if (_models.TryGetValue(key, out var existing)) return existing;

        foreach (var stale in _models.Where(pair =>
            string.Equals(pair.Value.ModelPath, modelPath, StringComparison.OrdinalIgnoreCase)).ToList())
        {
            _models.Remove(stale.Key);
            stale.Value.Dispose();
        }

        var parameters = new ModelParams(modelPath)
        {
            ContextSize = (uint)contextSize,
            GpuLayerCount = Math.Max(0, provider.GpuLayers)
        };

        var loaded = await Task.Run(() =>
        {
            var weights = LLamaWeights.LoadFromFile(parameters);
            var executor = new StatelessExecutor(weights, parameters) { ApplyTemplate = false };
            return new LoadedModel(modelPath, weights, parameters, executor);
        }, ct).ConfigureAwait(false);

        _models[key] = loaded;
        return loaded;
    }

    internal static string BuildChatMlPrompt(
        string systemPrompt, IReadOnlyList<ChatMessage> messages, int contextSize, int maxTokens)
    {
        var system = string.IsNullOrWhiteSpace(systemPrompt)
            ? "You are a helpful assistant."
            : systemPrompt.Trim();

        var history = messages
            .Where(m => !string.IsNullOrWhiteSpace(m.Content) && m.Role != "system")
            .Select(m => new ChatMessage { Role = m.Role, Content = m.Content.Trim() })
            .ToList();

        if (history.Count == 0)
            history.Add(new ChatMessage { Role = "user", Content = "Hello." });

        var budgetChars = Math.Max(1024, (contextSize - maxTokens - 64) * 4);

        string Build()
        {
            var sb = new StringBuilder();
            sb.Append("<|im_start|>system\n").Append(system).Append("<|im_end|>\n");
            foreach (var m in history)
            {
                var role = m.Role == "assistant" ? "assistant" : "user";
                sb.Append("<|im_start|>").Append(role).Append('\n')
                  .Append(m.Content).Append("<|im_end|>\n");
            }
            sb.Append("<|im_start|>assistant\n");
            return sb.ToString();
        }

        var prompt = Build();
        while (prompt.Length > budgetChars && history.Count > 1)
        {
            history.RemoveAt(0);
            prompt = Build();
        }

        return prompt;
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        foreach (var m in _models.Values) m.Dispose();
        _models.Clear();
        _gate.Dispose();
    }

    private sealed class LoadedModel : IDisposable
    {
        public LoadedModel(string modelPath, LLamaWeights weights, ModelParams parameters, StatelessExecutor executor)
        {
            ModelPath = modelPath;
            Weights = weights;
            Parameters = parameters;
            Executor = executor;
        }
        public string ModelPath { get; }
        public LLamaWeights Weights { get; }
        public ModelParams Parameters { get; }
        public StatelessExecutor Executor { get; }
        public void Dispose()
        {
            (Executor as IDisposable)?.Dispose();
            Weights.Dispose();
        }
    }
}
