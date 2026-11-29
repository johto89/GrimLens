using System.Reflection;
using System.Text.Json;
using OpenCodeReview.Models;

namespace OpenCodeReview.Config.Templates;

/// <summary>
/// Loads and processes scan templates with placeholder substitution.
/// Ported from open-code-review internal/config/template/template.go.
/// </summary>
public static class TemplateEngine
{
    private static volatile ScanTemplate? _cachedTemplate;
    private static readonly object _cacheLock = new();

    /// <summary>
    /// Loads the default scan template from embedded resources. Thread-safe.
    /// </summary>
    public static ScanTemplate LoadDefault()
    {
        if (_cachedTemplate != null) return _cachedTemplate;

        lock (_cacheLock)
        {
            if (_cachedTemplate != null) return _cachedTemplate;

            var assembly = Assembly.GetExecutingAssembly();
            var resourceName = "OpenCodeReview.Config.Templates.scan_template.json";

            using var stream = assembly.GetManifestResourceStream(resourceName)
                ?? throw new InvalidOperationException("Embedded scan_template.json not found.");

            var template = JsonSerializer.Deserialize<ScanTemplate>(stream, new JsonSerializerOptions
            {
                PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower
            }) ?? throw new InvalidOperationException("Failed to deserialize scan_template.json.");

            _cachedTemplate = template;
            return template;
        }
    }

    /// <summary>
    /// Renders conversation messages by substituting template placeholders.
    /// </summary>
    /// <param name="conversation">The conversation template to render.</param>
    /// <param name="variables">Placeholder values to substitute.</param>
    /// <returns>List of chat messages with placeholders replaced.</returns>
    public static List<ChatMessage> RenderMessages(
        LlmConversation conversation,
        Dictionary<string, string> variables)
    {
        var messages = new List<ChatMessage>();

        foreach (var msg in conversation.Messages)
        {
            var content = SubstitutePlaceholders(msg.Content, variables);
            messages.Add(new ChatMessage
            {
                Role = msg.Role,
                Content = content
            });
        }

        return messages;
    }

    /// <summary>
    /// Substitutes all {{key}} placeholders in the template string.
    /// Supported placeholders:
    ///   {{file_content}} - Full source code of the file being reviewed
    ///   {{current_file_path}} - Relative path of the file
    ///   {{system_rule}} - Language-specific review rules
    ///   {{plan_guidance}} - Output from the plan task
    ///   {{requirement_background}} - User-provided context
    ///   {{change_files}} - List of changed files in the scan
    ///   {{current_system_date_time}} - Current date/time
    ///   {{comments_json}} - JSON-serialized comments for dedup
    ///   {{project_summary_input}} - Aggregated file summaries
    /// </summary>
    public static string SubstitutePlaceholders(string template, Dictionary<string, string> variables)
    {
        var result = template;
        foreach (var (key, value) in variables)
        {
            result = result.Replace($"{{{{{key}}}}}", value);
        }

        // Always substitute date/time
        result = result.Replace("{{current_system_date_time}}",
            DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss UTC"));

        return result;
    }
}
