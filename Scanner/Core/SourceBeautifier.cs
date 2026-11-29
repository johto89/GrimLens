using System.Text;
using System.Text.Json;

namespace OpenCodeReview.Scanner.Core;

/// <summary>
/// Reformats minified/single-line source for the line-oriented pattern engine.
/// Original file is never modified — beautified text is scanned in memory.
/// Ported from RedTeamAgents.Runtime.SourceScan.SourceBeautifier.
/// </summary>
public static class SourceBeautifier
{
    private static readonly HashSet<string> BraceLanguages = new(StringComparer.OrdinalIgnoreCase)
    {
        "javascript", "typescript", "java", "csharp", "c", "cpp", "go", "rust", "php",
        "kotlin", "swift", "scala", "dart", "groovy", "objectivec", "solidity", "vlang",
        "zig", "d", "crystal", "nim", "sql", "shell", "powershell", "perl", "ruby",
    };

    public static bool IsLikelyMinified(string content, int maxLineLength = 2000)
    {
        if (string.IsNullOrEmpty(content) || content.Length < 40) return false;
        var lines = content.Split('\n');
        int nonEmpty = 0, longest = 0;
        foreach (var line in lines)
        {
            if (line.Trim().Length == 0) continue;
            nonEmpty++;
            longest = Math.Max(longest, line.Length);
        }
        if (nonEmpty == 0) return false;
        var avg = content.Length / (double)nonEmpty;
        return longest > maxLineLength || (nonEmpty <= 3 && avg > 800);
    }

    public static string Beautify(string content, string language, int maxLineLength, out bool beautified)
    {
        beautified = false;
        if (string.IsNullOrEmpty(content) || !IsLikelyMinified(content, maxLineLength))
            return content;

        var norm = language.ToLowerInvariant();
        var formatted = norm switch
        {
            "json" => FormatJson(content),
            "html" or "xml" => FormatMarkup(content),
            "css" => FormatBraces(content, css: true),
            "python" => FormatBraces(content, css: false, splitOnBraces: false),
            _ when BraceLanguages.Contains(norm) => FormatBraces(content, css: false),
            _ => content,
        };

        if (formatted.Length == 0 || string.Equals(formatted, content, StringComparison.Ordinal))
            return content;

        beautified = true;
        return WrapLongLines(formatted, maxLineLength);
    }

    // ── Format handlers ──────────────────────────────────────────────

    private static string FormatJson(string content)
    {
        try
        {
            using var doc = JsonDocument.Parse(content, new JsonDocumentOptions
            {
                AllowTrailingCommas = true,
                CommentHandling = JsonCommentHandling.Skip,
                MaxDepth = 256,
            });
            return JsonSerializer.Serialize(doc.RootElement, new JsonSerializerOptions { WriteIndented = true });
        }
        catch (JsonException) { return FormatBraces(content, css: false); }
    }

    private static string FormatMarkup(string content)
    {
        var sb = new StringBuilder(content.Length + content.Length / 8);
        bool inTag = false;
        char quote = '\0';
        for (int i = 0; i < content.Length; i++)
        {
            var c = content[i];
            if (quote != '\0')
            {
                sb.Append(c);
                if (c == '\\' && i + 1 < content.Length) sb.Append(content[++i]);
                else if (c == quote) quote = '\0';
                continue;
            }
            if (c is '"' or '\'') { quote = c; sb.Append(c); continue; }
            if (c == '<') { inTag = true; sb.Append(c); continue; }
            if (c == '>' && inTag)
            {
                inTag = false; sb.Append(c);
                if (i + 1 < content.Length && content[i + 1] is not ('\r' or '\n')) sb.Append('\n');
                continue;
            }
            sb.Append(c);
        }
        return sb.ToString();
    }

    private static string FormatBraces(string content, bool css, bool splitOnBraces = true)
    {
        var sb = new StringBuilder(content.Length + content.Length / 8);
        char prev = '\0';
        for (int i = 0; i < content.Length; i++)
        {
            var c = content[i];
            if (c is '"' or '\'') { i = CopyQuoted(content, i, c, sb); prev = c; continue; }
            if (c == '`' && !css) { i = CopyTemplate(content, i, sb); prev = '`'; continue; }
            if (c == '/' && i + 1 < content.Length && content[i + 1] == '/') { i = CopyLineComment(content, i, sb); continue; }
            if (c == '/' && i + 1 < content.Length && content[i + 1] == '*') { i = CopyBlockComment(content, i, sb); continue; }
            if (c == '/' && !css && CanStartRegex(prev))
            {
                var end = FindRegexEnd(content, i);
                if (end > i) { sb.Append(content, i, end - i + 1); i = end; prev = '/'; continue; }
            }

            sb.Append(c);
            var next = i + 1 < content.Length ? content[i + 1] : '\0';
            var previous = i > 0 ? content[i - 1] : '\0';
            var jsx = (c == '{' && next == '{') || (c == '{' && previous == '{')
                   || (c == '}' && previous == '}') || (c == '}' && next == '}');
            if (c == ';' || (splitOnBraces && (c is '{' or '}') && !jsx))
            {
                if (i + 1 < content.Length && content[i + 1] is not ('\r' or '\n')) sb.Append('\n');
            }
            else if (c == ',') sb.Append(' ');
            if (!char.IsWhiteSpace(c)) prev = c;
        }
        return sb.ToString();
    }

    // ── String/comment copy helpers ──────────────────────────────────

    private static int CopyQuoted(string s, int start, char q, StringBuilder sb)
    {
        sb.Append(q);
        int i = start + 1;
        while (i < s.Length)
        {
            var c = s[i]; sb.Append(c);
            if (c == '\\' && i + 1 < s.Length) { sb.Append(s[++i]); i++; continue; }
            i++;
            if (c == q || c is '\r' or '\n') return i - 1;
        }
        return s.Length - 1;
    }

    private static int CopyTemplate(string s, int start, StringBuilder sb)
    {
        sb.Append('`');
        int i = start + 1;
        while (i < s.Length)
        {
            var c = s[i]; sb.Append(c);
            if (c == '\\' && i + 1 < s.Length) { sb.Append(s[++i]); i++; continue; }
            i++;
            if (c == '`') return i - 1;
        }
        return s.Length - 1;
    }

    private static int CopyLineComment(string s, int start, StringBuilder sb)
    {
        var end = s.IndexOf('\n', start);
        if (end < 0) { sb.Append(s, start, s.Length - start); return s.Length - 1; }
        sb.Append(s, start, end - start);
        return end - 1;
    }

    private static int CopyBlockComment(string s, int start, StringBuilder sb)
    {
        var end = s.IndexOf("*/", start + 2, StringComparison.Ordinal);
        if (end < 0) { sb.Append(s, start, s.Length - start); return s.Length - 1; }
        sb.Append(s, start, end + 2 - start);
        return end + 1;
    }

    private static bool CanStartRegex(char prev) =>
        prev is '\0' or '(' or '=' or '[' or '{' or ',' or ':' or ';' or '!' or '&' or '|'
            or '?' or '+' or '-' or '*' or '%' or '^' or '~' or '<' or '>';

    private static int FindRegexEnd(string s, int start)
    {
        int i = start + 1;
        bool inClass = false;
        while (i < s.Length)
        {
            var c = s[i];
            if (c == '\\') { i += 2; continue; }
            if (c == '[') inClass = true;
            else if (c == ']') inClass = false;
            else if (c == '/' && !inClass) return i;
            else if (c is '\r' or '\n') return -1;
            i++;
        }
        return -1;
    }

    // ── Long line wrapping ───────────────────────────────────────────

    private static string WrapLongLines(string content, int maxLen)
    {
        if (maxLen <= 0) return content;
        var sb = new StringBuilder(content.Length + content.Length / 10);
        foreach (var raw in content.Split('\n'))
        {
            var line = raw.TrimEnd('\r');
            while (line.Length > maxLen)
            {
                var cut = FindSafeBreak(line, maxLen);
                if (cut <= 0) break;
                sb.AppendLine(line[..cut].TrimEnd());
                line = line[cut..].TrimStart();
            }
            sb.AppendLine(line);
        }
        return sb.ToString();
    }

    private static int FindSafeBreak(string line, int max)
    {
        var limit = Math.Min(max, line.Length - 1);
        char inStr = '\0';
        int last = -1;
        for (int i = 0; i < limit; i++)
        {
            var c = line[i];
            if (inStr != '\0')
            {
                if (c == '\\') i++;
                else if (c == inStr) inStr = '\0';
                continue;
            }
            if (c is '"' or '\'' or '`') { inStr = c; continue; }
            if (c is ',' or ';' or ' ' or '&' or '|' or '+' or '-') last = i + 1;
        }
        return last > 20 ? last : -1;
    }
}
