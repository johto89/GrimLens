namespace OpenCodeReview.Models;

/// <summary>
/// Represents a single file to be scanned for code review.
/// Ported from open-code-review internal/model/scan.go.
/// </summary>
public sealed class ScanItem
{
    /// <summary>Relative path of the file within the target directory.</summary>
    public required string Path { get; init; }

    /// <summary>Full text content of the file.</summary>
    public required string Content { get; init; }

    /// <summary>Whether the file was detected as binary (NUL-byte heuristic).</summary>
    public bool IsBinary { get; init; }

    /// <summary>Number of lines in the file content.</summary>
    public int LineCount { get; init; }
}
