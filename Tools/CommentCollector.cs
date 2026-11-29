using OpenCodeReview.Models;

namespace OpenCodeReview.Tools;

/// <summary>
/// Thread-safe collection of LLM review comments.
/// Ported from open-code-review internal/tool/comment_collector.go.
/// </summary>
public sealed class CommentCollector
{
    private readonly object _lock = new();
    private readonly List<LlmComment> _comments = [];

    /// <summary>Adds a single comment to the collection.</summary>
    public void Add(LlmComment comment)
    {
        lock (_lock)
        {
            _comments.Add(comment);
        }
    }

    /// <summary>Adds multiple comments to the collection.</summary>
    public void AddRange(IEnumerable<LlmComment> comments)
    {
        lock (_lock)
        {
            _comments.AddRange(comments);
        }
    }

    /// <summary>Returns a snapshot of all collected comments.</summary>
    public List<LlmComment> Snapshot()
    {
        lock (_lock)
        {
            return [.. _comments];
        }
    }

    /// <summary>Returns all comments for a specific file path.</summary>
    public List<LlmComment> CommentsForPath(string path)
    {
        lock (_lock)
        {
            return _comments.Where(c => c.Path == path).ToList();
        }
    }

    /// <summary>Total number of collected comments.</summary>
    public int Count
    {
        get
        {
            lock (_lock) { return _comments.Count; }
        }
    }

    /// <summary>
    /// Returns comments collected since the given index (for batch-level dedup).
    /// </summary>
    public List<LlmComment> Since(int startIndex)
    {
        lock (_lock)
        {
            if (startIndex >= _comments.Count) return [];
            return _comments.GetRange(startIndex, _comments.Count - startIndex);
        }
    }

    /// <summary>
    /// Replaces comments from startIndex onward with the provided list.
    /// Used after deduplication.
    /// </summary>
    public void ReplaceSince(int startIndex, List<LlmComment> replacement)
    {
        lock (_lock)
        {
            if (startIndex < _comments.Count)
            {
                _comments.RemoveRange(startIndex, _comments.Count - startIndex);
            }
            _comments.AddRange(replacement);
        }
    }
}
