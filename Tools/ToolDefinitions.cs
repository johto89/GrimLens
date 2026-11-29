using System.Text.Json;
using OpenCodeReview.Models;

namespace OpenCodeReview.Tools;

/// <summary>
/// Defines all tools available to the LLM during code review.
/// Ported from open-code-review internal/tool/definitions.go.
/// </summary>
public static class ToolDefinitions
{
    public static List<ToolDefinition> GetScanTools()
    {
        return
        [
            TaskDone(),
            CodeComment(),
            CodeSearch(),
            FileRead(),
            FileFind()
        ];
    }

    private static ToolDefinition TaskDone() => new()
    {
        Function = new FunctionDefinition
        {
            Name = "task_done",
            Description = "Signal that you have finished reviewing the current file. Call this when you have reported all findings or determined that no issues exist.",
            Parameters = JsonDocument.Parse("""
            {
                "type": "object",
                "properties": {
                    "state": {
                        "type": "string",
                        "enum": ["DONE", "FAILED"],
                        "description": "DONE when review is complete, FAILED if unable to review."
                    }
                },
                "required": ["state"]
            }
            """).RootElement
        }
    };

    private static ToolDefinition CodeComment() => new()
    {
        Function = new FunctionDefinition
        {
            Name = "code_comment",
            Description = "Submit one or more code review comments. Batch multiple findings into a single call when possible.",
            Parameters = JsonDocument.Parse("""
            {
                "type": "object",
                "properties": {
                    "comments": {
                        "type": "array",
                        "description": "Array of review comments.",
                        "items": {
                            "type": "object",
                            "properties": {
                                "path": {
                                    "type": "string",
                                    "description": "File path the comment refers to."
                                },
                                "start_line": {
                                    "type": "integer",
                                    "description": "Start line number (1-based)."
                                },
                                "end_line": {
                                    "type": "integer",
                                    "description": "End line number (1-based, inclusive)."
                                },
                                "content": {
                                    "type": "string",
                                    "description": "Description of the issue found."
                                },
                                "existing_code": {
                                    "type": "string",
                                    "description": "The problematic code snippet."
                                },
                                "suggestion_code": {
                                    "type": "string",
                                    "description": "Suggested replacement code."
                                },
                                "category": {
                                    "type": "string",
                                    "enum": ["bug", "security", "performance", "maintainability", "test", "style", "documentation", "other"],
                                    "description": "Category of the finding."
                                },
                                "severity": {
                                    "type": "string",
                                    "enum": ["critical", "high", "medium", "low"],
                                    "description": "Severity of the finding."
                                }
                            },
                            "required": ["content", "category", "severity"]
                        }
                    }
                },
                "required": ["comments"]
            }
            """).RootElement
        }
    };

    private static ToolDefinition CodeSearch() => new()
    {
        Function = new FunctionDefinition
        {
            Name = "code_search",
            Description = "Search for a pattern in the project files. Use this when you need to understand how a symbol is used elsewhere.",
            Parameters = JsonDocument.Parse("""
            {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "The text pattern to search for."
                    },
                    "path_pattern": {
                        "type": "string",
                        "description": "Optional glob pattern to restrict search to specific paths."
                    }
                },
                "required": ["query"]
            }
            """).RootElement
        }
    };

    private static ToolDefinition FileRead() => new()
    {
        Function = new FunctionDefinition
        {
            Name = "file_read",
            Description = "Read the content of another file in the project for context. Do NOT use this to re-read the current file being reviewed.",
            Parameters = JsonDocument.Parse("""
            {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Relative path of the file to read."
                    }
                },
                "required": ["path"]
            }
            """).RootElement
        }
    };

    private static ToolDefinition FileFind() => new()
    {
        Function = new FunctionDefinition
        {
            Name = "file_find",
            Description = "Find files matching a name pattern in the project.",
            Parameters = JsonDocument.Parse("""
            {
                "type": "object",
                "properties": {
                    "pattern": {
                        "type": "string",
                        "description": "File name or glob pattern to search for."
                    }
                },
                "required": ["pattern"]
            }
            """).RootElement
        }
    };
}
