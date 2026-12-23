using LinkSafetyChecker.Models;

namespace LinkSafetyChecker.Security;

/// <summary>Recognises links that download a file instead of opening a web page.</summary>
public static class DownloadClassifier
{
    private static readonly HashSet<string> ProgramExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".msi", ".msix", ".appx", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".hta", ".lnk", ".jar", ".apk", ".dmg", ".pkg"
    };

    private static readonly HashSet<string> ArchiveExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".zip", ".rar", ".7z", ".tar", ".gz", ".cab", ".iso", ".img"
    };

    private static readonly HashSet<string> ProgramTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        "application/x-msdownload", "application/x-msdos-program", "application/x-dosexec", "application/x-msi",
        "application/vnd.microsoft.portable-executable", "application/vnd.android.package-archive",
        "application/java-archive", "application/x-apple-diskimage", "application/hta"
    };

    private static readonly HashSet<string> ArchiveTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        "application/zip", "application/x-zip-compressed", "application/vnd.rar", "application/x-rar-compressed",
        "application/x-7z-compressed", "application/gzip", "application/x-iso9660-image"
    };

    public static DownloadKind Classify(string? contentType, string? attachmentName, string urlPath)
    {
        var extension = Path.GetExtension(attachmentName ?? string.Empty);
        if (extension.Length == 0 && !IsWebPage(contentType))
        {
            // A page may legitimately be *about* a file (GitHub shows "setup.exe" as HTML), so only trust the path otherwise
            extension = Path.GetExtension(urlPath);
        }

        if (ProgramExtensions.Contains(extension) || ProgramTypes.Contains(contentType ?? string.Empty))
        {
            return DownloadKind.Program;
        }

        if (ArchiveExtensions.Contains(extension) || ArchiveTypes.Contains(contentType ?? string.Empty))
        {
            return DownloadKind.Archive;
        }

        return contentType != null &&
               contentType.StartsWith("application/", StringComparison.OrdinalIgnoreCase) &&
               !IsWebPage(contentType) &&
               !contentType.Equals("application/octet-stream", StringComparison.OrdinalIgnoreCase) &&
               !contentType.Contains("json", StringComparison.OrdinalIgnoreCase) &&
               !contentType.Contains("xml", StringComparison.OrdinalIgnoreCase) &&
               !contentType.Contains("javascript", StringComparison.OrdinalIgnoreCase)
            ? DownloadKind.Document
            : DownloadKind.None;
    }

    /// <summary>Windows programs always start with the bytes "MZ", whatever the server calls them.</summary>
    public static bool HasProgramSignature(ReadOnlySpan<byte> content, string? contentType) =>
        !IsWebPage(contentType) && content.StartsWith("MZ"u8);

    private static bool IsWebPage(string? contentType) =>
        contentType != null &&
        (contentType.Equals("text/html", StringComparison.OrdinalIgnoreCase) ||
         contentType.Equals("application/xhtml+xml", StringComparison.OrdinalIgnoreCase));
}
