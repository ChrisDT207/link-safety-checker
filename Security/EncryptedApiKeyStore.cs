using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using LinkSafetyChecker.Configuration;
using LinkSafetyChecker.Interfaces;
using Microsoft.Extensions.Logging;

namespace LinkSafetyChecker.Security;

/// <summary>
/// Keeps API keys encrypted with Windows DPAPI, so only the same Windows user on the same PC can read them.
/// </summary>
public class EncryptedApiKeyStore : IApiKeyStore
{
    private readonly string _path;
    private readonly ILogger<EncryptedApiKeyStore> _logger;

    public EncryptedApiKeyStore(string directory, ILogger<EncryptedApiKeyStore> logger)
    {
        _path = Path.Combine(directory, "api-keys.json");
        _logger = logger;
    }

    /// <summary>%LOCALAPPDATA%\LinkSafetyChecker, which OneDrive does not sync. URLCHECKER_DATA_DIR overrides it.</summary>
    public static string DefaultDirectory
    {
        get
        {
            var custom = Environment.GetEnvironmentVariable("URLCHECKER_DATA_DIR");
            return !string.IsNullOrWhiteSpace(custom)
                ? custom
                : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "LinkSafetyChecker");
        }
    }

    public ApiKeysConfig? Load()
    {
        if (!File.Exists(_path))
        {
            return null;
        }

        try
        {
            var stored = JsonSerializer.Deserialize<ApiKeysConfig>(File.ReadAllText(_path));
            if (stored == null)
            {
                return null;
            }

            stored.VirusTotal = Decrypt(stored.VirusTotal);
            stored.GoogleSafeBrowsing = Decrypt(stored.GoogleSafeBrowsing);
            stored.WhoisXml = Decrypt(stored.WhoisXml);
            return stored;
        }
        catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException)
        {
            _logger.LogError(ex, "Could not read saved API keys from {Path}", _path);
            return null;
        }
    }

    public void Save(ApiKeysConfig config)
    {
        var encrypted = new ApiKeysConfig
        {
            VirusTotal = Encrypt(config.VirusTotal),
            VirusTotalEnabled = config.VirusTotalEnabled,
            GoogleSafeBrowsing = Encrypt(config.GoogleSafeBrowsing),
            GoogleSafeBrowsingEnabled = config.GoogleSafeBrowsingEnabled,
            WhoisXml = Encrypt(config.WhoisXml)
        };

        Directory.CreateDirectory(Path.GetDirectoryName(_path)!);

        // Replace the file in one step, so a crash cannot leave half-written keys
        var temporaryPath = _path + ".tmp";
        File.WriteAllText(temporaryPath, JsonSerializer.Serialize(encrypted, new JsonSerializerOptions { WriteIndented = true }));
        File.Move(temporaryPath, _path, overwrite: true);
    }

    private static string Encrypt(string value)
    {
        if (string.IsNullOrWhiteSpace(value)) return string.Empty;
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("API keys can only be saved on Windows.");

        return Convert.ToBase64String(ProtectedData.Protect(Encoding.UTF8.GetBytes(value), null, DataProtectionScope.CurrentUser));
    }

    private string Decrypt(string value)
    {
        if (string.IsNullOrWhiteSpace(value) || !OperatingSystem.IsWindows()) return string.Empty;

        try
        {
            return Encoding.UTF8.GetString(ProtectedData.Unprotect(Convert.FromBase64String(value), null, DataProtectionScope.CurrentUser));
        }
        catch (Exception ex) when (ex is CryptographicException or FormatException)
        {
            // Copied from another PC or Windows account: the key has to be entered again
            _logger.LogWarning("A saved API key could not be decrypted and will be ignored.");
            return string.Empty;
        }
    }
}
