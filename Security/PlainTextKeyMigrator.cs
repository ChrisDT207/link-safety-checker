using System.Text.Json;
using System.Text.Json.Nodes;
using LinkSafetyChecker.Configuration;
using LinkSafetyChecker.Interfaces;
using Microsoft.Extensions.Logging;

namespace LinkSafetyChecker.Security;

/// <summary>
/// Older versions kept API keys as plain text in appsettings.json. This moves them into the encrypted store
/// and blanks the plain-text copy, but only once the encrypted copy has been read back successfully.
/// </summary>
public static class PlainTextKeyMigrator
{
    private static readonly string[] KeyNames =
        [nameof(ApiKeysConfig.VirusTotal), nameof(ApiKeysConfig.GoogleSafeBrowsing), nameof(ApiKeysConfig.WhoisXml)];

    /// <param name="config">Settings read from appsettings.json and the environment. Saved keys are applied on top.</param>
    public static void LoadAndMigrate(ApiKeysConfig config, IApiKeyStore store, IEnumerable<string> settingsFiles, ILogger logger)
    {
        var saved = store.Load();
        var target = saved ?? new ApiKeysConfig
        {
            VirusTotalEnabled = config.VirusTotalEnabled,
            GoogleSafeBrowsingEnabled = config.GoogleSafeBrowsingEnabled
        };

        var files = settingsFiles.Distinct(StringComparer.OrdinalIgnoreCase)
            .Select(path => (Path: path, Root: ReadSettings(path, logger)))
            .Where(file => file.Root != null)
            .ToList();

        var imported = false;
        foreach (var (_, root) in files)
        {
            foreach (var name in KeyNames)
            {
                var plainText = ReadKey(root!, name);
                if (plainText.Length > 0 && GetKey(target, name).Length == 0)
                {
                    SetKey(target, name, plainText);
                    imported = true;
                }
            }
        }

        if (imported)
        {
            try
            {
                store.Save(target);
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "Could not encrypt the API keys. The plain-text copy was left in place.");
            }
        }

        if (saved != null || imported)
        {
            config.VirusTotalEnabled = target.VirusTotalEnabled;
            config.GoogleSafeBrowsingEnabled = target.GoogleSafeBrowsingEnabled;
            foreach (var name in KeyNames.Where(name => GetKey(target, name).Length > 0))
            {
                SetKey(config, name, GetKey(target, name));
            }
        }

        if (store.Load() is { } verified)
        {
            foreach (var (path, root) in files)
            {
                RemovePlainTextKeys(path, root!, verified, logger);
            }
        }
    }

    private static void RemovePlainTextKeys(string path, JsonNode root, ApiKeysConfig verified, ILogger logger)
    {
        var changed = false;
        foreach (var name in KeyNames)
        {
            var plainText = ReadKey(root, name);
            if (plainText.Length == 0) continue;

            if (plainText != GetKey(verified, name))
            {
                // Never discard a key that is not stored anywhere else
                logger.LogWarning("{Path} holds a different {Provider} key from the saved one. It was left in place.", path, name);
                continue;
            }

            root["ApiKeys"]![name] = string.Empty;
            changed = true;
        }

        if (!changed) return;

        try
        {
            var temporaryPath = path + ".tmp";
            File.WriteAllText(temporaryPath, root.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
            File.Move(temporaryPath, path, overwrite: true);
            logger.LogInformation("Moved API keys out of {Path} into encrypted storage.", path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            logger.LogWarning(ex, "Could not remove the plain-text API keys from {Path}. Will retry at the next start.", path);
        }
    }

    private static JsonNode? ReadSettings(string path, ILogger logger)
    {
        if (!File.Exists(path)) return null;

        try
        {
            var options = new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true };
            var root = JsonNode.Parse(File.ReadAllText(path), documentOptions: options);
            return root is JsonObject && root["ApiKeys"] is JsonObject ? root : null;
        }
        catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException)
        {
            logger.LogWarning("Could not read {Path} to look for plain-text API keys.", path);
            return null;
        }
    }

    private static string ReadKey(JsonNode root, string name) =>
        root["ApiKeys"]?[name] is JsonValue value && value.TryGetValue<string>(out var text) ? text.Trim() : string.Empty;

    private static string GetKey(ApiKeysConfig config, string name) => name switch
    {
        nameof(ApiKeysConfig.VirusTotal) => config.VirusTotal,
        nameof(ApiKeysConfig.GoogleSafeBrowsing) => config.GoogleSafeBrowsing,
        _ => config.WhoisXml
    };

    private static void SetKey(ApiKeysConfig config, string name, string value)
    {
        switch (name)
        {
            case nameof(ApiKeysConfig.VirusTotal): config.VirusTotal = value; break;
            case nameof(ApiKeysConfig.GoogleSafeBrowsing): config.GoogleSafeBrowsing = value; break;
            default: config.WhoisXml = value; break;
        }
    }
}
