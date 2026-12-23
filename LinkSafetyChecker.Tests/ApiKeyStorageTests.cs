using System.Text.Json.Nodes;
using LinkSafetyChecker.Configuration;
using LinkSafetyChecker.Interfaces;
using LinkSafetyChecker.Models;
using LinkSafetyChecker.Security;
using LinkSafetyChecker.Services;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace LinkSafetyChecker.Tests;

internal class InMemoryKeyStore : IApiKeyStore
{
    public ApiKeysConfig? Saved { get; private set; }
    public bool FailOnSave { get; init; }

    public ApiKeysConfig? Load() => Saved;

    public void Save(ApiKeysConfig config) => Saved = FailOnSave ? throw new IOException("disk full") : config;
}

public sealed class ApiKeyStorageTests : IDisposable
{
    private const string Key = "plain-text-test-key-123456";
    private readonly string _directory = Directory.CreateTempSubdirectory("lsc-keys-").FullName;
    private string StoreFile => Path.Combine(_directory, "api-keys.json");
    private string SettingsFile => Path.Combine(_directory, "appsettings.json");

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    private EncryptedApiKeyStore Store() => new(_directory, NullLogger<EncryptedApiKeyStore>.Instance);

    private void WriteSettings(string virusTotalKey) => File.WriteAllText(SettingsFile,
        $$"""{ "ApiKeys": { "VirusTotal": "{{virusTotalKey}}", "WhoisXml": "" }, "SecuritySettings": { "MaxRedirectHops": 3 } }""");

    private ApiKeysConfig Migrate(IApiKeyStore store, ApiKeysConfig? config = null)
    {
        config ??= new ApiKeysConfig();
        PlainTextKeyMigrator.LoadAndMigrate(config, store, [SettingsFile, SettingsFile], NullLogger.Instance);
        return config;
    }

    [Fact]
    public void Store_RoundTripsWithoutWritingPlainText()
    {
        Assert.Null(Store().Load());

        Store().Save(new ApiKeysConfig { VirusTotal = Key, GoogleSafeBrowsingEnabled = false });

        var loaded = Store().Load()!;
        Assert.Equal(Key, loaded.VirusTotal);
        Assert.Equal(string.Empty, loaded.WhoisXml);
        Assert.False(loaded.GoogleSafeBrowsingEnabled);
        Assert.DoesNotContain(Key, File.ReadAllText(StoreFile));
    }

    [Theory]
    [InlineData("""{ "VirusTotal": "bm90IGVuY3J5cHRlZA==" }""")] // valid base64, but not ours
    [InlineData("""{ "VirusTotal": "%%%" }""")]
    [InlineData("not json")]
    public void Store_SurvivesUnreadableFile(string content)
    {
        File.WriteAllText(StoreFile, content);

        Assert.Equal(string.Empty, Store().Load()?.VirusTotal ?? string.Empty);
    }

    [Fact]
    public void Migration_EncryptsTheKeyAndBlanksOnlyThePlainText()
    {
        WriteSettings(Key);

        var config = Migrate(Store());

        Assert.Equal(Key, config.VirusTotal);
        Assert.Equal(Key, Store().Load()!.VirusTotal);
        Assert.DoesNotContain(Key, File.ReadAllText(SettingsFile));
        Assert.Equal(3, (int)JsonNode.Parse(File.ReadAllText(SettingsFile))!["SecuritySettings"]!["MaxRedirectHops"]!);
        Assert.Equal(Key, Migrate(Store()).VirusTotal); // next start
    }

    [Fact]
    public void Migration_KeepsThePlainTextWhenSavingFails()
    {
        WriteSettings(Key);

        var config = Migrate(new InMemoryKeyStore { FailOnSave = true });

        Assert.Equal(Key, config.VirusTotal);
        Assert.Contains(Key, File.ReadAllText(SettingsFile));
    }

    [Fact]
    public void Migration_PrefersTheSavedKeyAndNeverDiscardsADifferentOne()
    {
        Store().Save(new ApiKeysConfig { VirusTotal = "saved-key" });
        WriteSettings(Key);

        Assert.Equal("saved-key", Migrate(Store(), new ApiKeysConfig { VirusTotal = Key }).VirusTotal);
        Assert.Contains(Key, File.ReadAllText(SettingsFile));
    }

    [Fact]
    public async Task SaveConfig_PersistsEncryptedAndReportsFailure()
    {
        var request = new SaveApiConfigRequest { VirusTotalKey = Key, VirusTotalEnabled = true };
        ApiConfigurationService Service(IApiKeyStore store) =>
            new(new ApiKeysConfig(), store, new HttpClient(), NullLogger<ApiConfigurationService>.Instance);

        Assert.True(await Service(Store()).SaveConfigAsync(request));
        Assert.Equal(Key, Store().Load()!.VirusTotal);
        Assert.False(await Service(new InMemoryKeyStore { FailOnSave = true }).SaveConfigAsync(request));
    }
}
