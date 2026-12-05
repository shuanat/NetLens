using System.Text.RegularExpressions;
using System.Xml.Linq;

namespace NetLens.Tests;

/// <summary>The 6 language files of the user interface must have the same keys and the same placeholders.</summary>
public partial class ResourceFilesTests
{
    private static readonly string[] Languages = ["", "ru", "uk", "fr", "de", "es"];

    private static string ResourceDirectory()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "NetLens.slnx")))
        {
            dir = dir.Parent;
        }

        return Path.Combine(dir?.FullName ?? throw new InvalidOperationException("The solution folder is not found."), "src", "NetLens.App", "Resources");
    }

    private static Dictionary<string, string> Load(string language)
    {
        var name = language.Length == 0 ? "Strings.resx" : $"Strings.{language}.resx";
        return XDocument.Load(Path.Combine(ResourceDirectory(), name)).Root!.Elements("data")
            .ToDictionary(e => (string)e.Attribute("name")!, e => (string)e.Element("value")!);
    }

    [Fact]
    public void AllLanguages_HaveTheSameKeys()
    {
        var english = Load("").Keys.OrderBy(k => k, StringComparer.Ordinal).ToList();
        foreach (var language in Languages.Skip(1))
        {
            Assert.Equal(english, Load(language).Keys.OrderBy(k => k, StringComparer.Ordinal).ToList());
        }
    }

    [Fact]
    public void NoValueIsEmpty_AndPlaceholdersMatchEnglish()
    {
        var english = Load("");
        foreach (var language in Languages)
        {
            foreach (var (key, value) in Load(language))
            {
                Assert.False(string.IsNullOrWhiteSpace(value), $"{language}:{key} is empty");
                Assert.Equal(Placeholders(english[key]), Placeholders(value));
            }
        }
    }

    [Fact]
    public void EveryCoreMessage_HasATranslation_WithTheEnglishText()
    {
        foreach (var language in Languages)
        {
            var strings = Load(language);
            foreach (var (code, english) in NetLens.Core.CoreMessages.English)
            {
                Assert.True(strings.ContainsKey("M." + code), $"{language}:M.{code} is missing");
                Assert.Equal(Placeholders(english), Placeholders(strings["M." + code]));
                if (language.Length == 0)
                {
                    Assert.Equal(english, strings["M." + code]);
                }
            }
        }
    }

    [Fact]
    public void EveryKeyUsedInTheApp_ExistsInEnglish()
    {
        var english = Load("").Keys.ToHashSet();
        var appDir = Path.GetDirectoryName(ResourceDirectory())!;
        var files = Directory.EnumerateFiles(appDir, "*.*", SearchOption.AllDirectories)
            .Where(f => (f.EndsWith(".xaml", StringComparison.Ordinal) || f.EndsWith(".cs", StringComparison.Ordinal))
                && !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal)
                && !f.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}", StringComparison.Ordinal));
        var used = new List<(string File, string Key)>();
        foreach (var file in files)
        {
            var text = File.ReadAllText(file);
            used.AddRange(KeyPattern().Matches(text).Select(m => (Path.GetFileName(file), m.Groups[1].Value + m.Groups[2].Value + m.Groups[3].Value + m.Groups[4].Value)));
        }

        Assert.NotEmpty(used);
        Assert.All(used, u => Assert.True(english.Contains(u.Key), $"{u.File}: the key '{u.Key}' is not in the resource files"));
    }

    // {l:Tr Key} | Loc.Instance["Key"] | Loc.Format("Key" | new("Key" / new PromptField("Key" / Prompt("Key"
    [GeneratedRegex("""\{l:Tr (\w+)\}|Loc\.Instance\["(\w+)"\]|Loc\.Format\("(\w+)"|(?:Prompt\(|new\()"((?:Field|AddRoute|DeleteRoute|ChangeRouteMetric|SetInterfaceMetric|SetMtu|SetDns|SetStaticIp)\w*)"\s*[,)]""")]
    private static partial Regex KeyPattern();

    private static string Placeholders(string text) =>
        string.Join(",", PlaceholderPattern().Matches(text).Select(m => m.Groups[1].Value).Order(StringComparer.Ordinal));

    [GeneratedRegex(@"\{(\d+)[^}]*\}")]
    private static partial Regex PlaceholderPattern();
}
