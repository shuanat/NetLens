using System.Xml.Linq;
using NetLens.App.Themes;

namespace NetLens.Tests;

/// <summary>The theme rules (UI-01) and the token files of the user interface.</summary>
public class ThemeTests
{
    [Theory]
    [InlineData("Light", ThemeChoice.Light)]
    [InlineData(" dark\r\n", ThemeChoice.Dark)]
    [InlineData("SYSTEM", ThemeChoice.System)]
    [InlineData(null, ThemeChoice.System)]
    [InlineData("", ThemeChoice.System)]
    [InlineData("Blue", ThemeChoice.System)]
    [InlineData("1", ThemeChoice.System)]
    public void Parse_GivesSystem_ForAnUnknownText(string? text, ThemeChoice expected) =>
        Assert.Equal(expected, ThemeRules.Parse(text));

    [Theory]
    [InlineData(ThemeChoice.System, false, true, TokenSet.Light)]
    [InlineData(ThemeChoice.System, false, false, TokenSet.Dark)]
    [InlineData(ThemeChoice.Light, false, false, TokenSet.Light)]
    [InlineData(ThemeChoice.Dark, false, true, TokenSet.Dark)]
    [InlineData(ThemeChoice.Dark, true, false, TokenSet.HighContrast)]
    [InlineData(ThemeChoice.Light, true, true, TokenSet.HighContrast)]
    public void Resolve_HighContrastWins_AndSystemFollowsWindows(ThemeChoice choice, bool highContrast, bool systemUsesLight, TokenSet expected) =>
        Assert.Equal(expected, ThemeRules.Resolve(choice, highContrast, systemUsesLight));

    // If one file does not have a key, the text has no color in that theme.
    [Fact]
    public void EveryTokenSet_HasTheSameKeys()
    {
        var sets = Enum.GetValues<TokenSet>().ToDictionary(s => s, Keys);
        var light = sets[TokenSet.Light];
        Assert.NotEmpty(light);
        foreach (var (set, keys) in sets)
        {
            Assert.True(light.SetEquals(keys), $"Tokens.{set}.xaml: {string.Join(", ", light.Except(keys).Concat(keys.Except(light)))}");
        }
    }

    private static HashSet<string> Keys(TokenSet set)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "NetLens.slnx")))
        {
            dir = dir.Parent;
        }

        var file = Path.Combine(dir?.FullName ?? throw new InvalidOperationException("The solution folder is not found."), "src", "NetLens.App", "Themes", $"Tokens.{set}.xaml");
        XNamespace x = "http://schemas.microsoft.com/winfx/2006/xaml";
        return [.. XDocument.Load(file).Root!.Elements().Select(e => (string)e.Attribute(x + "Key")!)];
    }
}
