namespace NetLens.App.Themes;

/// <summary>The theme that the user selects. The application saves it in theme.txt.</summary>
public enum ThemeChoice
{
    System,
    Light,
    Dark,
}

/// <summary>The set of NetLens tokens that the window uses: Themes/Tokens.{name}.xaml.</summary>
public enum TokenSet
{
    Light,
    Dark,
    HighContrast,
}

/// <summary>The rules of the theme. This file has no WPF types, so the tests can use it.</summary>
public static class ThemeRules
{
    /// <summary>Changes the saved text to a theme. If the text is not there or is unknown, the result is System.</summary>
    public static ThemeChoice Parse(string? text)
    {
        var value = text?.Trim();
        return Enum.GetValues<ThemeChoice>().FirstOrDefault(c => string.Equals(c.ToString(), value, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>High contrast always wins. System follows the app mode of Windows.</summary>
    public static TokenSet Resolve(ThemeChoice choice, bool highContrast, bool systemUsesLight) =>
        highContrast ? TokenSet.HighContrast
        : choice switch
        {
            ThemeChoice.Light => TokenSet.Light,
            ThemeChoice.Dark => TokenSet.Dark,
            _ => systemUsesLight ? TokenSet.Light : TokenSet.Dark,
        };
}
