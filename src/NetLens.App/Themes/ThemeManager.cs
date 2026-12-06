using System.IO;
using System.Security;
using System.Windows;
using Microsoft.Win32;

namespace NetLens.App.Themes;

// ThemeMode is experimental in .NET 10 (WPF0001). This file is the only place that sets it.
#pragma warning disable WPF0001

/// <summary>
/// Sets the Fluent theme and the NetLens tokens (UI-01). The application saves the choice next to language.txt.
/// In high contrast mode, the window uses the classic theme and the system colors.
/// </summary>
internal static class ThemeManager
{
    // Keys of the Fluent DataGrid that the tokens replace. A copy at the top level wins over every merged dictionary.
    private static readonly string[] OverrideKeys = ["DataGridRowSelectedBackgroundThemeBrush", "DataGridRowSelectedForegroundThemeBrush"];

    private static readonly string SettingFile = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NetLens", "theme.txt");

    private static ResourceDictionary? tokens;
    private static TokenSet current;

    public static ThemeChoice Choice { get; private set; }

    public static void Start()
    {
        Choice = Load();
        Apply();
        SystemParameters.StaticPropertyChanged += OnSystemParameterChanged;
        SystemEvents.UserPreferenceChanged += OnPreferenceChanged;
    }

    /// <summary>SystemEvents holds its handlers for the life of the process. Remove them at exit.</summary>
    public static void Stop()
    {
        SystemParameters.StaticPropertyChanged -= OnSystemParameterChanged;
        SystemEvents.UserPreferenceChanged -= OnPreferenceChanged;
    }

    public static void Set(ThemeChoice choice)
    {
        if (choice == Choice)
        {
            return;
        }

        Choice = choice;
        Save(choice);
        Apply();
    }

    private static void OnSystemParameterChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(SystemParameters.HighContrast))
        {
            Apply();
        }
    }

    // The event comes on another thread. Windows sends the category General for many settings, so apply only on a real change:
    // General when the app mode of Windows (light or dark) gives a different token set,
    // Color when the high contrast tokens must read the new system colors.
    private static void OnPreferenceChanged(object sender, UserPreferenceChangedEventArgs e)
    {
        if (e.Category is UserPreferenceCategory.General or UserPreferenceCategory.Color)
        {
            Application.Current?.Dispatcher.BeginInvoke(() =>
            {
                var set = ThemeRules.Resolve(Choice, SystemParameters.HighContrast, SystemUsesLightTheme());
                if (set != current || (e.Category == UserPreferenceCategory.Color && set == TokenSet.HighContrast))
                {
                    Apply();
                }
            });
        }
    }

    private static void Apply()
    {
        if (Application.Current is not { } app)
        {
            return;
        }

        var highContrast = SystemParameters.HighContrast;
        app.ThemeMode = highContrast ? ThemeMode.None : Choice switch
        {
            ThemeChoice.Light => ThemeMode.Light,
            ThemeChoice.Dark => ThemeMode.Dark,
            _ => ThemeMode.System,
        };

        var set = ThemeRules.Resolve(Choice, highContrast, SystemUsesLightTheme());
        var next = new ResourceDictionary { Source = new Uri($"pack://application:,,,/NetLens.App;component/Themes/Tokens.{set}.xaml") };
        if (tokens is not null)
        {
            app.Resources.MergedDictionaries.Remove(tokens);
        }

        app.Resources.MergedDictionaries.Add(next);
        tokens = next;
        current = set;
        foreach (var key in OverrideKeys)
        {
            app.Resources[key] = next[key];
        }
    }

    private static bool SystemUsesLightTheme()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
            return key?.GetValue("AppsUseLightTheme") is not int value || value != 0;
        }
        catch (Exception ex) when (ex is SecurityException or IOException or UnauthorizedAccessException)
        {
            return true; // Windows uses the light mode when the value is not there.
        }
    }

    private static ThemeChoice Load()
    {
        try
        {
            return File.Exists(SettingFile) ? ThemeRules.Parse(File.ReadAllText(SettingFile)) : ThemeChoice.System;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return ThemeChoice.System; // The saved theme is not important. Use the theme of the system.
        }
    }

    private static void Save(ThemeChoice choice)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(SettingFile)!);
            File.WriteAllText(SettingFile, choice.ToString());
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // The choice is for this run only. This is not an error for the user.
        }
    }
}
