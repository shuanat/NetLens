using System.Windows;
using System.Windows.Automation.Peers;
using System.Windows.Controls;
using System.Windows.Input;

namespace NetLens.App.Controls;

/// <summary>
/// The page host of the main window: a TabControl without tab headers. Only the sidebar and the window keys select the page.
/// </summary>
public sealed class PageHost : TabControl
{
    // A TabControl selects other tabs with Ctrl+Tab, Ctrl+PageUp, Home, and End. Here the window handles the page keys,
    // so a key in a page cannot open a different page than the sidebar shows.
    protected override void OnKeyDown(KeyEventArgs e)
    {
    }

    // The automation peer of TabControl finds the page content through the tab headers, and this control has no headers.
    // This peer gives the visual children, so a screen reader can read the open page.
    protected override AutomationPeer OnCreateAutomationPeer() => new PageHostAutomationPeer(this);

    private sealed class PageHostAutomationPeer(PageHost owner) : FrameworkElementAutomationPeer(owner)
    {
        protected override AutomationControlType GetAutomationControlTypeCore() => AutomationControlType.Pane;

        protected override string GetClassNameCore() => nameof(PageHost);
    }
}
