using System.Windows.Automation.Peers;
using System.Windows.Controls;

namespace NetLens.App.Controls;

/// <summary>
/// A border that UI Automation shows as a named group, for example the inspector. A plain border is not in the
/// automation tree, so a screen reader cannot find the region or read its name.
/// </summary>
public sealed class Region : Border
{
    protected override AutomationPeer OnCreateAutomationPeer() => new RegionAutomationPeer(this);

    private sealed class RegionAutomationPeer(Region owner) : FrameworkElementAutomationPeer(owner)
    {
        protected override AutomationControlType GetAutomationControlTypeCore() => AutomationControlType.Group;

        protected override string GetClassNameCore() => nameof(Region);
    }
}
