using System.Windows;
using System.Windows.Automation.Peers;

namespace NetLens.App.Controls;

/// <summary>
/// Tells the screen reader to say a live region again. Set <c>AutomationProperties.LiveSetting</c> on the same element.
/// The view model changes the counter only at the times that the screen reader must speak, not every second.
/// </summary>
public static class LiveAnnounce
{
    public static readonly DependencyProperty CounterProperty = DependencyProperty.RegisterAttached(
        "Counter", typeof(int), typeof(LiveAnnounce), new PropertyMetadata(0, OnCounterChanged));

    public static int GetCounter(DependencyObject element) => (int)element.GetValue(CounterProperty);

    public static void SetCounter(DependencyObject element, int value) => element.SetValue(CounterProperty, value);

    private static void OnCounterChanged(DependencyObject d, DependencyPropertyChangedEventArgs e)
    {
        if (d is UIElement element)
        {
            var peer = UIElementAutomationPeer.FromElement(element) ?? UIElementAutomationPeer.CreatePeerForElement(element);
            peer?.RaiseAutomationEvent(AutomationEvents.LiveRegionChanged);
        }
    }
}
