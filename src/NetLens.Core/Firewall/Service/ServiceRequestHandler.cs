using System.Runtime.CompilerServices;

namespace NetLens.Core.Firewall.Service;

/// <summary>Which pipe a client uses. The handler allows a different set of commands for each pipe.</summary>
public enum ServiceAccess
{
    Admin,
    User,
}

/// <summary>
/// Maps a request to the coordinator and the monitor. The user pipe cannot apply a plan, clean up, or change the audit.
/// This check is a second layer: the access rules of the pipe are the first layer.
/// </summary>
public sealed class ServiceRequestHandler
{
    private readonly WfpTransactionCoordinator _coordinator;
    private readonly DropMonitor _monitor;
    private readonly ServiceAccess _access;
    private readonly Action<Exception>? _onError;

    /// <param name="onError">Gets the cause of a failure. The client gets only a short code.</param>
    public ServiceRequestHandler(WfpTransactionCoordinator coordinator, DropMonitor monitor, ServiceAccess access, Action<Exception>? onError = null)
    {
        _coordinator = coordinator;
        _monitor = monitor;
        _access = access;
        _onError = onError;
    }

    public async IAsyncEnumerable<ServiceMessage> HandleAsync(ServiceMessage request, [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (request is SubscribeDropsRequest && _access == ServiceAccess.User)
        {
            await foreach (var item in _monitor.SubscribeAsync(cancellationToken).ConfigureAwait(false))
            {
                yield return new DropEventMessage(item);
            }

            yield break;
        }

        yield return await ExecuteAsync(request, cancellationToken).ConfigureAwait(false);
    }

    private async Task<ServiceMessage> ExecuteAsync(ServiceMessage request, CancellationToken ct)
    {
        try
        {
            var admin = _access == ServiceAccess.Admin;
            var user = _access == ServiceAccess.User;
            switch (request)
            {
                case GetStatusRequest:
                    var (active, left) = _coordinator.GetTrialState();
                    return new StatusResponse(active, left, _monitor.IsEnabled, _coordinator.GetRules().Count);
                case GetRulesRequest when user:
                    return new RulesResponse(_coordinator.GetRules());
                case KeepRequest keep when user:
                    return await _coordinator.KeepAsync(keep.ConfirmToken, ct).ConfigureAwait(false);
                case RollbackWfpRequest rollback when user:
                    return await _coordinator.RollbackAsync(rollback.ConfirmToken, ct).ConfigureAwait(false);
                case ApplyWfpPlanRequest apply when admin:
                    return await _coordinator.ApplyAsync(apply.Operations, apply.AutoRollbackSeconds, ct).ConfigureAwait(false);
                case RemoveAllNetLensObjectsRequest when admin:
                    return await _coordinator.RemoveAllAsync(ct).ConfigureAwait(false);
                case SetDropMonitoringRequest monitoring when admin:
                    _monitor.SetEnabled(monitoring.Enabled);
                    return new OkResponse();
                default:
                    return new ErrorResponse(ServiceErrors.Forbidden);
            }
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            // A native failure must not close the service. The client gets a short code and no details.
            _onError?.Invoke(ex);
            return new ErrorResponse(ServiceErrors.Failed);
        }
    }
}
