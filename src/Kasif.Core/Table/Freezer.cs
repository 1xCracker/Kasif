using Kasif.Core.Processes;

namespace Kasif.Core.Table;

public sealed class Freezer : IDisposable
{
    private readonly Func<IEnumerable<CheatEntry>> _entries;
    private readonly Func<ProcessSession?> _session;
    private readonly CancellationTokenSource _cts = new();

    public int IntervalMs { get; set; } = 100;

    public Freezer(Func<IEnumerable<CheatEntry>> entries, Func<ProcessSession?> session)
    {
        _entries = entries;
        _session = session;
        _ = Task.Run(LoopAsync);
    }

    private async Task LoopAsync()
    {
        while (!_cts.IsCancellationRequested)
        {
            try
            {
                var session = _session();
                if (session != null)
                {
                    foreach (var e in _entries().ToArray())
                        if (e.Frozen && !e.IsScript && e.FrozenValue != null)
                            e.WriteValue(session, e.FrozenValue);
                }
            }
            catch { /* process kapanmış olabilir, devam et */ }

            try { await Task.Delay(IntervalMs, _cts.Token); }
            catch (OperationCanceledException) { break; }
        }
    }

    public void Dispose()
    {
        _cts.Cancel();
        _cts.Dispose();
    }
}
