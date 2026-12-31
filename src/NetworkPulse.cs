namespace PortSyncDesktop {
    using System;
    using System.Threading;
    using System.Net.NetworkInformation;

    public sealed class NetworkPulse : IDisposable {
        public readonly AutoResetEvent Signal = new AutoResetEvent(false);
        readonly object gate = new object();
        readonly Timer timer;
        bool closed;
        public NetworkPulse() {
            timer = new Timer(Notify, null, Timeout.Infinite, Timeout.Infinite);
            try { NetworkChange.NetworkAddressChanged += Changed; }
            catch { timer.Dispose(); Signal.Dispose(); throw; }
        }
        void Changed(object sender, EventArgs args) {
            lock (gate) {
                if (!closed) timer.Change(1500, Timeout.Infinite);
            }
        }
        void Notify(object state) {
            lock (gate) {
                if (!closed) Signal.Set();
            }
        }
        public void Dispose() {
            lock (gate) {
                if (closed) return;
                closed = true;
            }
            try { NetworkChange.NetworkAddressChanged -= Changed; }
            finally { timer.Dispose(); Signal.Dispose(); }
        }
    }
}
