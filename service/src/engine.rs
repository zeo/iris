use iris_ipc::ServerMessage;
use std::sync::Arc;
use tokio::sync::broadcast;

const EVENT_CAPACITY: usize = 512;

/// shared engine state. the fan-out channel every subscribed client reads ticks
/// and alerts from: the monitor publishes samples here, connected UIs subscribe.
/// cheap to clone (the sender is an `Arc` internally).
#[derive(Clone)]
pub struct Engine {
    // broadcast clones once per receiver. Share the immutable event, not a
    // fresh copy of the full connection tree for every tray and plugin.
    events: broadcast::Sender<Arc<ServerMessage>>,
    /// the host names the monitor learned from DNS, which clients can query
    #[cfg(has_platform)]
    pub dns: crate::platform::DnsMap,
}

impl Engine {
    pub fn new() -> Self {
        // a generous buffer so a briefly-busy client that falls behind drops old
        // ticks (Lagged) rather than stalling the publisher
        let (events, _) = broadcast::channel(EVENT_CAPACITY);
        Engine {
            events,
            #[cfg(has_platform)]
            dns: crate::platform::new_map(),
        }
    }

    /// a receiver for a newly connected client
    pub fn subscribe(&self) -> broadcast::Receiver<Arc<ServerMessage>> {
        self.events.subscribe()
    }

    /// publish a sample tick or alert to every subscriber. drops silently when
    /// nobody is listening.
    pub fn publish(&self, msg: ServerMessage) {
        if self.events.receiver_count() != 0 {
            let _ = self.events.send(Arc::new(msg));
        }
    }
}

impl Default for Engine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_core::{FirewallMode, StatsTick};
    use tokio::sync::broadcast::error::TryRecvError;

    #[test]
    fn receivers_share_a_tick_and_a_lagging_reader_never_blocks_the_next() {
        let engine = Engine::new();
        let mut live = engine.subscribe();
        let mut slow = engine.subscribe();
        let publish = |at_ms| {
            engine.publish(ServerMessage::Tick(StatsTick {
                at_ms,
                total_rate_sent: 0,
                total_rate_recv: 0,
                apps: vec![],
                adapters: vec![],
                mode: FirewallMode::Notify,
            }));
        };
        publish(0);
        let first = live.try_recv().unwrap();
        assert!(Arc::ptr_eq(&first, &slow.try_recv().unwrap()));
        for at_ms in 1..=(EVENT_CAPACITY as u64 + 1) {
            publish(at_ms);
            let event = live.try_recv().unwrap();
            assert!(matches!(event.as_ref(), ServerMessage::Tick(t) if t.at_ms == at_ms));
        }
        assert!(matches!(slow.try_recv(), Err(TryRecvError::Lagged(1))));
        assert!(matches!(slow.try_recv().unwrap().as_ref(), ServerMessage::Tick(t) if t.at_ms == 2));
        assert!(matches!(first.as_ref(), ServerMessage::Tick(t) if t.at_ms == 0));
    }
}
