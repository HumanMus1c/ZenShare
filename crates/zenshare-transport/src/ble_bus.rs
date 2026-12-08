//! Shared BLE advertisement radio bus multiplexing one OS active scanner across protocol adapters.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use tokio::sync::mpsc;
use tracing::warn;
use uuid::Uuid;
use zenshare_mta::ble::{RawBleFrame, parse_service_data_16};

use crate::adapter::DiscoveryHandle;

/// Protocol-agnostic BLE advertisement frame captured by the host BLE radio watcher.
#[derive(Debug, Clone)]
pub struct BleAdvFrame {
    pub ble_address: u64,
    pub rssi: i16,
    pub local_name: Option<String>,
    pub service_uuids: Vec<Uuid>,
    pub service_data_16_raw: Vec<Vec<u8>>,
    pub manufacturer_sections: Vec<(u16, Vec<u8>)>,
    pub received_at: Instant,
}

impl BleAdvFrame {
    /// Parse AD type `0x16` sections into `(uuid16, payload)` pairs.
    #[must_use]
    pub fn parsed_service_data_16(&self) -> Vec<(u16, &[u8])> {
        self.service_data_16_raw
            .iter()
            .filter_map(|sec| parse_service_data_16(sec))
            .collect()
    }

    /// Borrow a [`RawBleFrame`] view suitable for the core MTA sighting accumulator.
    #[must_use]
    pub fn as_mta_raw_frame<'a>(
        &'a self,
        service_data_16: &'a [(u16, &'a [u8])],
    ) -> RawBleFrame<'a> {
        RawBleFrame {
            ble_address: self.ble_address,
            rssi: self.rssi,
            local_name: self.local_name.as_deref(),
            service_uuids: &self.service_uuids,
            service_data_16,
        }
    }
}

/// Callback that starts the single host OS BLE scanner forwarding raw frames over `frame_tx`.
pub type BleWatcherStarter = Arc<
    dyn Fn(mpsc::UnboundedSender<BleAdvFrame>) -> Result<DiscoveryHandle, String> + Send + Sync,
>;

#[derive(Default)]
struct BusState {
    next_id: u64,
    subscribers: HashMap<u64, mpsc::UnboundedSender<Arc<BleAdvFrame>>>,
    active_driver: Option<DiscoveryHandle>,
    fanout_task: Option<tokio::task::JoinHandle<()>>,
}

/// Shared reference-counted BLE radio bus.
///
/// The first active subscriber starts the underlying OS BLE watcher via `starter`; subsequent
/// subscribers share that single watcher and receive `Arc<BleAdvFrame>` broadcasts. Dropping the
/// last [`BleScanSubscription`] stops the OS watcher cleanly.
pub struct BleRadioBus {
    starter: BleWatcherStarter,
    state: Mutex<BusState>,
}

impl std::fmt::Debug for BleRadioBus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self.subscriber_count();
        let running = self.is_running();
        f.debug_struct("BleRadioBus")
            .field("subscriber_count", &count)
            .field("is_running", &running)
            .finish_non_exhaustive()
    }
}

impl BleRadioBus {
    /// Construct a bus driven by an arbitrary watcher starter (used on Windows and in tests).
    #[must_use]
    pub fn with_starter(starter: BleWatcherStarter) -> Arc<Self> {
        Arc::new(Self {
            starter,
            state: Mutex::new(BusState::default()),
        })
    }

    /// Return the process-wide shared Windows WinRT BLE radio bus.
    #[cfg(target_os = "windows")]
    #[must_use]
    pub fn windows_shared() -> Arc<Self> {
        use std::sync::OnceLock;
        static WINDOWS_BUS: OnceLock<Arc<BleRadioBus>> = OnceLock::new();
        Arc::clone(WINDOWS_BUS.get_or_init(|| {
            Self::with_starter(Arc::new(crate::windows_ble::start_raw_ble_frame_watcher))
        }))
    }

    /// Subscribe to shared BLE advertisement frames, starting the OS watcher if not already running.
    pub fn subscribe(self: &Arc<Self>) -> Result<BleScanSubscription, String> {
        let (sub_tx, sub_rx) = mpsc::unbounded_channel();
        let (sub_id, started_here) = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| "BLE radio bus lock poisoned".to_owned())?;

            let started_here = if guard.active_driver.is_none() {
                let (raw_tx, raw_rx) = mpsc::unbounded_channel();
                let driver = (self.starter)(raw_tx)?;
                let bus_ref = Arc::clone(self);
                let fanout_task = tokio::spawn(run_fanout_loop(bus_ref, raw_rx));
                guard.active_driver = Some(driver);
                guard.fanout_task = Some(fanout_task);
                true
            } else {
                false
            };

            guard.next_id = guard.next_id.saturating_add(1);
            let sub_id = guard.next_id;
            guard.subscribers.insert(sub_id, sub_tx);
            (sub_id, started_here)
        };

        let _ = started_here;
        Ok(BleScanSubscription {
            id: sub_id,
            bus: Some(Arc::clone(self)),
            rx: sub_rx,
        })
    }

    /// Number of currently active subscribers attached to the bus.
    #[must_use]
    pub fn subscriber_count(&self) -> usize {
        self.state.lock().map_or(0, |g| g.subscribers.len())
    }

    /// Whether the underlying OS BLE watcher handle is currently active.
    #[must_use]
    pub fn is_running(&self) -> bool {
        self.state.lock().is_ok_and(|g| g.active_driver.is_some())
    }

    fn dispatch_frame(&self, frame: BleAdvFrame) {
        let shared = Arc::new(frame);
        let Ok(mut guard) = self.state.lock() else {
            return;
        };
        guard
            .subscribers
            .retain(|_id, tx| tx.send(Arc::clone(&shared)).is_ok());
        if guard.subscribers.is_empty() {
            let driver = guard.active_driver.take();
            let task = guard.fanout_task.take();
            drop(guard);
            drop(driver);
            if let Some(t) = task {
                t.abort();
            }
        }
    }

    fn unsubscribe(&self, id: u64) {
        let (driver, task) = {
            let Ok(mut guard) = self.state.lock() else {
                return;
            };
            guard.subscribers.remove(&id);
            if guard.subscribers.is_empty() {
                (guard.active_driver.take(), guard.fanout_task.take())
            } else {
                (None, None)
            }
        };
        drop(driver);
        if let Some(t) = task {
            t.abort();
        }
    }
}

async fn run_fanout_loop(bus: Arc<BleRadioBus>, mut raw_rx: mpsc::UnboundedReceiver<BleAdvFrame>) {
    while let Some(frame) = raw_rx.recv().await {
        bus.dispatch_frame(frame);
    }

    let (driver, remaining_subscribers) = {
        let Ok(mut guard) = bus.state.lock() else {
            return;
        };
        let driver = guard.active_driver.take();
        guard.fanout_task = None;
        let subs: Vec<_> = guard.subscribers.drain().collect();
        (driver, subs.len())
    };
    drop(driver);
    if remaining_subscribers > 0 {
        warn!(
            remaining_subscribers,
            "[BLE-BUS] Underlying BLE watcher stream closed unexpectedly; subscribers terminated"
        );
    }
}

/// Active subscription handle to a [`BleRadioBus`]. Dropping it unsubscribes and stops the
/// underlying OS watcher when no subscribers remain.
pub struct BleScanSubscription {
    id: u64,
    bus: Option<Arc<BleRadioBus>>,
    rx: mpsc::UnboundedReceiver<Arc<BleAdvFrame>>,
}

impl BleScanSubscription {
    /// Receive the next shared BLE advertisement frame, or `None` if closed.
    pub async fn recv(&mut self) -> Option<Arc<BleAdvFrame>> {
        self.rx.recv().await
    }

    /// Explicitly detach from the [`BleRadioBus`] (idempotent; also invoked on `Drop`).
    pub fn close(&mut self) {
        if let Some(bus) = self.bus.take() {
            bus.unsubscribe(self.id);
        }
        self.rx.close();
    }
}

impl Drop for BleScanSubscription {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::oneshot;

    use super::*;

    fn sample_frame(mac: u64) -> BleAdvFrame {
        BleAdvFrame {
            ble_address: mac,
            rssi: -55,
            local_name: Some("Test".to_owned()),
            service_uuids: Vec::new(),
            service_data_16_raw: Vec::new(),
            manufacturer_sections: Vec::new(),
            received_at: Instant::now(),
        }
    }

    #[tokio::test]
    async fn shares_single_underlying_watcher_across_subscribers_and_stops_on_last_drop() {
        let starts = Arc::new(AtomicUsize::new(0));
        let stops = Arc::new(AtomicUsize::new(0));
        let injector_slot: Arc<Mutex<Option<mpsc::UnboundedSender<BleAdvFrame>>>> =
            Arc::new(Mutex::new(None));

        let starts_c = Arc::clone(&starts);
        let stops_c = Arc::clone(&stops);
        let inj_c = Arc::clone(&injector_slot);

        let bus = BleRadioBus::with_starter(Arc::new(move |tx| {
            starts_c.fetch_add(1, Ordering::AcqRel);
            *inj_c.lock().expect("lock") = Some(tx);
            let (stop_tx, stop_rx) = oneshot::channel();
            let stops_inner = Arc::clone(&stops_c);
            tokio::spawn(async move {
                let _ = stop_rx.await;
                stops_inner.fetch_add(1, Ordering::AcqRel);
            });
            Ok(DiscoveryHandle::new(stop_tx))
        }));

        let mut sub1 = bus.subscribe().expect("sub1");
        let mut sub2 = bus.subscribe().expect("sub2");
        assert_eq!(starts.load(Ordering::Acquire), 1);
        assert_eq!(bus.subscriber_count(), 2);
        assert!(bus.is_running());

        let tx = injector_slot.lock().expect("lock").clone().expect("raw tx");
        tx.send(sample_frame(0x1122_3344_5566)).expect("send");

        let f1 = sub1.recv().await.expect("sub1 frame");
        let f2 = sub2.recv().await.expect("sub2 frame");
        assert_eq!(f1.ble_address, 0x1122_3344_5566);
        assert!(Arc::ptr_eq(&f1, &f2));

        drop(sub1);
        assert_eq!(bus.subscriber_count(), 1);
        assert!(bus.is_running());

        tx.send(sample_frame(0xAABB_CCDD_EEFF)).expect("send 2");
        let f2_next = sub2.recv().await.expect("sub2 second frame");
        assert_eq!(f2_next.ble_address, 0xAABB_CCDD_EEFF);

        drop(sub2);
        tokio::task::yield_now().await;
        assert_eq!(bus.subscriber_count(), 0);
        assert!(!bus.is_running());
        assert_eq!(stops.load(Ordering::Acquire), 1);

        // Re-subscribing after stop cleanly restarts the underlying watcher.
        let sub3 = bus.subscribe().expect("sub3");
        assert_eq!(starts.load(Ordering::Acquire), 2);
        assert!(bus.is_running());
        drop(sub3);
        tokio::task::yield_now().await;
        assert_eq!(stops.load(Ordering::Acquire), 2);
    }

    #[tokio::test]
    async fn starter_error_leaves_bus_clean_with_zero_subscribers() {
        let bus = BleRadioBus::with_starter(Arc::new(|_tx| Err("radio off".to_owned())));
        let Err(err) = bus.subscribe() else {
            panic!("expected error when starter fails");
        };
        assert_eq!(err, "radio off");
        assert_eq!(bus.subscriber_count(), 0);
        assert!(!bus.is_running());
    }
}
