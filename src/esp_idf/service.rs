use core::net::SocketAddr;
use core::sync::atomic::{AtomicBool, Ordering};
use std::{
    io,
    sync::{
        mpsc::{channel, Sender},
        Arc,
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use crate::{
    crypto::RandomSource,
    esp_idf::pump::{EspIdfWireGuardPump, PumpError},
    transport_queue::{PacketQueueError, PacketReceiver},
    MonotonicClock, Result,
};

/// Supplies a fresh, monotonically increasing TAI64N timestamp for initiations.
pub trait Tai64nClock: Send + 'static {
    fn timestamp(&mut self) -> Result<[u8; 12]>;
}

/// Control message for the WireGuard service.
#[derive(Clone, Copy, Debug)]
pub enum ServiceControl {
    SetPeerEndpoint { peer: usize, endpoint: SocketAddr },
    StartHandshake { peer: usize },
}

/// Runs the UDP pump and drains the bounded ESP-NETIF packet queue on one task.
pub struct EspIdfWireGuardService {
    stop: Arc<AtomicBool>,
    control_tx: Sender<ServiceControl>,
    thread: Option<JoinHandle<()>>,
}

impl EspIdfWireGuardService {
    #[allow(clippy::too_many_arguments)]
    pub fn start<R, C, T, D, E>(
        mut pump: EspIdfWireGuardPump,
        packets: PacketReceiver,
        mut rng: R,
        monotonic_clock: C,
        mut tai_clock: T,
        mut deliver_inner: D,
        mut report_error: E,
    ) -> io::Result<Self>
    where
        R: RandomSource + Send + 'static,
        C: MonotonicClock + Send + 'static,
        T: Tai64nClock,
        D: FnMut(usize, &[u8]) -> io::Result<()> + Send + 'static,
        E: FnMut(PumpError) + Send + 'static,
    {
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let (control_tx, control_rx) = channel::<ServiceControl>();
        let thread = thread::Builder::new()
            .name("wireguard-pump".into())
            .stack_size(32768)
            .spawn(move || {
                while !thread_stop.load(Ordering::Acquire) {
                    let now_micros = monotonic_clock.now_micros();
                    let timestamp = match tai_clock.timestamp() {
                        Ok(timestamp) => timestamp,
                        Err(error) => {
                            report_error(PumpError::Protocol(error));
                            thread::sleep(Duration::from_millis(100));
                            continue;
                        }
                    };

                    while let Ok(cmd) = control_rx.try_recv() {
                        match cmd {
                            ServiceControl::SetPeerEndpoint { peer, endpoint } => {
                                if let Err(e) = pump.set_peer_endpoint(peer, endpoint) {
                                    report_error(e);
                                }
                            }
                            ServiceControl::StartHandshake { peer } => {
                                if let Err(e) =
                                    pump.start_peer(peer, &timestamp, now_micros, &mut rng)
                                {
                                    report_error(e);
                                }
                            }
                        }
                    }

                    if !pump.has_pending_inner_packet() {
                        match packets.try_recv() {
                            Ok(Some(packet)) => {
                                match pump.send_inner(&packet, &timestamp, now_micros, &mut rng) {
                                    Ok(_) => {}
                                    Err(error) => report_error(error),
                                }
                            }
                            Ok(None) => {}
                            Err(PacketQueueError::Closed) => break,
                            Err(error) => report_error(PumpError::PacketQueue(error)),
                        }
                    }

                    if let Err(error) =
                        pump.poll_once(&timestamp, now_micros, &mut rng, &mut deliver_inner)
                    {
                        report_error(error);
                    }
                    thread::sleep(Duration::from_millis(10));
                }
            })?;

        Ok(Self {
            stop,
            control_tx,
            thread: Some(thread),
        })
    }

    /// Update the outer UDP endpoint for a configured peer index.
    pub fn set_peer_endpoint(&self, peer: usize, endpoint: SocketAddr) -> io::Result<()> {
        self.control_tx
            .send(ServiceControl::SetPeerEndpoint { peer, endpoint })
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "Pump thread has terminated"))
    }

    /// Explicitly trigger an initial handshake with a configured peer index.
    pub fn start_peer(&self, peer: usize) -> io::Result<()> {
        self.control_tx
            .send(ServiceControl::StartHandshake { peer })
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "Pump thread has terminated"))
    }

    pub fn stop(mut self) -> io::Result<()> {
        self.stop_and_join()
    }

    fn stop_and_join(&mut self) -> io::Result<()> {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            thread
                .join()
                .map_err(|_| io::Error::other("WireGuard pump thread panicked"))?;
        }
        Ok(())
    }
}

impl Drop for EspIdfWireGuardService {
    fn drop(&mut self) {
        let _ = self.stop_and_join();
    }
}
