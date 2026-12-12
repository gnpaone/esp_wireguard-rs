//! Safe ESP-NETIF packet-driver adapter using the esp-rs service wrapper.
//!
//! Configure the supplied `EspNetif` before attachment. The transmit callback
//! should enqueue inner IP packets for a WireGuard worker rather than performing
//! blocking UDP I/O from an ESP-NETIF/lwIP callback context.

use core::borrow::BorrowMut;

use esp_idf_svc::{
    netif::{EspNetif, EspNetifDriver},
    sys::{EspError, ESP_ERR_INVALID_SIZE, ESP_ERR_INVALID_STATE, ESP_ERR_NO_MEM},
};

use crate::transport_queue::{PacketQueueError, PacketSender};

/// Create a nonblocking ESP-NETIF transmitter callback backed by a bounded
/// packet queue. Queue pressure is reported as `ESP_ERR_NO_MEM` to the netif.
pub fn queued_transmitter(
    sender: PacketSender,
) -> impl FnMut(&[u8]) -> Result<(), EspError> + Send + 'static {
    move |packet| match sender.try_send(packet) {
        Ok(()) => Ok(()),
        Err(PacketQueueError::Full) => Err(EspError::from_infallible::<ESP_ERR_NO_MEM>()),
        Err(PacketQueueError::PacketTooLarge) => {
            Err(EspError::from_infallible::<ESP_ERR_INVALID_SIZE>())
        }
        Err(PacketQueueError::Closed | PacketQueueError::InvalidCapacity) => {
            Err(EspError::from_infallible::<ESP_ERR_INVALID_STATE>())
        }
    }
}

/// Owns the esp-idf-svc custom netif driver lifecycle.
pub struct EspIdfNetifDriver<T>
where
    T: BorrowMut<EspNetif>,
{
    driver: EspNetifDriver<'static, T>,
}

impl<T> EspIdfNetifDriver<T>
where
    T: BorrowMut<EspNetif> + Send + 'static,
{
    /// Attach a configured netif to an application-provided packet transmitter.
    ///
    /// `post_attach` applies netif-specific settings after ESP-NETIF attachment.
    /// `transmit` receives outbound inner IP packets and should hand them to a
    /// task or bounded queue for encryption and UDP transmission.
    pub fn new<P, F>(netif: T, post_attach: P, transmit: F) -> Result<Self, EspError>
    where
        P: FnMut(&mut EspNetif) -> Result<(), EspError> + Send + 'static,
        F: FnMut(&[u8]) -> Result<(), EspError> + Send + 'static,
    {
        Ok(Self {
            driver: EspNetifDriver::new(netif, post_attach, transmit)?,
        })
    }

    /// Inject a decrypted inner IP packet into ESP-NETIF.
    pub fn receive(&self, inner_packet: &[u8]) -> Result<(), EspError> {
        self.driver.rx(inner_packet)
    }

    pub fn start(&mut self) -> Result<(), EspError> {
        self.driver.start()
    }

    pub fn stop(&mut self) -> Result<(), EspError> {
        self.driver.stop()
    }

    pub fn is_started(&self) -> Result<bool, EspError> {
        self.driver.is_started()
    }

    pub fn netif(&self) -> &EspNetif {
        self.driver.netif()
    }
}
