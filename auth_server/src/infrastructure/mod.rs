//! Interface adapters and drivers for the authorization server.
//!
//! This is the outermost Clean Architecture ring: it depends on
//! [`crate::domain`] and [`crate::application`] and provides concrete
//! implementations of the interfaces they define.
//!
//! For now there is only one driver — [`memory`] — which keeps every
//! aggregate in process so the server can be exercised end-to-end
//! without any external store.

pub mod crypto;
pub mod http;
pub mod memory;
