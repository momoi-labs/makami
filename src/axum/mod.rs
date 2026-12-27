//! Axum HTTP security primitives: proxy IP resolution, rate limits, and protection middleware.

pub mod limits;
pub mod protect;
pub mod proxy;

pub use limits::{LimitExceeded, MailLimiter, MailSlot, RouteLimits, RouteRule};
pub use protect::{CspPolicy, ProtectConfig, ProtectLayer, csrf_allowed, protect_middleware};
pub use proxy::{ClientIp, ProxyError, TrustedProxies, resolve_client_ip, single_header};
