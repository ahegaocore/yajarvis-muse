//! VM method registry and typed request building for the Muse
//! protocol: [`registry`] method table, [`call`] generic
//! resolve/route/headers/body, [`groups`] chat/sessions builders,
//! [`options`] timeouts/byte caps.
//!
//! Vendored subset for the YaJarvis Muse plugin: only the modules
//! reachable from the plugin are kept (see crates/README.md).
pub mod call;
pub mod groups;
pub mod groups3;
pub mod i18n;
pub mod i18n_tables;
pub mod options;
pub mod registry;

pub use call::{
    build, build_method, channel_response_budget, request_limits, response_kind, route_decision,
    unwrap_result, unwrap_typed, unwrap_typed_by_name, ApiError, ApiResult, BuildOptions,
    BuiltRequest, RequestLimits, ResponseKind, RouteDecision, TransportChoice, TypedResponse,
};
pub use options::{options_for, MethodOptions};

pub const WINDOWS_METHODS_6_27: usize = 496;
pub const NOISE_ONLY_6_27: usize = 195;

