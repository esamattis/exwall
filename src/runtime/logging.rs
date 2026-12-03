//! Runtime log-level control backed by a reloadable tracing `EnvFilter`.

use crate::config::LogLevel;
use std::sync::{Arc, Mutex};
use thiserror::Error;
use tracing_subscriber::{EnvFilter, reload};

/// Callback that replaces the active tracing filter.
type FilterReloader = Box<dyn Fn(EnvFilter) -> Result<(), reload::Error> + Send>;

/// Updating the active tracing filter failed.
#[derive(Debug, Error)]
#[error("reload tracing log filter")]
pub struct LogLevelError(#[from] pub reload::Error);

/// Mutable log-level state protected by a mutex.
struct LogLevelState {
    /// Currently active canonical log level.
    current: LogLevel,
    /// Subscriber filter reloader, or `None` when detached in tests.
    reload: Option<FilterReloader>,
}

/// Shared handle for reading and dynamically updating the application log level.
///
/// Changes apply immediately in memory and revert to the startup level from
/// `config.toml` when the service restarts.
#[derive(Clone)]
pub struct LogLevelHandle {
    /// Canonical startup level configured in `config.toml`.
    configured: LogLevel,
    /// Shared active level and filter reloader.
    state: Arc<Mutex<LogLevelState>>,
}

impl LogLevelHandle {
    /// Initialize application logging with a reloadable filter and return its handle.
    ///
    /// `RUST_LOG` is deliberately ignored. If a global subscriber is already
    /// installed (for example during tests), the returned handle tracks state
    /// without replacing the subscriber.
    pub fn init(level: LogLevel) -> Self {
        let configured = level.canonical();
        let filter = EnvFilter::new(configured.tracing_directive());
        let builder = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_target(false)
            .with_filter_reloading();
        let handle = builder.reload_handle();
        let reload = match builder.try_init() {
            Ok(()) => Some(Box::new(move |next| handle.reload(next)) as FilterReloader),
            Err(_) => None,
        };
        Self {
            configured,
            state: Arc::new(Mutex::new(LogLevelState {
                current: configured,
                reload,
            })),
        }
    }

    /// Create an in-memory handle without installing a global tracing subscriber.
    pub fn detached(level: LogLevel) -> Self {
        let configured = level.canonical();
        Self {
            configured,
            state: Arc::new(Mutex::new(LogLevelState {
                current: configured,
                reload: None,
            })),
        }
    }

    /// Return the canonical startup level from `config.toml`.
    pub fn configured(&self) -> LogLevel {
        self.configured
    }

    /// Return the currently active canonical log level.
    pub fn current(&self) -> LogLevel {
        self.state.lock().expect("log level mutex poisoned").current
    }

    /// Switch the active log level immediately, returning the previous level.
    pub fn set(&self, level: LogLevel) -> Result<LogLevel, LogLevelError> {
        let next = level.canonical();
        let mut state = self.state.lock().expect("log level mutex poisoned");
        let previous = state.current;
        if previous == next {
            return Ok(previous);
        }
        if let Some(reload) = &state.reload {
            reload(EnvFilter::new(next.tracing_directive()))?;
        }
        state.current = next;
        Ok(previous)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tracing_subscriber::prelude::*;

    /// Detached handles track the configured default and active level across updates.
    #[test]
    fn detached_handle_tracks_levels_and_canonicalizes_critical() {
        let handle = LogLevelHandle::detached(LogLevel::Critical);
        assert_eq!(handle.configured(), LogLevel::Error);
        assert_eq!(handle.current(), LogLevel::Error);

        assert_eq!(handle.set(LogLevel::Debug).unwrap(), LogLevel::Error);
        assert_eq!(handle.current(), LogLevel::Debug);

        assert_eq!(handle.set(LogLevel::Debug).unwrap(), LogLevel::Debug);
        assert_eq!(handle.current(), LogLevel::Debug);
        assert_eq!(handle.configured(), LogLevel::Error);
    }

    /// Reloading the filter layer immediately changes which tracing events are enabled.
    #[test]
    fn reload_layer_updates_enabled_tracing_level() {
        let filter = EnvFilter::new(LogLevel::Info.tracing_directive());
        let (layer, reload_handle) = reload::Layer::new(filter);
        let subscriber = tracing_subscriber::registry().with(layer);
        let calls = Arc::new(AtomicUsize::new(0));
        let recorded = calls.clone();
        let handle = LogLevelHandle {
            configured: LogLevel::Info,
            state: Arc::new(Mutex::new(LogLevelState {
                current: LogLevel::Info,
                reload: Some(Box::new(move |next| {
                    recorded.fetch_add(1, Ordering::Relaxed);
                    reload_handle.reload(next)
                })),
            })),
        };

        tracing::subscriber::with_default(subscriber, || {
            assert!(!tracing::enabled!(tracing::Level::DEBUG));
            assert!(tracing::enabled!(tracing::Level::INFO));

            handle.set(LogLevel::Debug).unwrap();
            assert!(tracing::enabled!(tracing::Level::DEBUG));
            assert_eq!(calls.load(Ordering::Relaxed), 1);

            handle.set(LogLevel::Error).unwrap();
            assert!(!tracing::enabled!(tracing::Level::WARN));
            assert!(tracing::enabled!(tracing::Level::ERROR));
            assert_eq!(calls.load(Ordering::Relaxed), 2);
        });
    }
}
