//! The small top-level error type and helpers for rendering error chains.
//!
//! Each module owns a `thiserror` enum describing its own failures. Display
//! implementations describe only their own operation; underlying causes are
//! exposed through `source()` and rendered by [`ErrorChain`].

use std::{error::Error as StdError, fmt};
use thiserror::Error;

/// Failures returned by a command-line operation.
#[derive(Debug, Error)]
pub enum Error {
    /// The configuration file could not be read or validated.
    #[error(transparent)]
    Config(#[from] crate::config::ConfigError),
    /// The rules directory could not be loaded.
    #[error(transparent)]
    Rules(#[from] crate::policy::LoadError),
    /// CA material could not be created or validated.
    #[error(transparent)]
    Ca(#[from] crate::ca::CaError),
    /// Web UI credentials could not be generated or saved.
    #[error(transparent)]
    Credentials(#[from] crate::credentials::CredentialsError),
    /// A privileged lifecycle hook failed.
    #[error(transparent)]
    Hook(#[from] crate::host::HookError),
    /// The proxy service failed to start or stopped abnormally.
    #[error(transparent)]
    Serve(#[from] crate::app::ServeError),
    /// The asynchronous runtime could not be created.
    #[error("create async runtime")]
    Runtime(#[source] std::io::Error),
}

/// Display an error followed by every underlying source, separated by colons.
pub struct ErrorChain<'a>(pub &'a (dyn StdError + 'static));

/// Report whether `wrapper` already embeds `source` at a recognized wrapper boundary.
fn embeds_source(wrapper: &str, source: &str) -> bool {
    wrapper == source
        || wrapper.strip_suffix(source).is_some_and(|prefix| prefix.ends_with(": "))
        || wrapper.strip_prefix(source).is_some_and(|suffix| suffix.starts_with(" | "))
}

impl fmt::Display for ErrorChain<'_> {
    /// Render `outer: inner: root`, skipping sources already included in their wrapper's message.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut previous = self.0.to_string();
        formatter.write_str(&previous)?;
        let mut current = self.0.source();
        while let Some(source) = current {
            let text = source.to_string();
            if !text.is_empty() && !embeds_source(&previous, &text) {
                write!(formatter, ": {text}")?;
                previous = text;
            }
            current = source.source();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An error with a message and an optional cause, used to build chains in tests.
    #[derive(Debug, Error)]
    #[error("{message}")]
    struct Layer {
        /// The description of this layer.
        message: &'static str,
        /// The next error in the chain.
        #[source]
        source: Option<Box<Layer>>,
    }

    /// Render every layer of a nested error exactly once.
    #[test]
    fn renders_each_source_once() {
        let error = Layer {
            message: "outer",
            source: Some(Box::new(Layer {
                message: "middle",
                source: Some(Box::new(Layer {
                    message: "root",
                    source: None,
                })),
            })),
        };
        assert_eq!(ErrorChain(&error).to_string(), "outer: middle: root");
    }

    /// Skip source messages embedded at wrapper boundaries, without suppressing unrelated substrings.
    #[test]
    fn skips_sources_already_embedded_in_wrapper() {
        let rama_style = Layer {
            message: "dns timed out | \"tcp connector\" proxy_route=\"DIRECT\"",
            source: Some(Box::new(Layer {
                message: "dns timed out",
                source: Some(Box::new(Layer {
                    message: "deadline has elapsed",
                    source: None,
                })),
            })),
        };
        assert_eq!(
            ErrorChain(&rama_style).to_string(),
            "dns timed out | \"tcp connector\" proxy_route=\"DIRECT\": deadline has elapsed"
        );

        let colon_wrapped = Layer {
            message: "connect failed: dns timed out",
            source: Some(Box::new(Layer {
                message: "dns timed out",
                source: None,
            })),
        };
        assert_eq!(ErrorChain(&colon_wrapped).to_string(), "connect failed: dns timed out");

        let incidental_substring = Layer {
            message: "read /tmp/timeout.txt",
            source: Some(Box::new(Layer {
                message: "timeout",
                source: None,
            })),
        };
        assert_eq!(ErrorChain(&incidental_substring).to_string(), "read /tmp/timeout.txt: timeout");
    }
}
