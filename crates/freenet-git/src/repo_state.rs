//! Decode a repo state that came from the network.

use anyhow::{Context, Result};
use freenet_git_types::{validate_state, RepoParams, RepoState};

/// Decode fetched state bytes and run the repo contract's own check on
/// them: the owner matches the prefix in the URL, and the owner signed
/// every entry.
///
/// A node runs the same check before it stores a state, but the gateway
/// we read from need not be one we trust, so callers must not use
/// [`RepoState::from_bytes`] on fetched bytes directly.
pub fn decode_fetched(params: &RepoParams, bytes: &[u8]) -> Result<RepoState> {
    let state = RepoState::from_bytes(bytes)?;
    validate_state(params, &state).with_context(|| {
        format!(
            "the state received for freenet:{} failed validation, so it was not used",
            params.prefix
        )
    })?;
    Ok(state)
}
