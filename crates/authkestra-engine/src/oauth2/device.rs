use crate::auth::state::Identity;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

/// Represents the current status of a device authorization code.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum DeviceCodeStatus {
    /// The device code has been issued, but the user has not yet approved it.
    Pending,
    /// The user has approved the device code and authorized the requested scopes.
    Approved(Identity),
    /// The user denied the authorization request.
    Denied,
}

/// Represents a device authorization session.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DeviceCodeSession {
    /// The device verification code.
    pub device_code: String,
    /// The end-user verification code.
    pub user_code: String,
    /// The client identifier.
    pub client_id: String,
    /// The requested scopes.
    pub scope: String,
    /// The time at which the device code expires.
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    /// The current status of the authorization request.
    pub status: DeviceCodeStatus,
    /// The last time the client polled the token endpoint.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub last_polled_at: Option<OffsetDateTime>,
}

impl DeviceCodeSession {
    /// Creates a new device code session with no poll recorded yet.
    ///
    /// `#[non_exhaustive]` blocks struct-literal construction from outside
    /// this crate, but `DeviceCodeStore` implementations must be able to
    /// reconstruct a session from their own storage — this is the seam that
    /// makes that possible (authkestra#268). `last_polled_at` starts `None`
    /// and, since it's a `pub` field, can be set directly on the returned
    /// value.
    pub fn new(
        device_code: String,
        user_code: String,
        client_id: String,
        scope: String,
        expires_at: OffsetDateTime,
        status: DeviceCodeStatus,
    ) -> Self {
        Self {
            device_code,
            user_code,
            client_id,
            scope,
            expires_at,
            status,
            last_polled_at: None,
        }
    }

    /// Checks if the device code session is expired.
    pub fn is_expired(&self, now: OffsetDateTime) -> bool {
        now >= self.expires_at
    }
}

#[cfg(test)]
mod timestamp_compatibility_tests {
    use super::*;

    #[test]
    fn legacy_device_timestamp_round_trips_and_null_poll_is_accepted() {
        let mut old = serde_json::json!({
            "device_code": "device", "user_code": "user",
            "client_id": "client", "scope": "openid",
            "expires_at": "2025-01-02T03:04:05Z", "status": "Pending",
            "last_polled_at": "2025-01-02T03:04:00Z"
        });
        let migrated: DeviceCodeSession = serde_json::from_value(old.clone()).unwrap();
        assert_eq!(serde_json::to_value(migrated).unwrap(), old);
        old["last_polled_at"] = serde_json::Value::Null;
        let migrated: DeviceCodeSession = serde_json::from_value(old.clone()).unwrap();
        assert!(migrated.last_polled_at.is_none());
        assert_eq!(serde_json::to_value(migrated).unwrap(), old);
    }
}
