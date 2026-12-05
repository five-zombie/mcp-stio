//! Error model: a single domain set + mapping to stable log messages/codes.
//! Goal: every error that reaches a boundary has a code that can be
//! looked up in logs, not a random string.

const std = @import("std");

pub const AppError = error{
    // config (T-0.2)
    ConfigInvalid,
    ConfigFileRead,
    ConfigFileParse,
    ConfigUnsupportedKey,
    // db (T-0.6)
    DbOpenFailed,
    DbSqlFailed,
    DbConstraint,
    DbBusy,
    MigrationFailed,
    BackupFailed,
    // secret service (T-0.6)
    KeyMissing,
    KeyFileInvalid,
    KeyFileMode,
    SecretCryptoFailed,
    // http / mcp (T-0.4, T-0.5)
    ListenFailed,
    HttpBadRequest,
    HttpPayloadTooLarge,
    JsonInvalid,
    JsonBufTooSmall,
    SessionNotFound,
    MethodNotFound,
    InvalidRequest,
    UnsupportedMedia,
};

/// Stable log code per error — used in structured logs and responses.
pub fn code(e: anyerror) []const u8 {
    return switch (e) {
        error.ConfigInvalid => "config_invalid",
        error.ConfigFileRead => "config_file_read",
        error.ConfigFileParse => "config_file_parse",
        error.ConfigUnsupportedKey => "config_unsupported_key",
        error.DbOpenFailed => "db_open_failed",
        error.DbSqlFailed => "db_sql_failed",
        error.DbConstraint => "db_constraint",
        error.DbBusy => "db_busy",
        error.MigrationFailed => "migration_failed",
        error.BackupFailed => "backup_failed",
        error.KeyMissing => "key_missing",
        error.KeyFileInvalid => "key_file_invalid",
        error.KeyFileMode => "key_file_mode",
        error.SecretCryptoFailed => "secret_crypto_failed",
        error.ListenFailed => "listen_failed",
        error.HttpBadRequest => "http_bad_request",
        error.HttpPayloadTooLarge => "http_payload_too_large",
        error.JsonInvalid => "json_invalid",
        error.JsonBufTooSmall => "json_buf_too_small",
        error.SessionNotFound => "session_not_found",
        error.MethodNotFound => "method_not_found",
        error.InvalidRequest => "invalid_request",
        error.UnsupportedMedia => "unsupported_media",
        error.OutOfMemory => "out_of_memory",
        else => @errorName(e),
    };
}

/// Human-readable message for operators (startup / CLI logs).
pub fn describe(e: anyerror) []const u8 {
    return switch (e) {
        error.ConfigInvalid => "configuration is invalid",
        error.ConfigFileRead => "config file could not be read",
        error.ConfigFileParse => "config file is not valid JSON",
        error.ConfigUnsupportedKey => "unknown config key",
        error.DbOpenFailed => "SQLite could not be opened",
        error.DbSqlFailed => "SQL command failed",
        error.DbConstraint => "constraint violation",
        error.DbBusy => "database busy (busy timeout exhausted)",
        error.MigrationFailed => "schema migration failed",
        error.BackupFailed => "pre-migration backup failed",
        error.KeyMissing => "master key not available",
        error.KeyFileInvalid => "master key file is invalid",
        error.KeyFileMode => "master key file permissions are too permissive",
        error.SecretCryptoFailed => "secret crypto operation failed",
        error.ListenFailed => "failed to bind/listen",
        error.HttpBadRequest => "invalid HTTP request",
        error.HttpPayloadTooLarge => "body exceeds limit",
        error.JsonInvalid => "invalid JSON",
        error.JsonBufTooSmall => "response buffer too small",
        error.SessionNotFound => "session not found",
        error.MethodNotFound => "unknown method",
        error.InvalidRequest => "invalid request",
        error.UnsupportedMedia => "unsupported content-type",
        else => @errorName(e),
    };
}

test "code is stable for domain errors" {
    try std.testing.expectEqualStrings("config_invalid", code(error.ConfigInvalid));
    try std.testing.expectEqualStrings("db_open_failed", code(error.DbOpenFailed));
    // errors outside the domain fall back to their error name.
    try std.testing.expectEqualStrings("DivideByZero", code(error.DivideByZero));
}
