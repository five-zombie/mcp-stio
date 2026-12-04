//! Error model: satu set domain + pemetaan ke pesan/kode log yang stabil.
//! Angka target: setiap error yang tiba di boundary punya kode yang bisa
//! dicari di log, bukan string acak.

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

/// Kode log stabil per error — dipakai di log terstruktur dan respons.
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

/// Pesan manusia untuk operator (log startup / CLI).
pub fn describe(e: anyerror) []const u8 {
    return switch (e) {
        error.ConfigInvalid => "konfigurasi tidak valid",
        error.ConfigFileRead => "file konfigurasi tidak dapat dibaca",
        error.ConfigFileParse => "file konfigurasi bukan JSON valid",
        error.ConfigUnsupportedKey => "kunci konfigurasi tidak dikenal",
        error.DbOpenFailed => "SQLite tidak dapat dibuka",
        error.DbSqlFailed => "perintah SQL gagal",
        error.DbConstraint => "pelanggaran constraint",
        error.DbBusy => "database sibuk (busy timeout habis)",
        error.MigrationFailed => "migrasi skema gagal",
        error.BackupFailed => "backup pra-migrasi gagal",
        error.KeyMissing => "master key tidak tersedia",
        error.KeyFileInvalid => "file master key tidak valid",
        error.KeyFileMode => "permission file master key terlalu longgar",
        error.SecretCryptoFailed => "operasi kripto secret gagal",
        error.ListenFailed => "gagal bind/listen",
        error.HttpBadRequest => "HTTP request tidak valid",
        error.HttpPayloadTooLarge => "body melebihi batas",
        error.JsonInvalid => "JSON tidak valid",
        error.JsonBufTooSmall => "buffer respons terlalu kecil",
        error.SessionNotFound => "sesi tidak ditemukan",
        error.MethodNotFound => "method tidak dikenal",
        error.InvalidRequest => "request tidak valid",
        error.UnsupportedMedia => "content-type tidak didukung",
        else => @errorName(e),
    };
}

test "code stabil untuk error domain" {
    try std.testing.expectEqualStrings("config_invalid", code(error.ConfigInvalid));
    try std.testing.expectEqualStrings("db_open_failed", code(error.DbOpenFailed));
    // error di luar domain jatuh ke nama error-nya.
    try std.testing.expectEqualStrings("DivideByZero", code(error.DivideByZero));
}
