//! Statements signed by the operator: the badge of an official account and notices shown in
//! the apps.
//!
//! Users are told not to trust the server, so "this account is official" and "this message
//! comes from the operator" must not be things the server can say by itself. They are signed
//! with an admin key (the Ed25519 keys of CHATAPP_ADMIN_PUBLIC_KEYS, whose private halves
//! live only in the admin app) and the apps verify the signature against the operator keys
//! they pinned from `/v1/info` at first contact. The server checks the signature too, to
//! refuse garbage early, but it only stores and delivers.
//!
//! Signed strings (UTF-8, `\n` between fields, numbers in decimal):
//!
//! * badge:  `dialog-operator-badge-v1`, account id, base64(identity key), issued_at (ms), label
//! * notice: `dialog-operator-notice-v1`, target (`*` or an account id), created_at (ms),
//!   hex(sha256(title)), hex(sha256(body))
//! * media of a notice: `dialog-operator-notice-media-v1`, the four fields of the notice as
//!   above, hex(sha256(file)), size in bytes, mime
//!
//! The media has a signature of its own, by the same key, so that the notice's string never
//! changed: an app that knows nothing of media still verifies and shows the text. It repeats the
//! notice's fields, so the file of one notice cannot be shown under another.
//!
//! The badge covers the identity key: a badge does not pass to whoever replaces the account's
//! key. The notice covers its target: a notice for one account cannot be shown to another.

use ed25519_dalek::{Signature, Verifier as _, VerifyingKey};
use sha2::{Digest, Sha256};

pub const BADGE_CONTEXT: &str = "dialog-operator-badge-v1";
pub const NOTICE_CONTEXT: &str = "dialog-operator-notice-v1";
pub const NOTICE_MEDIA_CONTEXT: &str = "dialog-operator-notice-media-v1";
/// Target of a notice for every account.
pub const EVERYONE: &str = "*";

pub const MAX_LABEL: usize = 40;
pub const MAX_TITLE: usize = 120;
pub const MAX_BODY: usize = 2000;
/// The kinds of file a notice may carry. Only video for now.
pub const MEDIA_MIME_MP4: &str = "video/mp4";
/// A statement must be signed about now: its time may differ from the server's by this much.
pub const MAX_SKEW_MS: i64 = 10 * 60 * 1000;

pub fn badge_string(account_id: &str, identity_key: &[u8], issued_at: i64, label: &str) -> String {
    format!("{BADGE_CONTEXT}\n{account_id}\n{}\n{issued_at}\n{label}", crate::validate::b64::encode(identity_key))
}

pub fn notice_string(target: &str, created_at: i64, title: &str, body: &str) -> String {
    format!(
        "{NOTICE_CONTEXT}\n{target}\n{created_at}\n{}\n{}",
        hex::encode(Sha256::digest(title.as_bytes())),
        hex::encode(Sha256::digest(body.as_bytes()))
    )
}

/// The string that ties a file to one notice. `sha256` is lower case hex.
pub fn notice_media_string(target: &str, created_at: i64, title: &str, body: &str, sha256: &str, size: i64, mime: &str) -> String {
    format!(
        "{NOTICE_MEDIA_CONTEXT}\n{target}\n{created_at}\n{}\n{}\n{sha256}\n{size}\n{mime}",
        hex::encode(Sha256::digest(title.as_bytes())),
        hex::encode(Sha256::digest(body.as_bytes()))
    )
}

/// Where a notice's file is in the object store (attachments are at the top level, under ids of
/// the same form).
pub fn media_key(id: &str) -> String {
    format!("notices/{id}")
}

/// A sha256 as it is written in paths, JSON and signed strings: 64 lower case hex digits.
pub fn parse_sha256(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    hex::decode(s).ok()?.try_into().ok()
}

/// Whether the bytes begin like an MP4 file: a first box `ftyp` of a sane size. The file is
/// not decoded; this only refuses something that is plainly not a video.
/// `data`: the beginning of the file (16 bytes are enough); `file_size`: all of it.
pub fn looks_like_mp4(data: &[u8], file_size: u64) -> bool {
    if data.len() < 16 || &data[4..8] != b"ftyp" {
        return false;
    }
    let size = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as u64;
    (16..=file_size).contains(&size)
}

pub fn verify(key: &[u8; 32], message: &str, signature: &[u8]) -> bool {
    let (Ok(key), Ok(sig)) = (VerifyingKey::from_bytes(key), Signature::from_slice(signature)) else {
        return false;
    };
    key.verify(message.as_bytes(), &sig).is_ok()
}

/// One line of visible text, trimmed: no control characters, 1..=max characters.
pub fn clean_line(s: &str, max: usize) -> Option<String> {
    let t = s.trim();
    let n = t.chars().count();
    (n >= 1 && n <= max && !t.chars().any(char::is_control)).then(|| t.to_string())
}

/// Text of several lines, trimmed: no control characters but line breaks, 1..=max characters.
pub fn clean_text(s: &str, max: usize) -> Option<String> {
    let t = s.trim().replace("\r\n", "\n");
    let n = t.chars().count();
    (n >= 1 && n <= max && !t.chars().any(|c| c.is_control() && c != '\n')).then_some(t)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn statements_are_bound_to_what_they_are_about() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pk = sk.verifying_key().to_bytes();
        let badge = badge_string("0b6c8a52-3c1e-4f0e-9a43-2d4f7d1e8b11", &[5u8; 33], 1_790_000_000_000, "Dialog Support");
        let sig = sk.sign(badge.as_bytes()).to_bytes();
        assert!(verify(&pk, &badge, &sig));
        // Another account, another identity key, another label, another signer.
        for other in [
            badge_string("1b6c8a52-3c1e-4f0e-9a43-2d4f7d1e8b11", &[5u8; 33], 1_790_000_000_000, "Dialog Support"),
            badge_string("0b6c8a52-3c1e-4f0e-9a43-2d4f7d1e8b11", &[6u8; 33], 1_790_000_000_000, "Dialog Support"),
            badge_string("0b6c8a52-3c1e-4f0e-9a43-2d4f7d1e8b11", &[5u8; 33], 1_790_000_000_000, "Dialog Admin"),
        ] {
            assert!(!verify(&pk, &other, &sig));
        }
        assert!(!verify(&SigningKey::from_bytes(&[8u8; 32]).verifying_key().to_bytes(), &badge, &sig));
        assert!(!verify(&pk, &badge, &sig[..63]));

        let notice = notice_string(EVERYONE, 1_790_000_000_000, "Maintenance", "Tonight at 23:00.");
        let sig = sk.sign(notice.as_bytes()).to_bytes();
        assert!(verify(&pk, &notice, &sig));
        assert!(!verify(&pk, &notice_string("0b6c8a52-3c1e-4f0e-9a43-2d4f7d1e8b11", 1_790_000_000_000, "Maintenance", "Tonight at 23:00."), &sig));
        assert!(!verify(&pk, &notice_string(EVERYONE, 1_790_000_000_000, "Maintenance", "Tonight at 22:00."), &sig));
        // A notice is not a badge: the contexts differ.
        assert!(!verify(&pk, &badge, &sig));
    }

    #[test]
    fn the_signed_strings_are_fixed() {
        // The admin app and the apps build the same strings: these must not change.
        assert_eq!(
            badge_string("0b6c8a52-3c1e-4f0e-9a43-2d4f7d1e8b11", &[5, 1, 2], 1790000000000, "Dialog Support"),
            "dialog-operator-badge-v1\n0b6c8a52-3c1e-4f0e-9a43-2d4f7d1e8b11\nBQEC\n1790000000000\nDialog Support"
        );
        assert_eq!(
            notice_string("*", 1790000000000, "Hi", "there"),
            "dialog-operator-notice-v1\n*\n1790000000000\n3639efcd08abb273b1619e82e78c29a7df02c1051b1820e99fc395dcaa3326b8\ne244f187f696561d5fd7e00f618e7ba641dc52e3c137380f6fa23a854b773aac"
        );
        assert_eq!(
            notice_media_string("*", 1790000000000, "Hi", "there", &"ab".repeat(32), 734003, MEDIA_MIME_MP4),
            format!(
                "dialog-operator-notice-media-v1\n*\n1790000000000\n3639efcd08abb273b1619e82e78c29a7df02c1051b1820e99fc395dcaa3326b8\ne244f187f696561d5fd7e00f618e7ba641dc52e3c137380f6fa23a854b773aac\n{}\n734003\nvideo/mp4",
                "ab".repeat(32)
            )
        );
    }

    #[test]
    fn media_is_bound_to_its_notice() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pk = sk.verifying_key().to_bytes();
        let (a, b) = ("aa".repeat(32), "bb".repeat(32));
        let message = notice_media_string("*", 1, "Hi", "there", &a, 10, MEDIA_MIME_MP4);
        let sig = sk.sign(message.as_bytes()).to_bytes();
        assert!(verify(&pk, &message, &sig));
        // Another file, size, type, notice; and the notice's own statement.
        for other in [
            notice_media_string("*", 1, "Hi", "there", &b, 10, MEDIA_MIME_MP4),
            notice_media_string("*", 1, "Hi", "there", &a, 11, MEDIA_MIME_MP4),
            notice_media_string("*", 1, "Hi", "there", &a, 10, "image/png"),
            notice_media_string("*", 1, "Hi", "you", &a, 10, MEDIA_MIME_MP4),
            notice_media_string("*", 2, "Hi", "there", &a, 10, MEDIA_MIME_MP4),
            notice_string("*", 1, "Hi", "there"),
        ] {
            assert!(!verify(&pk, &other, &sig));
        }
    }

    #[test]
    fn media_fields() {
        assert_eq!(parse_sha256(&"0f".repeat(32)), Some([0x0f; 32]));
        for bad in ["", "0f", &"0F".repeat(32), &"0g".repeat(32), &"0f".repeat(33)] {
            assert_eq!(parse_sha256(bad), None, "{bad}");
        }
        let mut mp4 = b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isommp42".to_vec();
        mp4.extend_from_slice(&[0u8; 32]);
        assert!(looks_like_mp4(&mp4, 56) && looks_like_mp4(&mp4[..16], 56));
        assert!(!looks_like_mp4(&mp4[..12], 12), "too short");
        assert!(!looks_like_mp4(b"\x89PNG\r\n\x1a\n0000IHDR0000", 20));
        let mut huge = mp4.clone();
        huge[0] = 0x7f;
        assert!(!looks_like_mp4(&huge, 56), "a first box larger than the file");
    }

    #[test]
    fn text_fields() {
        assert_eq!(clean_line("  Dialog Support ", MAX_LABEL).as_deref(), Some("Dialog Support"));
        assert!(clean_line("", MAX_LABEL).is_none() && clean_line("a\nb", MAX_LABEL).is_none());
        assert!(clean_line(&"x".repeat(MAX_LABEL + 1), MAX_LABEL).is_none());
        assert_eq!(clean_text("a\r\nb\n", MAX_BODY).as_deref(), Some("a\nb"));
        assert!(clean_text("a\u{7}b", MAX_BODY).is_none() && clean_text("   ", MAX_BODY).is_none());
    }
}
