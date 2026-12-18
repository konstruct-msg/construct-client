//! KNST plaintext frame — same 30-byte header iOS writes.
//!
//! Layout (`architecture/WIRE_FORMAT.md`):
//! ```text
//! [0..4]   magic b"KNST"
//! [4]      version 0x01
//! [5]      content_type (inside the ciphertext; server cannot read this)
//! [6..22]  message UUID (16 raw bytes)
//! [22..24] chunk_index (BE u16)
//! [24..26] total_chunks (BE u16)
//! [26..30] plaintext_length (BE u32)
//! [30..]   payload
//! ```
//!
//! Regular chat: byte 5 = `E2EE_SIGNAL` (1), payload = `MessageContent` protobuf.
//! Session ping: byte 5 = `SESSION_PING` (25), payload = `SessionControl` protobuf.

use prost::Message;

use crate::proto::core::v1::ContentType;
use crate::proto::messaging::v1::{MessageContent, TextMessage, message_content};

/// The header is the core's (`construct_core::knst`); its length is named here for the tests.
#[cfg(test)]
const HEADER_SIZE: usize = construct_core::knst::HEADER_LEN;

/// Byte-5 values, derived from the generated enum rather than typed out again.
///
/// They were `= 1`, `= 12`, … with a comment saying "must match
/// `shared.proto.core.v1.ContentType`". A comment is not a mechanism: the numbers are generated
/// from the same proto three directories away and were being copied by hand anyway.
pub const CONTENT_E2EE_SIGNAL: u8 = ContentType::E2eeSignal as u8;
pub const CONTENT_CALL_SIGNAL: u8 = ContentType::CallSignal as u8;
pub const CONTENT_DELIVERY_RECEIPT: u8 = ContentType::DeliveryReceipt as u8;
pub const CONTENT_SENDER_SYNC: u8 = ContentType::SenderSync as u8;
/// A profile card riding beside a message; never a bubble (`framed_side_channel: contact_card`).
pub const CONTENT_CONTACT_CARD: u8 = ContentType::ContactCard as u8;
pub const CONTENT_PROFILE: u8 = ContentType::Profile as u8;
/// "I could not read your message", answered by the core; never a bubble.
/// Read markers from one of our own devices; never a bubble. Applying them waits on multidevice.
pub const CONTENT_READ_SYNC: u8 = ContentType::ReadSync as u8;

/// Wrap UTF-8 chat text as a single-chunk KNST frame carrying `MessageContent`.
pub fn encode_text(text: &str, message_id: &str) -> Vec<u8> {
    let content = MessageContent {
        content: Some(message_content::Content::Text(TextMessage {
            text: text.to_owned(),
            ..Default::default()
        })),
        ..Default::default()
    };
    frame_whole(&content.encode_to_vec(), CONTENT_E2EE_SIGNAL, message_id)
}

/// Single-frame KNST (never split) — the core's `knst::frame_whole`, the one writer of the frame
/// for every client since core 0.31. A message id that is not a UUID frames as the nil id, as
/// this function always has.
pub fn frame_whole(payload: &[u8], content_type: u8, message_id: &str) -> Vec<u8> {
    let id = construct_core::knst::message_id_bytes(message_id).unwrap_or([0; 16]);
    construct_core::knst::frame_whole(payload, content_type, &id).unwrap_or_default()
}

/// True when `data` already has a KNST v1 header (do not double-wrap).
pub fn is_frame(data: &[u8]) -> bool {
    construct_core::knst::Frame::parse(data).is_ok()
}

/// A decrypted plaintext buffer, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Inbound {
    /// A control type (ping, ready, call, heartbeat, receipt): never a bubble.
    Silent,
    /// Chat content. `id` is the sender's message id from the KNST header — the id every other
    /// message (a reply, an edit, a reaction) names it by; `None` for bare UTF-8.
    Content {
        id: Option<String>,
        content: crate::content::Content,
        /// The `MessageContent` bytes it was read from; empty for bare UTF-8.
        payload: Vec<u8>,
    },
}

/// A whole message payload, joined from its frames or carried in one.
pub fn decode_assembled(id: String, payload: &[u8]) -> Inbound {
    use crate::content::{Attachment, Content};
    let content = crate::content::parse(payload).unwrap_or(Content::Message {
        text: String::new(),
        quote: None,
        attachment: Some(Attachment::Other),
    });
    Inbound::Content {
        id: Some(id),
        content,
        payload: payload.to_vec(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn text_frame_round_trips() {
        let id = "ffeeddc6-14f2-4d02-a66a-caf0d8dfeda8";
        let framed = encode_text("hello from tui", id);
        assert!(is_frame(&framed));
        assert_eq!(framed[5], CONTENT_E2EE_SIGNAL);
        assert_eq!(&framed[6..22], Uuid::parse_str(id).unwrap().as_bytes());
        assert_eq!(&framed[22..24], &[0, 0]);
        assert_eq!(&framed[24..26], &[0, 1]);
        let frame = construct_core::knst::Frame::parse(&framed).unwrap();
        let Inbound::Content { content, .. } = decode_assembled(id.into(), frame.body) else {
            panic!("expected text content");
        };
        assert!(
            matches!(content, crate::content::Content::Message { text, .. } if text == "hello from tui")
        );
    }

    #[test]
    fn header_plaintext_length_matches_payload() {
        let framed = encode_text("ab", &Uuid::nil().to_string());
        let declared = u32::from_be_bytes(framed[26..30].try_into().unwrap()) as usize;
        assert_eq!(declared, framed.len() - HEADER_SIZE);
    }
}
