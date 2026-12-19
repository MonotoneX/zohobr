use anyhow::{Result, anyhow};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::{DateTime, Utc};
use mail_parser::{MessageParser, MimeHeaders};
use uuid::Uuid;

use crate::zoho::{OutboundAttachment, OutboundMail};

/// Synthesize a valid RFC 5322 message from Zoho REST API metadata, HTML/text content,
/// and optional downloaded attachments.
pub fn build_rfc822(
    from: &str,
    to: &str,
    cc: &str,
    subject: &str,
    received_ts: i64,
    message_id: Option<&str>,
    body_html_or_text: &str,
    attachments: &[(String, Vec<u8>)],
) -> Vec<u8> {
    let dt = DateTime::<Utc>::from_timestamp(received_ts, 0).unwrap_or_else(Utc::now);
    let date_hdr = dt.to_rfc2822();
    let msg_id = message_id
        .map(str::to_string)
        .unwrap_or_else(|| format!("<{}@zohobr.local>", Uuid::new_v4()));

    let mut out = String::new();
    out.push_str(&format!("Date: {date_hdr}\r\n"));
    out.push_str(&format!("From: {}\r\n", sanitize_header(from)));
    out.push_str(&format!("To: {}\r\n", sanitize_header(to)));
    if !cc.trim().is_empty() {
        out.push_str(&format!("Cc: {}\r\n", sanitize_header(cc)));
    }
    out.push_str(&format!("Subject: {}\r\n", sanitize_header(subject)));
    out.push_str(&format!("Message-ID: {}\r\n", sanitize_header(&msg_id)));
    out.push_str("MIME-Version: 1.0\r\n");

    let looks_html = body_html_or_text.contains("<html")
        || body_html_or_text.contains("<div")
        || body_html_or_text.contains("<p>")
        || body_html_or_text.contains("<br");

    if attachments.is_empty() {
        let ct = if looks_html {
            "text/html; charset=utf-8"
        } else {
            "text/plain; charset=utf-8"
        };
        out.push_str(&format!("Content-Type: {ct}\r\n"));
        out.push_str("Content-Transfer-Encoding: base64\r\n\r\n");
        out.push_str(&wrap_base64(body_html_or_text.as_bytes()));
    } else {
        let boundary = format!("zohobr-{}", Uuid::new_v4().simple());
        out.push_str(&format!(
            "Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n"
        ));
        let ct = if looks_html {
            "text/html; charset=utf-8"
        } else {
            "text/plain; charset=utf-8"
        };
        out.push_str(&format!("--{boundary}\r\n"));
        out.push_str(&format!("Content-Type: {ct}\r\n"));
        out.push_str("Content-Transfer-Encoding: base64\r\n\r\n");
        out.push_str(&wrap_base64(body_html_or_text.as_bytes()));
        out.push_str("\r\n");

        for (name, bytes) in attachments {
            let safe_name = name.replace('"', "_");
            out.push_str(&format!("--{boundary}\r\n"));
            out.push_str(&format!(
                "Content-Type: application/octet-stream; name=\"{safe_name}\"\r\n"
            ));
            out.push_str(&format!(
                "Content-Disposition: attachment; filename=\"{safe_name}\"\r\n"
            ));
            out.push_str("Content-Transfer-Encoding: base64\r\n\r\n");
            out.push_str(&wrap_base64(bytes));
            out.push_str("\r\n");
        }
        out.push_str(&format!("--{boundary}--\r\n"));
    }

    out.into_bytes()
}

/// Parse an inbound SMTP/APPEND RFC 5322 message into a Zoho `OutboundMail`.
pub fn parse_outbound_rfc822(
    raw: &[u8],
    default_from: &str,
    envelope_rcpts: &[String],
    mode: Option<String>,
) -> Result<OutboundMail> {
    let parsed = MessageParser::default()
        .parse(raw)
        .ok_or_else(|| anyhow!("failed to parse RFC 5322 message"))?;

    let from_address = parsed
        .from()
        .and_then(|a| a.first())
        .and_then(|a| a.address())
        .map(str::to_string)
        .unwrap_or_else(|| default_from.to_string());

    let to_header = join_addrs(parsed.to());
    let cc_header = join_addrs(parsed.cc());
    let bcc_header = join_addrs(parsed.bcc());

    let to_address = if !to_header.is_empty() {
        to_header
    } else {
        envelope_rcpts.join(", ")
    };

    let subject = parsed.subject().unwrap_or("").to_string();
    let has_real_html = parsed.html_bodies().any(|p| p.is_text_html());
    let (content, mail_format) = if has_real_html {
        (
            parsed.body_html(0).map(|s| s.into_owned()).unwrap_or_default(),
            "html".to_string(),
        )
    } else if let Some(text) = parsed.body_text(0) {
        (text.into_owned(), "plaintext".to_string())
    } else {
        (String::new(), "plaintext".to_string())
    };

    let in_reply_to = parsed
        .in_reply_to()
        .as_text()
        .map(str::to_string);

    let mut attachments = Vec::new();
    for att in parsed.attachments() {
        let filename = att
            .attachment_name()
            .unwrap_or("attachment.bin")
            .to_string();
        let content_type = att
            .content_type()
            .map(|ct| {
                if let Some(sub) = ct.subtype() {
                    format!("{}/{}", ct.ctype(), sub)
                } else {
                    ct.ctype().to_string()
                }
            })
            .unwrap_or_else(|| "application/octet-stream".to_string());
        attachments.push(OutboundAttachment {
            filename,
            content_type,
            bytes: att.contents().to_vec(),
        });
    }

    Ok(OutboundMail {
        from_address,
        to_address,
        cc_address: if cc_header.is_empty() {
            None
        } else {
            Some(cc_header)
        },
        bcc_address: if bcc_header.is_empty() {
            None
        } else {
            Some(bcc_header)
        },
        subject,
        content,
        mail_format,
        in_reply_to,
        attachments,
        mode,
    })
}

fn join_addrs(addr: Option<&mail_parser::Address<'_>>) -> String {
    let Some(addr) = addr else {
        return String::new();
    };
    addr.iter()
        .filter_map(|a| a.address())
        .collect::<Vec<_>>()
        .join(", ")
}

fn sanitize_header(s: &str) -> String {
    s.replace(['\r', '\n'], " ")
}

fn wrap_base64(bytes: &[u8]) -> String {
    let encoded = B64.encode(bytes);
    let mut wrapped = String::with_capacity(encoded.len() + encoded.len() / 38);
    for chunk in encoded.as_bytes().chunks(76) {
        wrapped.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        wrapped.push_str("\r\n");
    }
    wrapped
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_simple_rfc822() {
        let raw = build_rfc822(
            "alice@example.com",
            "bob@example.com",
            "",
            "Test Subject",
            1700000000,
            Some("<test-1@example.com>"),
            "Hello Bob!",
            &[],
        );
        let parsed = parse_outbound_rfc822(&raw, "alice@example.com", &[], None).unwrap();
        assert_eq!(parsed.from_address, "alice@example.com");
        assert_eq!(parsed.to_address, "bob@example.com");
        assert_eq!(parsed.subject, "Test Subject");
        assert_eq!(parsed.content.trim(), "Hello Bob!");
        assert_eq!(parsed.mail_format, "plaintext");
        assert!(parsed.attachments.is_empty());
    }
}
