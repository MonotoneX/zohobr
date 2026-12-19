use std::net::SocketAddr;

use anyhow::Result;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tracing::{info, warn};

use crate::mime::parse_outbound_rfc822;
use crate::sync::{AccountRuntime, BridgeState};

pub async fn run_smtp_server(
    addr: SocketAddr,
    state: BridgeState,
    tls: Option<TlsAcceptor>,
) -> Result<()> {
    let listener = TcpListener::bind(addr).await?;
    info!(%addr, "SMTP server listening");

    loop {
        let (stream, peer) = listener.accept().await?;
        let state = state.clone();
        let tls = tls.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_smtp_tcp(stream, state, tls).await {
                warn!(%peer, error = %e, "SMTP session ended with error");
            }
        });
    }
}

async fn handle_smtp_tcp(
    stream: TcpStream,
    state: BridgeState,
    tls: Option<TlsAcceptor>,
) -> Result<()> {
    let mut reader = BufReader::new(stream);
    write_line(reader.get_mut(), "220 zohobr ESMTP ready").await?;

    let mut session = SmtpSession::default();
    let mut line = String::new();

    loop {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            return Ok(());
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        let upper = trimmed.to_ascii_uppercase();

        if upper == "STARTTLS" {
            if let Some(acceptor) = tls.clone() {
                write_line(reader.get_mut(), "220 Ready to start TLS").await?;
                let tcp = reader.into_inner();
                let tls_stream = acceptor.accept(tcp).await?;
                return handle_smtp_stream(tls_stream, state, true).await;
            } else {
                write_line(reader.get_mut(), "454 TLS not available").await?;
                continue;
            }
        }

        if handle_smtp_command(
            &mut reader,
            &state,
            &mut session,
            trimmed,
            tls.is_some(),
        )
        .await?
        {
            return Ok(());
        }
    }
}

async fn handle_smtp_stream<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    state: BridgeState,
    is_tls: bool,
) -> Result<()> {
    let mut reader = BufReader::new(stream);
    let mut session = SmtpSession::default();
    let mut line = String::new();

    loop {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            return Ok(());
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if handle_smtp_command(&mut reader, &state, &mut session, trimmed, !is_tls).await? {
            return Ok(());
        }
    }
}

#[derive(Default)]
struct SmtpSession {
    authed: Option<AccountRuntime>,
    mail_from: Option<String>,
    rcpt_to: Vec<String>,
}

/// Returns `Ok(true)` when the connection should close.
async fn handle_smtp_command<S: AsyncRead + AsyncWrite + Unpin>(
    reader: &mut BufReader<S>,
    state: &BridgeState,
    session: &mut SmtpSession,
    trimmed: &str,
    offer_starttls: bool,
) -> Result<bool> {
    let upper = trimmed.to_ascii_uppercase();

    if upper.starts_with("EHLO") {
        let mut resp = String::from("250-zohobr\r\n250-AUTH PLAIN LOGIN\r\n250-8BITMIME\r\n");
        if offer_starttls {
            resp.push_str("250-STARTTLS\r\n");
        }
        resp.push_str("250 OK\r\n");
        reader.get_mut().write_all(resp.as_bytes()).await?;
        reader.get_mut().flush().await?;
        return Ok(false);
    }

    if upper.starts_with("HELO") {
        write_line(reader.get_mut(), "250 zohobr").await?;
        return Ok(false);
    }

    if upper.starts_with("NOOP") {
        write_line(reader.get_mut(), "250 OK").await?;
        return Ok(false);
    }

    if upper.starts_with("RSET") {
        session.mail_from = None;
        session.rcpt_to.clear();
        write_line(reader.get_mut(), "250 OK").await?;
        return Ok(false);
    }

    if upper.starts_with("QUIT") {
        write_line(reader.get_mut(), "221 Bye").await?;
        return Ok(true);
    }

    if upper.starts_with("AUTH PLAIN") {
        let rest = trimmed[10..].trim();
        let b64_payload = if rest.is_empty() {
            write_line(reader.get_mut(), "334 ").await?;
            let mut next = String::new();
            reader.read_line(&mut next).await?;
            next.trim().to_string()
        } else {
            rest.to_string()
        };

        let decoded = B64.decode(b64_payload.as_bytes()).unwrap_or_default();
        let parts: Vec<&[u8]> = decoded.split(|b| *b == 0).collect();
        let (user, pass) = if parts.len() >= 3 {
            (
                String::from_utf8_lossy(parts[1]).to_string(),
                String::from_utf8_lossy(parts[2]).to_string(),
            )
        } else {
            (String::new(), String::new())
        };

        if let Some(rt) = state.authenticate(&user, &pass) {
            session.authed = Some(rt);
            write_line(reader.get_mut(), "235 2.7.0 Authentication successful").await?;
        } else {
            write_line(reader.get_mut(), "535 5.7.8 Authentication failed").await?;
        }
        return Ok(false);
    }

    if upper.starts_with("AUTH LOGIN") {
        write_line(reader.get_mut(), "334 VXNlcm5hbWU6").await?;
        let mut user_b64 = String::new();
        reader.read_line(&mut user_b64).await?;
        let user = String::from_utf8(B64.decode(user_b64.trim()).unwrap_or_default())
            .unwrap_or_default();

        write_line(reader.get_mut(), "334 UGFzc3dvcmQ6").await?;
        let mut pass_b64 = String::new();
        reader.read_line(&mut pass_b64).await?;
        let pass = String::from_utf8(B64.decode(pass_b64.trim()).unwrap_or_default())
            .unwrap_or_default();

        if let Some(rt) = state.authenticate(&user, &pass) {
            session.authed = Some(rt);
            write_line(reader.get_mut(), "235 2.7.0 Authentication successful").await?;
        } else {
            write_line(reader.get_mut(), "535 5.7.8 Authentication failed").await?;
        }
        return Ok(false);
    }

    if upper.starts_with("MAIL FROM:") {
        if session.authed.is_none() {
            write_line(reader.get_mut(), "530 5.7.0 Authentication required").await?;
            return Ok(false);
        }
        let addr = extract_angle_addr(&trimmed[10..]);
        session.mail_from = Some(addr);
        session.rcpt_to.clear();
        write_line(reader.get_mut(), "250 OK").await?;
        return Ok(false);
    }

    if upper.starts_with("RCPT TO:") {
        if session.authed.is_none() {
            write_line(reader.get_mut(), "530 5.7.0 Authentication required").await?;
            return Ok(false);
        }
        let addr = extract_angle_addr(&trimmed[8..]);
        if !addr.is_empty() {
            session.rcpt_to.push(addr);
        }
        write_line(reader.get_mut(), "250 OK").await?;
        return Ok(false);
    }

    if upper == "DATA" {
        let Some(rt) = session.authed.clone() else {
            write_line(reader.get_mut(), "530 5.7.0 Authentication required").await?;
            return Ok(false);
        };
        if session.rcpt_to.is_empty() {
            write_line(reader.get_mut(), "503 5.5.1 Need RCPT TO before DATA").await?;
            return Ok(false);
        }
        write_line(reader.get_mut(), "354 End data with <CR><LF>.<CR><LF>").await?;

        let mut raw = Vec::new();
        let mut data_line = String::new();
        loop {
            data_line.clear();
            let n = reader.read_line(&mut data_line).await?;
            if n == 0 {
                return Ok(true);
            }
            if data_line == ".\r\n" || data_line == ".\n" {
                break;
            }
            // Dot-unstuffing per RFC 5321
            if let Some(stripped) = data_line.strip_prefix("..") {
                raw.extend_from_slice(b".");
                raw.extend_from_slice(stripped.as_bytes());
            } else {
                raw.extend_from_slice(data_line.as_bytes());
            }
        }

        let default_from = session
            .mail_from
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&rt.config.email);

        match parse_outbound_rfc822(&raw, default_from, &session.rcpt_to, None) {
            Ok(mail) => match rt.zoho.send_mail(&mail).await {
                Ok(()) => {
                    info!(account = %rt.config.email, to = %mail.to_address, "sent mail via Zoho API");
                    write_line(reader.get_mut(), "250 2.0.0 Message accepted by Zoho").await?;
                }
                Err(e) => {
                    let msg = e.to_string().replace(['\r', '\n'], " ");
                    warn!(account = %rt.config.email, error = %msg, "Zoho send_mail rejected");
                    write_line(
                        reader.get_mut(),
                        &format!("550 5.7.0 Zoho rejected message: {msg}"),
                    )
                    .await?;
                }
            },
            Err(e) => {
                write_line(
                    reader.get_mut(),
                    &format!("550 5.6.0 Invalid MIME message: {e}"),
                )
                .await?;
            }
        }

        session.mail_from = None;
        session.rcpt_to.clear();
        return Ok(false);
    }

    write_line(reader.get_mut(), "502 Command not implemented").await?;
    Ok(false)
}

fn extract_angle_addr(s: &str) -> String {
    let s = s.trim();
    if let (Some(start), Some(end)) = (s.find('<'), s.find('>')) {
        if end > start {
            return s[start + 1..end].trim().to_string();
        }
    }
    s.split_whitespace().next().unwrap_or("").to_string()
}

async fn write_line<W: AsyncWrite + Unpin>(w: &mut W, line: &str) -> Result<()> {
    w.write_all(line.as_bytes()).await?;
    w.write_all(b"\r\n").await?;
    w.flush().await?;
    Ok(())
}
