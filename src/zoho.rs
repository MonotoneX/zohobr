use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

pub const OAUTH_SCOPES: &str = "ZohoMail.accounts.READ,ZohoMail.folders.ALL,ZohoMail.messages.ALL";

#[derive(Debug, Clone)]
pub struct ZohoClient {
    http: Client,
    dc: String,
    account_id: String,
    client_id: String,
    client_secret: String,
    refresh_token: String,
    token: Arc<Mutex<Option<CachedToken>>>,
}

#[derive(Debug, Clone)]
struct CachedToken {
    access_token: String,
    expires_at: Instant,
}

#[derive(Debug, Deserialize)]
struct TokenResponse {
    access_token: Option<String>,
    refresh_token: Option<String>,
    expires_in: Option<u64>,
    error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct OAuthTokenPair {
    pub access_token: String,
    pub refresh_token: String,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Deserialize)]
pub struct ZohoAccountInfo {
    #[serde(rename = "accountId")]
    pub account_id: String,
    #[serde(rename = "primaryEmailAddress")]
    pub primary_email_address: Option<String>,
    #[serde(rename = "mailboxAddress")]
    pub mailbox_address: Option<String>,
    #[serde(rename = "displayName")]
    pub display_name: Option<String>,
}

impl ZohoAccountInfo {
    pub fn email(&self) -> Option<&str> {
        self.primary_email_address
            .as_deref()
            .or(self.mailbox_address.as_deref())
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ZohoFolder {
    #[serde(rename = "folderId")]
    pub folder_id: String,
    #[serde(rename = "folderName")]
    pub folder_name: String,
    #[serde(rename = "folderType")]
    pub folder_type: Option<String>,
    #[serde(rename = "path")]
    pub path: Option<String>,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Deserialize)]
pub struct ZohoMessageSummary {
    #[serde(rename = "messageId")]
    pub message_id: String,
    #[serde(rename = "folderId")]
    pub folder_id: Option<String>,
    #[serde(default)]
    pub subject: String,
    #[serde(rename = "fromAddress", default)]
    pub from_address: String,
    #[serde(rename = "toAddress", default)]
    pub to_address: String,
    #[serde(rename = "ccAddress", default)]
    pub cc_address: String,
    #[serde(rename = "receivedTime", default)]
    pub received_time: String,
    #[serde(default)]
    pub size: Option<serde_json::Value>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub status2: Option<String>,
    #[serde(rename = "flagid", default)]
    pub flag_id: Option<String>,
    #[serde(rename = "hasAttachment", default)]
    pub has_attachment: Option<String>,
}

impl ZohoMessageSummary {
    pub fn is_seen(&self) -> bool {
        matches!(self.status.as_deref(), Some("1") | Some("read"))
    }

    pub fn is_flagged(&self) -> bool {
        match self.flag_id.as_deref() {
            Some(f) if !f.is_empty() && f != "0" && f != "flag_not_set" => true,
            _ => matches!(self.status2.as_deref(), Some("1")),
        }
    }

    pub fn received_epoch_secs(&self) -> i64 {
        let ms: i64 = self.received_time.parse().unwrap_or(0);
        if ms > 10_000_000_000 { ms / 1000 } else { ms }
    }

    pub fn size_bytes(&self) -> usize {
        match &self.size {
            Some(serde_json::Value::Number(n)) => n.as_u64().unwrap_or(0) as usize,
            Some(serde_json::Value::String(s)) => s.parse().unwrap_or(0),
            _ => 0,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ZohoMessageContent {
    pub content: Option<String>,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Deserialize)]
pub struct ZohoAttachmentMeta {
    #[serde(rename = "attachmentId")]
    pub attachment_id: String,
    #[serde(rename = "attachmentName")]
    pub attachment_name: String,
    #[serde(rename = "attachmentSize")]
    pub attachment_size: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadedAttachment {
    #[serde(rename = "storeName")]
    pub store_name: String,
    #[serde(rename = "attachmentPath")]
    pub attachment_path: String,
    #[serde(rename = "attachmentName")]
    pub attachment_name: String,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct OutboundAttachment {
    pub filename: String,
    pub content_type: String,
    pub bytes: Vec<u8>,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct OutboundMail {
    pub from_address: String,
    pub to_address: String,
    pub cc_address: Option<String>,
    pub bcc_address: Option<String>,
    pub subject: String,
    pub content: String,
    pub mail_format: String, // "html" or "plaintext"
    pub in_reply_to: Option<String>,
    pub attachments: Vec<OutboundAttachment>,
    pub mode: Option<String>, // e.g. Some("saveDraft")
}

#[derive(Debug, Deserialize)]
struct ApiEnvelope<T> {
    data: T,
}

pub fn accounts_base_url(dc: &str) -> String {
    format!("https://accounts.zoho.{dc}")
}

pub fn mail_base_url(dc: &str) -> String {
    format!("https://mail.zoho.{dc}")
}

pub fn oauth_authorize_url(dc: &str, client_id: &str, redirect_uri: &str) -> String {
    format!(
        "{}/oauth/v2/auth?scope={}&client_id={}&response_type=code&access_type=offline&prompt=consent&redirect_uri={}",
        accounts_base_url(dc),
        urlencoding::encode(OAUTH_SCOPES),
        urlencoding::encode(client_id),
        urlencoding::encode(redirect_uri),
    )
}

pub async fn exchange_auth_code(
    dc: &str,
    client_id: &str,
    client_secret: &str,
    code: &str,
    redirect_uri: Option<&str>,
) -> Result<OAuthTokenPair> {
    let http = Client::new();
    let mut form = vec![
        ("grant_type", "authorization_code"),
        ("client_id", client_id),
        ("client_secret", client_secret),
        ("code", code),
    ];
    if let Some(uri) = redirect_uri {
        form.push(("redirect_uri", uri));
    }

    let url = format!("{}/oauth/v2/token", accounts_base_url(dc));
    let resp = http
        .post(&url)
        .form(&form)
        .send()
        .await
        .context("failed to reach Zoho OAuth token endpoint")?;
    let status = resp.status();
    let body: TokenResponse = resp
        .json()
        .await
        .context("failed to parse Zoho OAuth token response")?;

    if let Some(err) = body.error {
        bail!("Zoho OAuth error ({status}): {err}");
    }
    let access_token = body
        .access_token
        .ok_or_else(|| anyhow!("Zoho OAuth response missing access_token"))?;
    let refresh_token = body
        .refresh_token
        .ok_or_else(|| anyhow!("Zoho OAuth response missing refresh_token (ensure access_type=offline&prompt=consent)"))?;

    Ok(OAuthTokenPair {
        access_token,
        refresh_token,
    })
}

pub async fn fetch_accounts_with_token(dc: &str, access_token: &str) -> Result<Vec<ZohoAccountInfo>> {
    let http = Client::new();
    let url = format!("{}/api/accounts", mail_base_url(dc));
    let resp = http
        .get(&url)
        .header("Authorization", format!("Zoho-oauthtoken {access_token}"))
        .send()
        .await
        .context("failed to call Zoho /api/accounts")?;
    let status = resp.status();
    if !status.is_success() {
        let txt = resp.text().await.unwrap_or_default();
        bail!("Zoho /api/accounts failed ({status}): {txt}");
    }
    let env: ApiEnvelope<Vec<ZohoAccountInfo>> = resp
        .json()
        .await
        .context("failed to parse Zoho /api/accounts response")?;
    Ok(env.data)
}

impl ZohoClient {
    pub fn new(
        dc: String,
        account_id: String,
        client_id: String,
        client_secret: String,
        refresh_token: String,
    ) -> Self {
        Self {
            http: Client::new(),
            dc,
            account_id,
            client_id,
            client_secret,
            refresh_token,
            token: Arc::new(Mutex::new(None)),
        }
    }

    pub async fn access_token(&self) -> Result<String> {
        let mut guard = self.token.lock().await;
        if let Some(tok) = guard.as_ref() {
            if Instant::now() + Duration::from_secs(60) < tok.expires_at {
                return Ok(tok.access_token.clone());
            }
        }

        let url = format!("{}/oauth/v2/token", accounts_base_url(&self.dc));
        let resp = self
            .http
            .post(&url)
            .form(&[
                ("grant_type", "refresh_token"),
                ("client_id", self.client_id.as_str()),
                ("client_secret", self.client_secret.as_str()),
                ("refresh_token", self.refresh_token.as_str()),
            ])
            .send()
            .await
            .context("failed to refresh Zoho OAuth token")?;
        let status = resp.status();
        let body: TokenResponse = resp
            .json()
            .await
            .context("failed to parse Zoho token refresh response")?;
        if let Some(err) = body.error {
            bail!("Zoho token refresh error ({status}): {err}");
        }
        let access_token = body
            .access_token
            .ok_or_else(|| anyhow!("Zoho token refresh missing access_token"))?;
        let expires_in = body.expires_in.unwrap_or(3600);
        *guard = Some(CachedToken {
            access_token: access_token.clone(),
            expires_at: Instant::now() + Duration::from_secs(expires_in),
        });
        Ok(access_token)
    }

    fn auth_header(token: &str) -> String {
        format!("Zoho-oauthtoken {token}")
    }

    pub async fn list_folders(&self) -> Result<Vec<ZohoFolder>> {
        let token = self.access_token().await?;
        let url = format!(
            "{}/api/accounts/{}/folders",
            mail_base_url(&self.dc),
            self.account_id
        );
        let resp = self
            .http
            .get(&url)
            .header("Authorization", Self::auth_header(&token))
            .send()
            .await?;
        let status = resp.status();
        if !status.is_success() {
            let txt = resp.text().await.unwrap_or_default();
            bail!("Zoho list_folders failed ({status}): {txt}");
        }
        let env: ApiEnvelope<Vec<ZohoFolder>> = resp.json().await?;
        Ok(env.data)
    }

    pub async fn create_folder(&self, folder_name: &str) -> Result<ZohoFolder> {
        let token = self.access_token().await?;
        let url = format!(
            "{}/api/accounts/{}/folders",
            mail_base_url(&self.dc),
            self.account_id
        );
        let resp = self
            .http
            .post(&url)
            .header("Authorization", Self::auth_header(&token))
            .json(&serde_json::json!({ "folderName": folder_name }))
            .send()
            .await?;
        let status = resp.status();
        if !status.is_success() {
            let txt = resp.text().await.unwrap_or_default();
            bail!("Zoho create_folder failed ({status}): {txt}");
        }
        let env: ApiEnvelope<ZohoFolder> = resp.json().await?;
        Ok(env.data)
    }

    pub async fn list_messages(
        &self,
        folder_id: &str,
        start: usize,
        limit: usize,
    ) -> Result<Vec<ZohoMessageSummary>> {
        let token = self.access_token().await?;
        let url = format!(
            "{}/api/accounts/{}/messages/view?folderId={}&start={}&limit={}",
            mail_base_url(&self.dc),
            self.account_id,
            urlencoding::encode(folder_id),
            start,
            limit
        );
        let resp = self
            .http
            .get(&url)
            .header("Authorization", Self::auth_header(&token))
            .send()
            .await?;
        let status = resp.status();
        if !status.is_success() {
            let txt = resp.text().await.unwrap_or_default();
            bail!("Zoho list_messages failed ({status}): {txt}");
        }
        let env: ApiEnvelope<Vec<ZohoMessageSummary>> = resp.json().await?;
        Ok(env.data)
    }

    pub async fn get_message_content(&self, folder_id: &str, message_id: &str) -> Result<String> {
        let token = self.access_token().await?;
        let url = format!(
            "{}/api/accounts/{}/folders/{}/messages/{}/content",
            mail_base_url(&self.dc),
            self.account_id,
            folder_id,
            message_id
        );
        let resp = self
            .http
            .get(&url)
            .header("Authorization", Self::auth_header(&token))
            .send()
            .await?;
        let status = resp.status();
        if !status.is_success() {
            let txt = resp.text().await.unwrap_or_default();
            bail!("Zoho get_message_content failed ({status}): {txt}");
        }
        let env: ApiEnvelope<ZohoMessageContent> = resp.json().await?;
        Ok(env.data.content.unwrap_or_default())
    }

    #[allow(dead_code)]
    pub async fn get_message_headers(&self, folder_id: &str, message_id: &str) -> Result<String> {
        let token = self.access_token().await?;
        let url = format!(
            "{}/api/accounts/{}/folders/{}/messages/{}/header",
            mail_base_url(&self.dc),
            self.account_id,
            folder_id,
            message_id
        );
        let resp = self
            .http
            .get(&url)
            .header("Authorization", Self::auth_header(&token))
            .send()
            .await?;
        let status = resp.status();
        if !status.is_success() {
            let txt = resp.text().await.unwrap_or_default();
            bail!("Zoho get_message_headers failed ({status}): {txt}");
        }
        let val: serde_json::Value = resp.json().await?;
        Ok(val
            .get("data")
            .and_then(|d| d.get("headerContent"))
            .and_then(|h| h.as_str())
            .unwrap_or("")
            .to_string())
    }

    pub async fn list_attachments(
        &self,
        folder_id: &str,
        message_id: &str,
    ) -> Result<Vec<ZohoAttachmentMeta>> {
        let token = self.access_token().await?;
        let url = format!(
            "{}/api/accounts/{}/folders/{}/messages/{}/attachmentinfo",
            mail_base_url(&self.dc),
            self.account_id,
            folder_id,
            message_id
        );
        let resp = self
            .http
            .get(&url)
            .header("Authorization", Self::auth_header(&token))
            .send()
            .await?;
        let status = resp.status();
        if !status.is_success() {
            return Ok(Vec::new());
        }
        let val: serde_json::Value = resp.json().await?;
        let arr = val
            .get("data")
            .and_then(|d| d.get("attachments"))
            .cloned()
            .unwrap_or(serde_json::Value::Array(vec![]));
        Ok(serde_json::from_value(arr).unwrap_or_default())
    }

    pub async fn download_attachment(
        &self,
        folder_id: &str,
        message_id: &str,
        attachment_id: &str,
    ) -> Result<Vec<u8>> {
        let token = self.access_token().await?;
        let url = format!(
            "{}/api/accounts/{}/folders/{}/messages/{}/attachments/{}",
            mail_base_url(&self.dc),
            self.account_id,
            folder_id,
            message_id,
            attachment_id
        );
        let resp = self
            .http
            .get(&url)
            .header("Authorization", Self::auth_header(&token))
            .send()
            .await?;
        let status = resp.status();
        if !status.is_success() {
            let txt = resp.text().await.unwrap_or_default();
            bail!("Zoho download_attachment failed ({status}): {txt}");
        }
        Ok(resp.bytes().await?.to_vec())
    }

    pub async fn set_seen(&self, message_id: &str, seen: bool) -> Result<()> {
        let token = self.access_token().await?;
        let url = format!(
            "{}/api/accounts/{}/updatemessage",
            mail_base_url(&self.dc),
            self.account_id
        );
        let mode = if seen {
            "markAsRead"
        } else {
            "markAsUnread"
        };
        let resp = self
            .http
            .put(&url)
            .header("Authorization", Self::auth_header(&token))
            .json(&serde_json::json!({
                "mode": mode,
                "messageId": [message_id],
            }))
            .send()
            .await?;
        let status = resp.status();
        if !status.is_success() {
            let txt = resp.text().await.unwrap_or_default();
            bail!("Zoho set_seen failed ({status}): {txt}");
        }
        Ok(())
    }

    pub async fn set_flagged(&self, message_id: &str, flagged: bool) -> Result<()> {
        let token = self.access_token().await?;
        let url = format!(
            "{}/api/accounts/{}/updatemessage",
            mail_base_url(&self.dc),
            self.account_id
        );
        let flag = if flagged { "important" } else { "flag_not_set" };
        let resp = self
            .http
            .put(&url)
            .header("Authorization", Self::auth_header(&token))
            .json(&serde_json::json!({
                "mode": "setFlag",
                "flag": flag,
                "messageId": [message_id],
            }))
            .send()
            .await?;
        let status = resp.status();
        if !status.is_success() {
            let txt = resp.text().await.unwrap_or_default();
            bail!("Zoho set_flagged failed ({status}): {txt}");
        }
        Ok(())
    }

    pub async fn move_message(&self, message_id: &str, dest_folder_id: &str) -> Result<()> {
        let token = self.access_token().await?;
        let url = format!(
            "{}/api/accounts/{}/updatemessage",
            mail_base_url(&self.dc),
            self.account_id
        );
        let resp = self
            .http
            .put(&url)
            .header("Authorization", Self::auth_header(&token))
            .json(&serde_json::json!({
                "mode": "moveMessage",
                "destfolderId": dest_folder_id,
                "messageId": [message_id],
            }))
            .send()
            .await?;
        let status = resp.status();
        if !status.is_success() {
            let txt = resp.text().await.unwrap_or_default();
            bail!("Zoho move_message failed ({status}): {txt}");
        }
        Ok(())
    }

    pub async fn delete_message(&self, folder_id: &str, message_id: &str) -> Result<()> {
        let token = self.access_token().await?;
        let url = format!(
            "{}/api/accounts/{}/folders/{}/messages/{}",
            mail_base_url(&self.dc),
            self.account_id,
            folder_id,
            message_id
        );
        let resp = self
            .http
            .delete(&url)
            .header("Authorization", Self::auth_header(&token))
            .send()
            .await?;
        let status = resp.status();
        if !status.is_success() {
            let txt = resp.text().await.unwrap_or_default();
            bail!("Zoho delete_message failed ({status}): {txt}");
        }
        Ok(())
    }

    pub async fn upload_attachment(
        &self,
        att: &OutboundAttachment,
    ) -> Result<UploadedAttachment> {
        let token = self.access_token().await?;
        let url = format!(
            "{}/api/accounts/{}/messages/attachments?fileName={}",
            mail_base_url(&self.dc),
            self.account_id,
            urlencoding::encode(&att.filename)
        );
        let resp = self
            .http
            .post(&url)
            .header("Authorization", Self::auth_header(&token))
            .header("Content-Type", "application/octet-stream")
            .body(att.bytes.clone())
            .send()
            .await?;
        let status = resp.status();
        if !status.is_success() {
            let txt = resp.text().await.unwrap_or_default();
            bail!("Zoho attachment upload rejected ({status}): {txt}");
        }
        let env: ApiEnvelope<UploadedAttachment> = resp
            .json()
            .await
            .context("failed to parse Zoho upload_attachment response")?;
        Ok(env.data)
    }

    pub async fn send_mail(&self, mail: &OutboundMail) -> Result<()> {
        let mut uploaded = Vec::with_capacity(mail.attachments.len());
        for att in &mail.attachments {
            uploaded.push(self.upload_attachment(att).await?);
        }

        let token = self.access_token().await?;
        let url = format!(
            "{}/api/accounts/{}/messages",
            mail_base_url(&self.dc),
            self.account_id
        );

        let mut payload = serde_json::json!({
            "fromAddress": mail.from_address,
            "toAddress": mail.to_address,
            "subject": mail.subject,
            "content": mail.content,
            "mailFormat": mail.mail_format,
        });
        let obj = payload.as_object_mut().unwrap();
        if let Some(cc) = &mail.cc_address {
            if !cc.is_empty() {
                obj.insert("ccAddress".into(), serde_json::json!(cc));
            }
        }
        if let Some(bcc) = &mail.bcc_address {
            if !bcc.is_empty() {
                obj.insert("bccAddress".into(), serde_json::json!(bcc));
            }
        }
        if let Some(mode) = &mail.mode {
            obj.insert("mode".into(), serde_json::json!(mode));
        }
        if !uploaded.is_empty() {
            obj.insert("attachments".into(), serde_json::to_value(&uploaded)?);
        }

        let resp = self
            .http
            .post(&url)
            .header("Authorization", Self::auth_header(&token))
            .json(&payload)
            .send()
            .await?;
        let status = resp.status();
        if !status.is_success() {
            let txt = resp.text().await.unwrap_or_default();
            bail!("Zoho send_mail failed ({status}): {txt}");
        }
        Ok(())
    }
}
