//! Server configuration from environment variables (same names and defaults as the Go server).

use std::time::Duration;

#[derive(Clone, Debug)]
pub struct Config {
    /// Turns off all rate limits (development and automated tests only).
    pub disable_rate_limits: bool,
    pub listen_addr: String,
    pub mysql_dsn: String,

    pub minio_endpoint: String,
    pub minio_access_key: String,
    pub minio_secret_key: String,
    pub minio_bucket: String,
    pub minio_use_ssl: bool,
    pub minio_region: String,

    pub server_name: String,
    /// Relying party id of the passkeys used for account recovery: the domain the apps are
    /// associated with (its /.well-known files name them), not this server's address.
    pub passkey_rp_id: String,
    pub server_secret: String,
    pub registration_enabled: bool,

    pub max_devices: i64,
    pub max_group_members: i64,
    pub attachment_max_bytes: i64,
    pub attachment_ttl_days: i64,
    /// Bounds what one account may upload per 24 hours (storage abuse).
    pub attachment_daily_bytes: i64,
    /// Bounds what the avatars of one account take up in all: they do not expire like the
    /// attachments of messages (api/attachments.rs).
    pub avatar_total_bytes: i64,
    /// Largest video of an operator notice, in MiB (admin/operator.rs).
    pub notice_media_max_mb: i64,
    pub message_ttl_days: i64,
    pub vault_quota_bytes: i64,
    /// Linked devices not seen for this many days are unlinked (the most recently active
    /// device of an account is always kept); 0 disables.
    pub inactive_device_days: i64,
    /// A login to an account at its device limit takes the place of the device idle the longest,
    /// if that one was not used for this many hours (api/accounts.rs); 0 = the login is refused.
    pub login_replaces_idle_device_hours: i64,
    /// Delete accounts none of whose devices connected for the period chosen by their user
    /// (docs/API.md, "Inactive account deletion"). Off: the choices are kept, nothing is deleted.
    pub inactive_account_deletion: bool,
    /// Seconds between two runs of the maintenance jobs (jobs.rs).
    pub job_interval_seconds: i64,
    /// Leading zero bits of SHA-256 required by the registration proof-of-work; 0 disables.
    pub registration_pow_bits: i64,
    /// How long a released username stays reserved for its previous owner.
    pub username_reservation_days: i64,
    /// Username aliases an account may hold; accounts with the operator's badge have no limit.
    pub username_alias_limit: i64,

    /// "log", "twilio" or "none".
    pub sms_provider: String,
    pub twilio_account_sid: String,
    pub twilio_auth_token: String,
    pub twilio_from: String,

    /// Stories are offered to the apps (the default of the admin setting `stories_enabled`,
    /// settings.rs). Off unless turned on, here or by an admin.
    pub stories_enabled: bool,

    /// Phone numbers confirmed by a message the user sends to `phone_confirm_number` in another
    /// messenger (api/phone_confirm.rs): offered (the default of the admin setting
    /// `phone_confirm_enabled`, settings.rs). Off unless turned on, here or by an admin.
    pub phone_confirm_enabled: bool,
    /// The operator's number there (E.164), which the apps show: the default of the admin setting
    /// `phone_confirm_number`.
    pub phone_confirm_number: String,
    /// The word the provider's webhook set-up sends back (chosen by the operator).
    pub phone_confirm_verify_token: String,
    /// Signs the provider's webhook calls.
    pub phone_confirm_app_secret: String,
    /// Lets the server answer in the provider's chat, once a number is confirmed. Empty: it does
    /// not. A secret: never logged, and in no answer.
    pub phone_confirm_access_token: String,
    /// The provider's id of the operator's number, which the answer is sent from. Empty: the one
    /// its webhook calls name.
    pub phone_confirm_number_id: String,
    /// Where the provider takes messages to send, without a slash at the end.
    pub phone_confirm_api_url: String,

    /// Firebase service account JSON used for push notifications; empty disables push.
    pub fcm_credentials_file: String,
    /// A push gateway (docs/PUSH-GATEWAY.md) that sends the pushes for a server without
    /// credentials of its own, and the key its operator gave this server. Both or neither.
    pub push_gateway_url: String,
    pub push_gateway_key: String,
    /// APNs token-based auth key (.p8) for direct VoIP (PushKit) pushes of incoming calls to
    /// iOS; empty disables them (calls then go through FCM like messages).
    pub apns_key_file: String,
    /// The key's 10-character Key ID and the Apple Developer Team ID.
    pub apns_key_id: String,
    pub apns_team_id: String,
    /// apns-topic of VoIP pushes: the app's bundle id + ".voip".
    pub apns_topic: String,
    /// apns-topic of the pushes for the admin app: its bundle id (admin/push.rs). The APNs
    /// environment of those is the one each phone registered with, not `apns_sandbox`.
    pub apns_admin_topic: String,
    /// APNs development environment (apps signed for development); production otherwise.
    pub apns_sandbox: bool,

    /// turn:/turns: URLs of a coturn server using "use-auth-secret" with `turn_secret`.
    pub turn_urls: Vec<String>,
    /// TLS port of the same TURN servers (CHATAPP_TURN_TLS_PORT, usually 443; 0 = none): every
    /// host of `turn_urls` is also offered as `turns:<host>:<port>?transport=tcp`, so calls
    /// connect on networks that let only HTTPS through. See api/calls.rs `turn_url_variants`.
    pub turn_tls_port: i64,
    pub turn_secret: String,
    pub turn_credential_ttl: Duration,
    pub stun_urls: Vec<String>,
    /// https:// URL of the media server for large group calls (server-sfu/); empty: group
    /// calls stay peer to peer (mesh). Tokens for it are signed with `sfu_secret`.
    pub sfu_url: String,
    pub sfu_secret: String,
    /// Large group calls through the media server are offered (the default of the admin
    /// setting `calls_large_enabled`, settings.rs). Off unless turned on, here or by an admin.
    pub calls_large_enabled: bool,

    /// e.g. "X-Forwarded-For" or "X-Real-IP"; empty = use the peer address.
    pub trusted_proxy_header: String,
    /// Address blocks the trusted proxy header is believed from (CHATAPP_TRUSTED_PROXIES,
    /// comma-separated addresses or CIDR blocks). Empty: local addresses only (loopback,
    /// private, link-local), which is where a reverse proxy of the same host or container
    /// network connects from.
    pub trusted_proxies: Vec<crate::state::Cidr>,
    /// CSV of address ranges and countries (geoip.rs) for the per-country totals of the
    /// admin statistics; empty = no country statistics.
    pub geoip_db: String,
    /// CSV of address ranges and their network operators (geoip.rs `Asn`), for the reports
    /// of bad calls (api/calls.rs); empty = reports name no operator. One range per line:
    /// `first,last,asn,name` (`first`/`last` IPv4 or IPv6 addresses, `asn` the AS number with
    /// or without "AS", `name` the organisation, quoted when it contains commas), the layout
    /// of the free DB-IP "IP to ASN Lite" CSV (CC BY 4.0). A header line is skipped.
    pub geoip_asn_db: String,
    /// HTTP connections served at once (upgraded WebSockets not included); further
    /// connections wait in the listen backlog until one closes.
    pub max_connections: i64,
    pub log_level: String,
    /// "text" or "json".
    pub log_format: String,

    /// Ed25519 public keys allowed to call the admin API (CHATAPP_ADMIN_PUBLIC_KEYS); empty
    /// disables it (docs/ADMIN-API.md).
    /// What the keys that apps pin at first contact are derived from (`pinned_secret`), when not
    /// from `server_secret`.
    pub sealed_sender_secret: String,
    pub zkgroup_secret: String,
    pub kt_secret: String,
    pub admin_public_keys: Vec<[u8; 32]>,
    /// The addresses this server is reached at, as origins (CHATAPP_PUBLIC_ORIGIN, comma-separated,
    /// e.g. "https://chat.example.com"): an admin request signed for one server is not accepted
    /// by another (admin/auth.rs). Never taken from the request itself, whose Host header is the
    /// sender's choice. Empty: only signatures that name no server are accepted.
    pub public_origins: Vec<String>,
    /// Refuse the admin signatures that name no server (CHATAPP_ADMIN_REQUIRE_ORIGIN), once every
    /// admin app in use names it.
    pub admin_require_origin: bool,
    /// JSON file `{"last_at": ms, "size_bytes": n}` written by the backup script; shown in the
    /// admin overview.
    pub backup_status_file: String,

    /// Map tiles served through this server (tiles.rs, docs/API.md "Map tiles"): the upstream
    /// URL template with {z}, {x} and {y}; empty turns the feature off.
    pub tiles_upstream: String,
    /// Directory of the tile cache.
    pub tiles_cache_dir: String,
    /// Size cap of the tile cache in MiB; the least recently used tiles go first.
    pub tiles_cache_max_mb: i64,
    /// Highest zoom served (0..=19); clients over-zoom above it.
    pub tiles_max_zoom: i64,
    /// Attribution clients show under the map.
    pub tiles_attribution: String,
    /// User-Agent sent to the upstream (never the client's).
    pub tiles_user_agent: String,
    /// A cached tile is fresh for max(upstream lifetime, this many days).
    pub tiles_min_ttl_days: i64,
    /// Tile requests per client IP and minute (cached or not).
    pub tiles_per_ip_per_minute: i64,
    /// Upstream fetches per minute, all clients together.
    pub tiles_upstream_per_minute: i64,
    /// Origins of web clients allowed to call the client API from a browser
    /// (CHATAPP_WEB_ORIGINS, comma-separated, e.g. "https://web.dialog.pm"); empty: no CORS
    /// headers, browsers on other origins are refused (api/cors.rs).
    pub web_origins: Vec<String>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            disable_rate_limits: false,
            listen_addr: ":8080".into(),
            mysql_dsn: String::new(),
            minio_endpoint: "localhost:9000".into(),
            minio_access_key: String::new(),
            minio_secret_key: String::new(),
            minio_bucket: "chatapp-attachments".into(),
            minio_use_ssl: false,
            minio_region: String::new(),
            server_name: "Dialog".into(),
            passkey_rp_id: "dialog.pm".into(),
            server_secret: String::new(),
            registration_enabled: true,
            max_devices: 6,
            max_group_members: 256,
            attachment_max_bytes: 100 << 20,
            attachment_ttl_days: 30,
            attachment_daily_bytes: 2 << 30,
            avatar_total_bytes: 256 << 20,
            notice_media_max_mb: 200,
            message_ttl_days: 30,
            vault_quota_bytes: 1 << 30,
            inactive_device_days: 30,
            login_replaces_idle_device_hours: 24,
            inactive_account_deletion: true,
            job_interval_seconds: 600,
            registration_pow_bits: 20,
            username_reservation_days: 30,
            username_alias_limit: 3,
            sms_provider: "none".into(),
            twilio_account_sid: String::new(),
            twilio_auth_token: String::new(),
            twilio_from: String::new(),
            stories_enabled: false,
            phone_confirm_enabled: false,
            phone_confirm_number: String::new(),
            phone_confirm_verify_token: String::new(),
            phone_confirm_app_secret: String::new(),
            phone_confirm_access_token: String::new(),
            phone_confirm_number_id: String::new(),
            phone_confirm_api_url: "https://graph.facebook.com/v27.0".into(),
            fcm_credentials_file: String::new(),
            push_gateway_url: String::new(),
            push_gateway_key: String::new(),
            apns_key_file: String::new(),
            apns_key_id: String::new(),
            apns_team_id: String::new(),
            apns_topic: "pm.dialog.chat.voip".into(),
            apns_admin_topic: "pm.dialog.admin".into(),
            apns_sandbox: false,
            turn_urls: Vec::new(),
            turn_tls_port: 0,
            turn_secret: String::new(),
            turn_credential_ttl: Duration::from_secs(3600),
            sfu_url: String::new(),
            sfu_secret: String::new(),
            calls_large_enabled: false,
            stun_urls: Vec::new(),
            trusted_proxy_header: String::new(),
            trusted_proxies: Vec::new(),
            geoip_db: String::new(),
            geoip_asn_db: String::new(),
            max_connections: 10_000,
            log_level: "info".into(),
            log_format: "text".into(),
            sealed_sender_secret: String::new(),
            zkgroup_secret: String::new(),
            kt_secret: String::new(),
            admin_public_keys: Vec::new(),
            public_origins: Vec::new(),
            admin_require_origin: false,
            backup_status_file: String::new(),
            tiles_upstream: "https://tile.openstreetmap.org/{z}/{x}/{y}.png".into(),
            tiles_cache_dir: "data/tiles".into(),
            tiles_cache_max_mb: 1024,
            tiles_max_zoom: 17,
            tiles_attribution: "© OpenStreetMap contributors".into(),
            tiles_user_agent: format!("Dialog-tile-cache/{} (+https://dialog.pm)", crate::api::VERSION),
            tiles_min_ttl_days: 7,
            tiles_per_ip_per_minute: 600,
            tiles_upstream_per_minute: 300,
            web_origins: Vec::new(),
        }
    }
}

/// CHATAPP_SERVER_SECRET in .env.example.
const PLACEHOLDER_SECRET: &str = "change-me-to-a-long-random-string-of-at-least-32-chars";

impl Config {
    /// The secret one kind of pinned key is derived from: its own when set, else the server's.
    /// The apps keep these public keys from their first contact and refuse others, so on a server
    /// with users an own secret must begin as a copy of the server secret of that time. It then
    /// lets CHATAPP_SERVER_SECRET change without them.
    pub fn pinned_secret<'a>(&'a self, own: &'a str) -> &'a str {
        if own.is_empty() {
            &self.server_secret
        } else {
            own
        }
    }
}

fn split_list(v: &str) -> Vec<String> {
    v.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

impl Config {
    /// Loads the configuration using `lookup` (`std::env::var` in production).
    pub fn load(lookup: impl Fn(&str) -> Option<String>) -> Result<Config, String> {
        let mut c = Config::default();
        let mut errs: Vec<String> = Vec::new();
        let get = |name: &str| {
            lookup(name)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };

        macro_rules! string {
            ($name:expr, $field:expr) => {
                if let Some(v) = get($name) {
                    $field = v;
                }
            };
        }
        macro_rules! boolean {
            ($name:expr, $field:expr) => {
                if let Some(v) = get($name) {
                    match parse_bool(&v) {
                        Some(b) => $field = b,
                        None => errs.push(format!("{}: invalid boolean {:?}", $name, v)),
                    }
                }
            };
        }
        macro_rules! integer {
            ($name:expr, $field:expr, $min:expr, $max:expr) => {
                if let Some(v) = get($name) {
                    match v.parse::<i64>() {
                        Ok(n) if n >= $min && n <= $max => $field = n,
                        _ => errs.push(format!(
                            "{}: must be an integer in [{}, {}]",
                            $name, $min, $max
                        )),
                    }
                }
            };
        }

        string!("CHATAPP_LISTEN_ADDR", c.listen_addr);
        string!("CHATAPP_MYSQL_DSN", c.mysql_dsn);
        string!("CHATAPP_MINIO_ENDPOINT", c.minio_endpoint);
        string!("CHATAPP_MINIO_ACCESS_KEY", c.minio_access_key);
        string!("CHATAPP_MINIO_SECRET_KEY", c.minio_secret_key);
        string!("CHATAPP_MINIO_BUCKET", c.minio_bucket);
        boolean!("CHATAPP_MINIO_USE_SSL", c.minio_use_ssl);
        string!("CHATAPP_MINIO_REGION", c.minio_region);
        string!("CHATAPP_SERVER_NAME", c.server_name);
        string!("CHATAPP_PASSKEY_RP_ID", c.passkey_rp_id);
        if let Some(v) = lookup("CHATAPP_SERVER_SECRET") {
            c.server_secret = v;
        }
        boolean!("CHATAPP_REGISTRATION_ENABLED", c.registration_enabled);
        boolean!("CHATAPP_DISABLE_RATE_LIMITS", c.disable_rate_limits);
        integer!("CHATAPP_MAX_DEVICES", c.max_devices, 1, 127);
        integer!("CHATAPP_MAX_GROUP_MEMBERS", c.max_group_members, 2, 100_000);
        integer!(
            "CHATAPP_ATTACHMENT_MAX_BYTES",
            c.attachment_max_bytes,
            1,
            5i64 << 40
        );
        integer!(
            "CHATAPP_ATTACHMENT_TTL_DAYS",
            c.attachment_ttl_days,
            1,
            36_500
        );
        integer!(
            "CHATAPP_ATTACHMENT_DAILY_BYTES",
            c.attachment_daily_bytes,
            1 << 20,
            1i64 << 50
        );
        integer!(
            "CHATAPP_AVATAR_TOTAL_BYTES",
            c.avatar_total_bytes,
            crate::api::attachments::MAX_AVATAR_BYTES,
            1i64 << 50
        );
        // The apps refuse more than 1 GiB whatever is signed (chat-core engine/operator.rs).
        integer!("CHATAPP_NOTICE_MEDIA_MAX_MB", c.notice_media_max_mb, 1, 1024);
        integer!("CHATAPP_MESSAGE_TTL_DAYS", c.message_ttl_days, 1, 36_500);
        integer!(
            "CHATAPP_VAULT_QUOTA_BYTES",
            c.vault_quota_bytes,
            0,
            1i64 << 50
        );
        integer!(
            "CHATAPP_INACTIVE_DEVICE_DAYS",
            c.inactive_device_days,
            0,
            36_500
        );
        integer!(
            "CHATAPP_LOGIN_REPLACES_IDLE_DEVICE_HOURS",
            c.login_replaces_idle_device_hours,
            0,
            8760
        );
        boolean!("CHATAPP_INACTIVE_ACCOUNT_DELETION", c.inactive_account_deletion);
        integer!("CHATAPP_JOB_INTERVAL_SECONDS", c.job_interval_seconds, 1, 86_400);
        integer!(
            "CHATAPP_REGISTRATION_POW_BITS",
            c.registration_pow_bits,
            0,
            32
        );
        integer!(
            "CHATAPP_USERNAME_RESERVATION_DAYS",
            c.username_reservation_days,
            0,
            3650
        );
        integer!("CHATAPP_USERNAME_ALIAS_LIMIT", c.username_alias_limit, 0, 1000);
        string!("CHATAPP_SMS_PROVIDER", c.sms_provider);
        string!("CHATAPP_TWILIO_ACCOUNT_SID", c.twilio_account_sid);
        string!("CHATAPP_TWILIO_AUTH_TOKEN", c.twilio_auth_token);
        string!("CHATAPP_TWILIO_FROM", c.twilio_from);
        boolean!("CHATAPP_STORIES_ENABLED", c.stories_enabled);
        boolean!("CHATAPP_PHONE_CONFIRM_ENABLED", c.phone_confirm_enabled);
        string!("CHATAPP_PHONE_CONFIRM_NUMBER", c.phone_confirm_number);
        string!("CHATAPP_PHONE_CONFIRM_VERIFY_TOKEN", c.phone_confirm_verify_token);
        string!("CHATAPP_PHONE_CONFIRM_APP_SECRET", c.phone_confirm_app_secret);
        string!("CHATAPP_PHONE_CONFIRM_ACCESS_TOKEN", c.phone_confirm_access_token);
        string!("CHATAPP_PHONE_CONFIRM_NUMBER_ID", c.phone_confirm_number_id);
        string!("CHATAPP_PHONE_CONFIRM_API_URL", c.phone_confirm_api_url);
        string!("CHATAPP_FCM_CREDENTIALS_FILE", c.fcm_credentials_file);
        string!("CHATAPP_PUSH_GATEWAY_URL", c.push_gateway_url);
        string!("CHATAPP_PUSH_GATEWAY_KEY", c.push_gateway_key);
        string!("CHATAPP_APNS_KEY_FILE", c.apns_key_file);
        string!("CHATAPP_APNS_KEY_ID", c.apns_key_id);
        string!("CHATAPP_APNS_TEAM_ID", c.apns_team_id);
        string!("CHATAPP_APNS_TOPIC", c.apns_topic);
        string!("CHATAPP_APNS_ADMIN_TOPIC", c.apns_admin_topic);
        boolean!("CHATAPP_APNS_SANDBOX", c.apns_sandbox);
        string!("CHATAPP_TRUSTED_PROXY_HEADER", c.trusted_proxy_header);
        if let Some(v) = get("CHATAPP_TRUSTED_PROXIES") {
            for part in v.split(',').map(str::trim).filter(|p| !p.is_empty()) {
                match crate::state::Cidr::parse(part) {
                    Some(c2) => c.trusted_proxies.push(c2),
                    None => errs.push(format!("CHATAPP_TRUSTED_PROXIES: {part:?} is not an address or a CIDR block")),
                }
            }
        }
        string!("CHATAPP_GEOIP_DB", c.geoip_db);
        string!("CHATAPP_GEOIP_ASN_DB", c.geoip_asn_db);
        integer!("CHATAPP_MAX_CONNECTIONS", c.max_connections, 16, 1_000_000);
        if let Some(v) = lookup("CHATAPP_TURN_URLS") {
            c.turn_urls = split_list(&v);
        }
        if let Some(v) = lookup("CHATAPP_STUN_URLS") {
            c.stun_urls = split_list(&v);
        }
        integer!("CHATAPP_TURN_TLS_PORT", c.turn_tls_port, 0, 65_535);
        string!("CHATAPP_TURN_SECRET", c.turn_secret);
        let mut ttl = c.turn_credential_ttl.as_secs() as i64;
        integer!("CHATAPP_TURN_TTL_SECONDS", ttl, 60, 7 * 86_400);
        c.turn_credential_ttl = Duration::from_secs(ttl as u64);
        string!("CHATAPP_SFU_URL", c.sfu_url);
        string!("CHATAPP_SFU_SECRET", c.sfu_secret);
        boolean!("CHATAPP_CALLS_LARGE_ENABLED", c.calls_large_enabled);
        string!("CHATAPP_LOG_FORMAT", c.log_format);
        if let Some(v) = get("CHATAPP_ADMIN_PUBLIC_KEYS") {
            match crate::admin::auth::parse_keys(&v) {
                Ok(k) => c.admin_public_keys = k,
                Err(e) => errs.push(format!("CHATAPP_ADMIN_PUBLIC_KEYS: {e}")),
            }
        }
        if let Some(v) = get("CHATAPP_PUBLIC_ORIGIN") {
            for o in split_list(&v) {
                match crate::api::cors::parse_origin(&o) {
                    Some(o) => c.public_origins.push(o),
                    None => errs.push(format!("CHATAPP_PUBLIC_ORIGIN: {o:?} is not an origin (scheme://host[:port])")),
                }
            }
        }
        boolean!("CHATAPP_ADMIN_REQUIRE_ORIGIN", c.admin_require_origin);
        if c.admin_require_origin && c.public_origins.is_empty() {
            errs.push("CHATAPP_ADMIN_REQUIRE_ORIGIN needs CHATAPP_PUBLIC_ORIGIN".into());
        }
        string!("CHATAPP_BACKUP_STATUS_FILE", c.backup_status_file);
        // Set and empty: map tiles off (unset keeps the default upstream).
        if let Some(v) = lookup("CHATAPP_TILES_UPSTREAM") {
            c.tiles_upstream = v.trim().to_string();
        }
        if !c.tiles_upstream.is_empty() {
            if let Err(e) = crate::tiles::check_upstream(&c.tiles_upstream) {
                errs.push(format!("CHATAPP_TILES_UPSTREAM: {e}"));
            }
        }
        string!("CHATAPP_TILES_CACHE_DIR", c.tiles_cache_dir);
        integer!("CHATAPP_TILES_CACHE_MAX_MB", c.tiles_cache_max_mb, 1, 1 << 30);
        if let Some(v) = get("CHATAPP_TILES_MAX_ZOOM") {
            match v.parse::<i64>() {
                Ok(n) => c.tiles_max_zoom = n.clamp(0, 19),
                Err(_) => errs.push("CHATAPP_TILES_MAX_ZOOM: must be an integer (0 to 19)".into()),
            }
        }
        string!("CHATAPP_TILES_ATTRIBUTION", c.tiles_attribution);
        string!("CHATAPP_TILES_USER_AGENT", c.tiles_user_agent);
        if reqwest::header::HeaderValue::from_str(&c.tiles_user_agent).is_err() {
            errs.push("CHATAPP_TILES_USER_AGENT: not a valid header value".into());
        }
        integer!("CHATAPP_TILES_MIN_TTL_DAYS", c.tiles_min_ttl_days, 1, 365);
        integer!("CHATAPP_TILES_PER_IP_PER_MINUTE", c.tiles_per_ip_per_minute, 0, 1_000_000);
        integer!("CHATAPP_TILES_UPSTREAM_PER_MINUTE", c.tiles_upstream_per_minute, 1, 100_000);
        if let Some(v) = get("CHATAPP_WEB_ORIGINS") {
            for o in split_list(&v) {
                match crate::api::cors::parse_origin(&o) {
                    Some(o) => c.web_origins.push(o),
                    None => errs.push(format!("CHATAPP_WEB_ORIGINS: {o:?} is not an origin (scheme://host[:port])")),
                }
            }
        }
        if let Some(v) = get("CHATAPP_LOG_LEVEL") {
            match parse_slog_level(&v) {
                Some(l) => c.log_level = l.into(),
                None => errs.push(format!("CHATAPP_LOG_LEVEL: invalid level {v:?}")),
            }
        }

        if c.mysql_dsn.is_empty() {
            errs.push("CHATAPP_MYSQL_DSN is required".into());
        }
        if c.server_secret.len() < 32 {
            errs.push(
                "CHATAPP_SERVER_SECRET is required and must be at least 32 characters".into(),
            );
        }
        if c.server_secret.trim() == PLACEHOLDER_SECRET {
            errs.push("CHATAPP_SERVER_SECRET is still the example value of .env.example, which everyone knows: generate one with `openssl rand -base64 48`".into());
        }
        for (name, field) in [
            ("CHATAPP_SEALED_SENDER_SECRET", &mut c.sealed_sender_secret),
            ("CHATAPP_ZKGROUP_SECRET", &mut c.zkgroup_secret),
            ("CHATAPP_KT_SECRET", &mut c.kt_secret),
        ] {
            // As given, like CHATAPP_SERVER_SECRET: the same text must give the same keys.
            match lookup(name) {
                None => {}
                Some(v) if v.trim().is_empty() => {}
                Some(v) if v.len() < 32 || v.trim() == PLACEHOLDER_SECRET => {
                    errs.push(format!("{name} must be at least 32 characters, and not the example value"));
                }
                Some(v) => *field = v,
            }
        }
        if c.minio_access_key.is_empty() || c.minio_secret_key.is_empty() {
            errs.push("CHATAPP_MINIO_ACCESS_KEY and CHATAPP_MINIO_SECRET_KEY are required".into());
        }
        c.sms_provider = c.sms_provider.to_ascii_lowercase();
        match c.sms_provider.as_str() {
            "log" | "none" => {}
            "twilio" => {
                if c.twilio_account_sid.is_empty()
                    || c.twilio_auth_token.is_empty()
                    || c.twilio_from.is_empty()
                {
                    errs.push("twilio SMS provider requires CHATAPP_TWILIO_ACCOUNT_SID, CHATAPP_TWILIO_AUTH_TOKEN and CHATAPP_TWILIO_FROM".into());
                }
            }
            other => errs.push(format!(
                "CHATAPP_SMS_PROVIDER: unknown provider {other:?} (log, twilio, none)"
            )),
        }
        if !c.phone_confirm_number.is_empty() && !crate::validate::valid_phone(&c.phone_confirm_number) {
            errs.push("CHATAPP_PHONE_CONFIRM_NUMBER: must be in E.164 format (+15550000000)".into());
        }
        if !c.phone_confirm_access_token.bytes().all(|b| b.is_ascii_graphic()) {
            errs.push("CHATAPP_PHONE_CONFIRM_ACCESS_TOKEN: not a token".into());
        }
        if !c.phone_confirm_number_id.bytes().all(|b| b.is_ascii_digit()) {
            errs.push("CHATAPP_PHONE_CONFIRM_NUMBER_ID: must be the provider's id of the number (digits), not the number".into());
        }
        // The access token goes there: https, or this machine (tests).
        if !valid_sfu_url(&c.phone_confirm_api_url) {
            errs.push("CHATAPP_PHONE_CONFIRM_API_URL: must be an https:// URL".into());
        }
        c.phone_confirm_api_url.truncate(c.phone_confirm_api_url.trim_end_matches('/').len());
        // The number is not required here: an admin can set it at runtime.
        if c.phone_confirm_enabled && !c.phone_confirm_secrets() {
            errs.push("CHATAPP_PHONE_CONFIRM_ENABLED requires CHATAPP_PHONE_CONFIRM_VERIFY_TOKEN and CHATAPP_PHONE_CONFIRM_APP_SECRET".into());
        }
        for u in &c.turn_urls {
            if !u.starts_with("turn:") && !u.starts_with("turns:") {
                errs.push(format!(
                    "CHATAPP_TURN_URLS: {u:?} is not a turn: or turns: URL"
                ));
            }
        }
        for u in &c.stun_urls {
            if !u.starts_with("stun:") && !u.starts_with("stuns:") {
                errs.push(format!("CHATAPP_STUN_URLS: {u:?} is not a stun: URL"));
            }
        }
        if !c.sfu_url.is_empty() {
            if !valid_sfu_url(&c.sfu_url) {
                errs.push(format!("CHATAPP_SFU_URL: {:?} must be an https:// URL", c.sfu_url));
            }
            if c.sfu_secret.len() < 32 {
                errs.push("CHATAPP_SFU_SECRET (at least 32 characters) is required with CHATAPP_SFU_URL".into());
            }
        }
        if !c.turn_urls.is_empty() && c.turn_secret.len() < 16 {
            errs.push(
                "CHATAPP_TURN_SECRET (at least 16 characters) is required with CHATAPP_TURN_URLS"
                    .into(),
            );
        }
        if c.push_gateway_url.is_empty() != c.push_gateway_key.is_empty() {
            errs.push("CHATAPP_PUSH_GATEWAY_URL and CHATAPP_PUSH_GATEWAY_KEY go together".into());
        } else if !c.push_gateway_url.is_empty() {
            if !c.fcm_credentials_file.is_empty() {
                errs.push("CHATAPP_PUSH_GATEWAY_URL: a server with CHATAPP_FCM_CREDENTIALS_FILE sends its pushes itself; set one of the two".into());
            }
            match crate::push::gateway::check_url(&c.push_gateway_url) {
                Ok(url) => c.push_gateway_url = url,
                Err(e) => errs.push(format!("CHATAPP_PUSH_GATEWAY_URL: {e}")),
            }
            if !crate::push::gateway::valid_key(&c.push_gateway_key) {
                errs.push("CHATAPP_PUSH_GATEWAY_KEY: empty or malformed".into());
            }
        }
        if !c.apns_key_file.is_empty() {
            let id_ok = |v: &str| v.len() == 10 && v.bytes().all(|b| b.is_ascii_alphanumeric());
            if !id_ok(&c.apns_key_id) || !id_ok(&c.apns_team_id) {
                errs.push("CHATAPP_APNS_KEY_FILE requires CHATAPP_APNS_KEY_ID and CHATAPP_APNS_TEAM_ID (10 characters each)".into());
            }
            if !c.apns_topic.ends_with(".voip") || c.apns_topic.len() <= 5 {
                errs.push(format!(
                    "CHATAPP_APNS_TOPIC: {:?} must be the bundle id followed by \".voip\"",
                    c.apns_topic
                ));
            }
            let topic = &c.apns_admin_topic;
            let bundle_id = !topic.is_empty() && topic.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
            if !bundle_id || topic.ends_with(".voip") {
                errs.push(format!("CHATAPP_APNS_ADMIN_TOPIC: {topic:?} must be the bundle id of the admin app"));
            }
        }
        if c.log_format != "text" && c.log_format != "json" {
            errs.push("CHATAPP_LOG_FORMAT: must be text or json".into());
        }
        if errs.is_empty() {
            Ok(c)
        } else {
            Err(errs.join("\n"))
        }
    }

    /// Whether the provider's two secrets are set. The number is a runtime setting
    /// (`Settings::phone_confirm_configured`).
    pub fn phone_confirm_secrets(&self) -> bool {
        !self.phone_confirm_verify_token.is_empty() && !self.phone_confirm_app_secret.is_empty()
    }

    pub fn from_env() -> Result<Config, String> {
        Config::load(|k| std::env::var(k).ok())
    }
}

/// Parses a level like Go's slog.Level.UnmarshalText ("debug", "INFO+2", "warn-4", ...) and
/// maps it to the nearest tracing level.
fn parse_slog_level(v: &str) -> Option<&'static str> {
    let lower = v.to_ascii_lowercase();
    let (name, offset) = match lower.find(['+', '-']) {
        Some(i) => (&lower[..i], lower[i..].parse::<i64>().ok()?),
        None => (lower.as_str(), 0),
    };
    let base = match name {
        "debug" => -4,
        "info" => 0,
        "warn" => 4,
        "error" => 8,
        _ => return None,
    };
    Some(match base + offset {
        l if l < 0 => "debug",
        l if l < 4 => "info",
        l if l < 8 => "warn",
        _ => "error",
    })
}

/// Parses booleans like Go's strconv.ParseBool.
fn parse_bool(v: &str) -> Option<bool> {
    match v {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Some(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Some(false),
        _ => None,
    }
}

/// The media server's address as the apps get it: https, or plain http on this machine only
/// (development). The host is compared as a host: `http://localhost.example.com` is not
/// this machine.
fn valid_sfu_url(u: &str) -> bool {
    let Ok(url) = url::Url::parse(u) else { return false };
    if !url.username().is_empty() || url.password().is_some() || url.query().is_some() || url.fragment().is_some() {
        return false;
    }
    match (url.scheme(), url.host()) {
        ("https", Some(_)) => true,
        ("http", Some(url::Host::Domain(d))) => d == "localhost",
        ("http", Some(url::Host::Ipv4(ip))) => ip.is_loopback(),
        ("http", Some(url::Host::Ipv6(ip))) => ip.is_loopback(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let m: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |k| m.get(k).cloned()
    }

    #[test]
    fn phone_confirmation_needs_its_settings() {
        let base = [
            ("CHATAPP_MYSQL_DSN", "u:p@tcp(h:3306)/db"),
            ("CHATAPP_SERVER_SECRET", "0123456789abcdef0123456789abcdef"),
            ("CHATAPP_MINIO_ACCESS_KEY", "a"),
            ("CHATAPP_MINIO_SECRET_KEY", "b"),
        ];
        let with = |more: &[(&str, &str)]| Config::load(env(&[&base[..], more].concat()));
        let c = with(&[]).unwrap();
        assert!(!c.phone_confirm_enabled && !c.phone_confirm_secrets(), "off by default");
        assert!(!c.stories_enabled && with(&[("CHATAPP_STORIES_ENABLED", "true")]).unwrap().stories_enabled, "off by default too");
        let on = ("CHATAPP_PHONE_CONFIRM_ENABLED", "true");
        assert!(with(&[on]).unwrap_err().contains("CHATAPP_PHONE_CONFIRM_APP_SECRET"));
        let rest = [("CHATAPP_PHONE_CONFIRM_VERIFY_TOKEN", "t"), ("CHATAPP_PHONE_CONFIRM_APP_SECRET", "s")];
        assert!(with(&[on, rest[0]]).is_err() && with(&[on, rest[1]]).is_err());
        assert!(with(&[&[on], &rest[..]].concat()).unwrap().phone_confirm_secrets(), "the number can come from an admin");
        assert_eq!(with(&[&[on, ("CHATAPP_PHONE_CONFIRM_NUMBER", "+15550000000")], &rest[..]].concat()).unwrap().phone_confirm_number, "+15550000000");
        assert!(with(&[&[("CHATAPP_PHONE_CONFIRM_NUMBER", "0755")], &rest[..]].concat()).is_err());

        // The reply: off without a token, and the token goes over https only.
        assert_eq!((c.phone_confirm_access_token.as_str(), c.phone_confirm_api_url.as_str()), ("", "https://graph.facebook.com/v27.0"));
        let reply = |name: &'static str, v: &'static str| with(&[(name, v)]);
        assert_eq!(reply("CHATAPP_PHONE_CONFIRM_API_URL", "http://127.0.0.1:9/v1/").unwrap().phone_confirm_api_url, "http://127.0.0.1:9/v1");
        assert!(reply("CHATAPP_PHONE_CONFIRM_API_URL", "http://example.org").is_err());
        assert!(reply("CHATAPP_PHONE_CONFIRM_NUMBER_ID", "1234567890").is_ok());
        assert!(reply("CHATAPP_PHONE_CONFIRM_NUMBER_ID", "1/x").is_err());
        let e = reply("CHATAPP_PHONE_CONFIRM_ACCESS_TOKEN", "tok-3f9a x").unwrap_err();
        assert!(e.contains("ACCESS_TOKEN") && !e.contains("tok-3f9a"), "{e}");
    }

    #[test]
    fn required_and_defaults() {
        assert!(Config::load(env(&[])).is_err());
        let c = Config::load(env(&[
            ("CHATAPP_MYSQL_DSN", "u:p@tcp(h:3306)/db"),
            ("CHATAPP_SERVER_SECRET", "0123456789abcdef0123456789abcdef"),
            ("CHATAPP_MINIO_ACCESS_KEY", "a"),
            ("CHATAPP_MINIO_SECRET_KEY", "b"),
            ("CHATAPP_MAX_DEVICES", "3"),
        ]))
        .unwrap();
        assert_eq!(c.max_devices, 3);
        assert_eq!(c.max_group_members, 256);
        assert_eq!(c.inactive_device_days, 30);
        assert_eq!(c.login_replaces_idle_device_hours, 24);
        assert_eq!(c.registration_pow_bits, 20);
        assert!(Config::load(env(&[("CHATAPP_MAX_DEVICES", "500")])).is_err());
        assert_eq!(c.tiles_upstream, "https://tile.openstreetmap.org/{z}/{x}/{y}.png");
        assert_eq!(c.tiles_max_zoom, 17);
        assert_eq!(c.tiles_cache_max_mb, 1024);
        assert_eq!(parse_slog_level("INFO+4"), Some("warn"));
        assert_eq!(parse_slog_level("debug"), Some("debug"));
        assert_eq!(parse_slog_level("error-1"), Some("warn"));
        assert_eq!(parse_slog_level("loud"), None);
    }

    #[test]
    fn tile_settings() {
        let base = [
            ("CHATAPP_MYSQL_DSN", "u:p@tcp(h:3306)/db"),
            ("CHATAPP_SERVER_SECRET", "0123456789abcdef0123456789abcdef"),
            ("CHATAPP_MINIO_ACCESS_KEY", "a"),
            ("CHATAPP_MINIO_SECRET_KEY", "b"),
        ];
        let with = |extra: &[(&'static str, &'static str)]| {
            let mut v = base.to_vec();
            v.extend_from_slice(extra);
            Config::load(env(&v))
        };
        // Set and empty: off.
        assert_eq!(with(&[("CHATAPP_TILES_UPSTREAM", "")]).unwrap().tiles_upstream, "");
        assert_eq!(with(&[("CHATAPP_TILES_UPSTREAM", "  ")]).unwrap().tiles_upstream, "");
        // Clamped zoom.
        assert_eq!(with(&[("CHATAPP_TILES_MAX_ZOOM", "25")]).unwrap().tiles_max_zoom, 19);
        assert_eq!(with(&[("CHATAPP_TILES_MAX_ZOOM", "-3")]).unwrap().tiles_max_zoom, 0);
        assert!(with(&[("CHATAPP_TILES_MAX_ZOOM", "x")]).is_err());
        assert!(with(&[("CHATAPP_TILES_UPSTREAM", "https://tiles.example.org/{z}/{x}/{y}.png")]).is_ok());
        assert!(with(&[("CHATAPP_TILES_UPSTREAM", "http://127.0.0.1:8081/{z}/{x}/{y}.png")]).is_ok());
        assert!(with(&[("CHATAPP_TILES_UPSTREAM", "http://tiles.example.org/{z}/{x}/{y}.png")]).is_err());
        assert!(with(&[("CHATAPP_TILES_UPSTREAM", "https://tiles.example.org/{z}/{x}.png")]).is_err());
        assert!(with(&[("CHATAPP_TILES_UPSTREAM", "https://{s}.tiles.example.org/{z}/{x}/{y}.png")]).is_err());
        assert!(with(&[("CHATAPP_TILES_UPSTREAM", "ftp://tiles.example.org/{z}/{x}/{y}.png")]).is_err());
        assert!(with(&[("CHATAPP_TILES_USER_AGENT", "bad\nagent")]).is_err());
    }

    #[test]
    fn push_gateway_settings() {
        let base = [
            ("CHATAPP_MYSQL_DSN", "u:p@tcp(h:3306)/db"),
            ("CHATAPP_SERVER_SECRET", "0123456789abcdef0123456789abcdef"),
            ("CHATAPP_MINIO_ACCESS_KEY", "a"),
            ("CHATAPP_MINIO_SECRET_KEY", "b"),
        ];
        let with = |extra: &[(&str, &str)]| {
            let mut all = base.to_vec();
            all.extend_from_slice(extra);
            Config::load(env(&all))
        };
        let c = with(&[]).unwrap();
        assert!(c.push_gateway_url.is_empty() && c.push_gateway_key.is_empty());
        let c = with(&[
            ("CHATAPP_PUSH_GATEWAY_URL", "https://push.example.org/"),
            ("CHATAPP_PUSH_GATEWAY_KEY", "dpg_abc"),
        ])
        .unwrap();
        assert_eq!(c.push_gateway_url, "https://push.example.org");
        // One without the other, a key sent in clear text, and two ways to push at once.
        assert!(with(&[("CHATAPP_PUSH_GATEWAY_URL", "https://push.example.org")]).is_err());
        assert!(with(&[("CHATAPP_PUSH_GATEWAY_KEY", "dpg_abc")]).is_err());
        assert!(with(&[
            ("CHATAPP_PUSH_GATEWAY_URL", "http://push.example.org"),
            ("CHATAPP_PUSH_GATEWAY_KEY", "dpg_abc"),
        ])
        .is_err());
        assert!(with(&[
            ("CHATAPP_PUSH_GATEWAY_URL", "https://push.example.org"),
            ("CHATAPP_PUSH_GATEWAY_KEY", "two words"),
        ])
        .is_err());
        assert!(with(&[
            ("CHATAPP_PUSH_GATEWAY_URL", "https://push.example.org"),
            ("CHATAPP_PUSH_GATEWAY_KEY", "dpg_abc"),
            ("CHATAPP_FCM_CREDENTIALS_FILE", "/f.json"),
        ])
        .is_err());
    }

    #[test]
    fn apns_voip_settings() {
        let base = [
            ("CHATAPP_MYSQL_DSN", "u:p@tcp(h:3306)/db"),
            ("CHATAPP_SERVER_SECRET", "0123456789abcdef0123456789abcdef"),
            ("CHATAPP_MINIO_ACCESS_KEY", "a"),
            ("CHATAPP_MINIO_SECRET_KEY", "b"),
        ];
        let c = Config::load(env(&base)).unwrap();
        assert!(c.apns_key_file.is_empty());
        assert_eq!(c.apns_topic, "pm.dialog.chat.voip");
        assert_eq!(c.apns_admin_topic, "pm.dialog.admin");
        assert!(!c.apns_sandbox);
        let with = |extra: &[(&'static str, &'static str)]| {
            let mut v = base.to_vec();
            v.extend_from_slice(extra);
            Config::load(env(&v))
        };
        // A key file needs its Key ID and Team ID.
        assert!(with(&[("CHATAPP_APNS_KEY_FILE", "/k.p8")]).is_err());
        assert!(with(&[
            ("CHATAPP_APNS_KEY_FILE", "/k.p8"),
            ("CHATAPP_APNS_KEY_ID", "ABC123DEFG"),
            ("CHATAPP_APNS_TEAM_ID", "short"),
        ])
        .is_err());
        assert!(with(&[
            ("CHATAPP_APNS_KEY_FILE", "/k.p8"),
            ("CHATAPP_APNS_KEY_ID", "ABC123DEFG"),
            ("CHATAPP_APNS_TEAM_ID", "ABCDE12345"),
            ("CHATAPP_APNS_TOPIC", "pm.dialog.chat"),
        ])
        .is_err());
        let c = with(&[
            ("CHATAPP_APNS_KEY_FILE", "/k.p8"),
            ("CHATAPP_APNS_KEY_ID", "ABC123DEFG"),
            ("CHATAPP_APNS_TEAM_ID", "ABCDE12345"),
            ("CHATAPP_APNS_SANDBOX", "true"),
        ])
        .unwrap();
        assert!(c.apns_sandbox);
        for (topic, good) in [("org.example.admin", true), ("pm.dialog.admin.voip", false), ("two words", false)] {
            let c = with(&[
                ("CHATAPP_APNS_KEY_FILE", "/k.p8"),
                ("CHATAPP_APNS_KEY_ID", "ABC123DEFG"),
                ("CHATAPP_APNS_TEAM_ID", "ABCDE12345"),
                ("CHATAPP_APNS_ADMIN_TOPIC", topic),
            ]);
            assert_eq!(c.is_ok(), good, "{topic}");
        }
    }

    #[test]
    fn sfu_url_is_https_or_this_machine() {
        for ok in ["https://sfu.chat.example.com", "https://sfu.example.com:8443", "http://localhost:8091", "http://localhost", "http://127.0.0.1:8091", "http://[::1]:8091"] {
            assert!(valid_sfu_url(ok), "{ok}");
        }
        for bad in [
            "http://sfu.example.com",
            "http://localhost.example.com",
            "http://localhost.example.com:8091",
            "http://127.0.0.1.example.com",
            "http://localhost@example.com",
            "http://example.com/http://localhost",
            "https://user:pass@sfu.example.com",
            "https://sfu.example.com/?x=1",
            "ws://localhost:8091",
            "localhost:8091",
            "https://",
            "",
        ] {
            assert!(!valid_sfu_url(bad), "{bad}");
        }
        let base = [
            ("CHATAPP_MYSQL_DSN", "u:p@tcp(h:3306)/db"),
            ("CHATAPP_SERVER_SECRET", "0123456789abcdef0123456789abcdef"),
            ("CHATAPP_MINIO_ACCESS_KEY", "a"),
            ("CHATAPP_MINIO_SECRET_KEY", "b"),
        ];
        let with = |extra: &[(&'static str, &'static str)]| Config::load(env(&[&base[..], extra].concat()));
        assert!(with(&[]).is_ok());
        assert!(with(&[("CHATAPP_SFU_URL", "https://sfu.example.com"), ("CHATAPP_SFU_SECRET", "0123456789abcdef0123456789abcdef")]).is_ok());
        assert!(with(&[("CHATAPP_SFU_URL", "http://localhost.example.com"), ("CHATAPP_SFU_SECRET", "0123456789abcdef0123456789abcdef")]).is_err());
        assert!(with(&[("CHATAPP_SFU_URL", "https://sfu.example.com"), ("CHATAPP_SFU_SECRET", "short")]).is_err());
    }

    #[test]
    fn server_secrets() {
        let with = |extra: &[(&str, &str)]| {
            let mut env: Vec<(&str, &str)> = vec![
                ("CHATAPP_MYSQL_DSN", "a"),
                ("CHATAPP_SERVER_SECRET", "0123456789abcdef0123456789abcdef"),
                ("CHATAPP_MINIO_ACCESS_KEY", "a"),
                ("CHATAPP_MINIO_SECRET_KEY", "b"),
            ];
            env.retain(|(k, _)| !extra.iter().any(|(e, _)| e == k));
            env.extend(extra);
            Config::load(|k| env.iter().find(|(n, _)| *n == k).map(|(_, v)| v.to_string()))
        };
        assert!(with(&[("CHATAPP_SERVER_SECRET", PLACEHOLDER_SECRET)]).unwrap_err().contains("example value"));
        // Without secrets of their own, the pinned keys come from the server secret as always.
        let c = with(&[("CHATAPP_KT_SECRET", "")]).unwrap();
        for own in [&c.sealed_sender_secret, &c.zkgroup_secret, &c.kt_secret] {
            assert_eq!(c.pinned_secret(own), c.server_secret);
        }
        let own = "fedcba9876543210fedcba9876543210";
        let c = with(&[("CHATAPP_KT_SECRET", own)]).unwrap();
        assert_eq!(c.pinned_secret(&c.kt_secret), own);
        assert_eq!(c.pinned_secret(&c.zkgroup_secret), c.server_secret);
        assert!(with(&[("CHATAPP_ZKGROUP_SECRET", "short")]).is_err());

        let c = with(&[("CHATAPP_PUBLIC_ORIGIN", "https://Chat.example.com/, https://old.example.com:443")]).unwrap();
        assert_eq!(c.public_origins, ["https://chat.example.com", "https://old.example.com"]);
        assert!(with(&[("CHATAPP_PUBLIC_ORIGIN", "chat.example.com")]).is_err());
        assert!(with(&[("CHATAPP_ADMIN_REQUIRE_ORIGIN", "true")]).is_err(), "needs the origin");
    }
}
