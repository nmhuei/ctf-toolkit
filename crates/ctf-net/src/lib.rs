pub mod bridge;
pub mod burp;
pub mod client;
pub mod cookies;
pub mod dns;
pub mod origin;
pub mod waf;

pub use bridge::{
    BRIDGE_PROTOCOL_VERSION, BridgeClient, BridgeDaemon, BridgeDaemonConfig, BridgeDaemonHandle,
    BridgeForwardRequest, BridgeForwardResponse, BridgeFrame, BridgeResponseHeaders,
    CREDIT_REFILL_THRESHOLD, CreditReceiverState, FLAG_FIN, FRAME_HEADER_LEN, FRAME_MAGIC,
    FrameHeader, FrameKind, FramePriority, HandshakeAckPayload, HandshakePayload,
    INITIAL_CREDIT_WINDOW, MAX_BRIDGE_RESPONSE_BYTES, MAX_FRAME_PAYLOAD, MAX_HANDSHAKE_PAYLOAD,
    PriorityMuxScheduler, decode_frame, decode_frame_bytes, decode_header, encode_frame,
    verify_bridge_token,
};
pub use burp::{
    BurpMcpClient, DEFAULT_BURP_HOST, DEFAULT_BURP_MCP_PORT, DEFAULT_BURP_PROXY_PORT,
    detect_wsl2_gateway, extract_cookies_from_history, parse_proc_net_route_gateway,
};
pub use client::{
    ClientConfig, CtfHttpClient, DEFAULT_USER_AGENT, HttpResponse, MAX_BUFFERED_RESPONSE_BYTES,
    MAX_REDIRECT_HOPS, MutationBody, MutationMethod, MutationRequest, OriginCredentialScope,
    RedirectPolicy, SafeMethod, SafeRequest, equal_jitter_delay, exp_backoff_equal_jitter,
    retry_after_with_jitter,
};
pub use cookies::{
    ImportedCookie, ParsedSessionInput, Rfc6265CookieStore, parse_cookie_or_raw_http,
    same_site_registrable_domain,
};
pub use dns::{
    DEFAULT_DNS_CACHE_ENTRIES, DEFAULT_DNS_CACHE_TTL_SECS, DnsResolveError, MAX_DNS_CACHE_ENTRIES,
    MAX_DNS_CACHE_TTL_SECS, PinningDnsResolver,
};
pub use origin::{
    IpClass, OriginKey, Scheme, SsrfPolicy, classify_ip, classify_ipv4, classify_ipv6,
    normalize_origin, validate_url_ip_literal,
};
pub use waf::{
    WafVendor, WafVerdict, classify_waf, parse_retry_after, parse_retry_after_value,
};
