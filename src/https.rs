//! Shared async HTTP/1.1 & TLS client primitives (`chain` + URL `ota`).

use alloc::vec::Vec;
use core::fmt::Write;
use embassy_net::Stack;
use embassy_net::tcp::TcpSocket;
use embassy_time::Duration;
use embedded_io_async::{ErrorType, Read as AsyncRead, Write as AsyncWrite};
use embedded_tls::{
    Aes128GcmSha256, CertificateEntryRef, CertificateRef, CertificateVerifyRef, CryptoProvider,
    TlsCipherSuite, TlsConfig, TlsConnection, TlsContext, TlsError, TlsVerifier,
};
use esp_hal::rng::Rng;
use heapless::String;
use rand_core::{CryptoRng, RngCore};

pub struct HalRng(pub Rng);

impl RngCore for HalRng {
    fn next_u32(&mut self) -> u32 {
        self.0.random()
    }
    fn next_u64(&mut self) -> u64 {
        ((self.0.random() as u64) << 32) | (self.0.random() as u64)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for chunk in dest.chunks_mut(4) {
            let r = self.0.random().to_le_bytes();
            chunk.copy_from_slice(&r[..chunk.len()]);
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for HalRng {}

pub fn try_alloc_vec<T: Copy>(len: usize, fill: T) -> Option<Vec<T>> {
    let mut v = Vec::new();
    if v.try_reserve_exact(len).is_err() {
        return None;
    }
    v.resize(len, fill);
    Some(v)
}

pub fn alloc_tls_bufs() -> Option<(Vec<u8>, Vec<u8>)> {
    let rx = try_alloc_vec(crate::TLS_RX_BUF_LEN, 0u8)?;
    let tx = try_alloc_vec(crate::TLS_TX_BUF_LEN, 0u8)?;
    Some((rx, tx))
}

pub struct ParsedHttpUrl<'a> {
    pub is_tls: bool,
    pub default_port: u16,
    pub host_port: &'a str,
    pub host: &'a str,
    pub port: u16,
    pub path: &'a str,
    pub prepend_slash: bool,
}

impl<'a> ParsedHttpUrl<'a> {
    /// Formatted `Host:` header value (includes `:port` when non-default or IPv6 literal).
    pub fn header_host(&self) -> &'a str {
        if self.port != self.default_port || self.host.contains(':') {
            self.host_port
        } else {
            self.host
        }
    }
}

/// Parse `http://` or `https://` URLs (case-insensitive scheme, strips `#fragment`,
/// rejects control/whitespace bytes to prevent HTTP request/header injection,
/// handles IPv6 `[host]:port` literals, `?query` without `/`, rejects port `0`).
pub fn parse_http_url<'a>(url: &'a str) -> Result<ParsedHttpUrl<'a>, &'static str> {
    let no_frag = url.trim_ascii().split('#').next().unwrap_or("");
    if no_frag.bytes().any(|b| b <= 0x20 || b == 0x7F) {
        return Err("url contains invalid whitespace or control chars");
    }
    let (is_tls, default_port, rest) =
        if let Some(r) = crate::strip_prefix_ascii_case(no_frag, "https://") {
            (true, 443u16, r)
        } else if let Some(r) = crate::strip_prefix_ascii_case(no_frag, "http://") {
            (false, 80u16, r)
        } else {
            return Err("url must start with http:// or https://");
        };
    let (host_port, path, prepend_slash) = match rest.find(['/', '?']) {
        Some(i) if rest.as_bytes()[i] == b'?' => (&rest[..i], &rest[i..], true),
        Some(i) => (&rest[..i], &rest[i..], false),
        None => (rest, "/", false),
    };
    let (host, port) = if let Some(after_open) = host_port.strip_prefix('[') {
        let close = after_open.find(']').ok_or("invalid ipv6 url host")?;
        let h = &after_open[..close];
        let tail = &after_open[close + 1..];
        let p = if tail.is_empty() {
            default_port
        } else if let Some(p_s) = tail.strip_prefix(':') {
            p_s.parse::<u16>().map_err(|_| "invalid url port")?
        } else {
            return Err("invalid ipv6 url host");
        };
        (h, p)
    } else {
        match host_port.rsplit_once(':') {
            Some((h, p_s)) => (h, p_s.parse::<u16>().map_err(|_| "invalid url port")?),
            None => (host_port, default_port),
        }
    };
    if host.is_empty() {
        return Err("empty url host");
    }
    if port == 0 {
        return Err("invalid url port");
    }
    Ok(ParsedHttpUrl {
        is_tls,
        default_port,
        host_port,
        host,
        port,
        path,
        prepend_slash,
    })
}

/// Format an HTTP/1.1 `GET` request into `req`, with optional `Range: bytes=<start>-`.
fn write_http_get_inner(
    req: &mut dyn Write,
    hdr_host: &str,
    path: &str,
    prepend_slash: bool,
    keep_alive: bool,
    range_start: Option<u32>,
) -> core::fmt::Result {
    let slash = if prepend_slash { "/" } else { "" };
    let conn = if keep_alive { "keep-alive" } else { "close" };
    write!(
        req,
        "GET {}{} HTTP/1.1\r\nHost: {}\r\nUser-Agent: cyd-miner-rs/{}\r\nAccept-Encoding: identity\r\n",
        slash,
        path,
        hdr_host,
        env!("CARGO_PKG_VERSION"),
    )?;
    if let Some(off) = range_start {
        write!(req, "Range: bytes={}-\r\n", off)?;
    }
    write!(req, "Connection: {}\r\n\r\n", conn)
}

/// Format an HTTP/1.1 `GET` request into `req`.
pub fn write_http_get(
    req: &mut dyn Write,
    hdr_host: &str,
    path: &str,
    prepend_slash: bool,
    keep_alive: bool,
) -> core::fmt::Result {
    write_http_get_inner(req, hdr_host, path, prepend_slash, keep_alive, None)
}

/// Format an HTTP/1.1 `GET` request from a `ParsedHttpUrl`, with optional `Range: bytes=<start>-`.
pub fn write_get_request_range(
    req: &mut dyn Write,
    u: &ParsedHttpUrl<'_>,
    keep_alive: bool,
    range_start: Option<u32>,
) -> core::fmt::Result {
    write_http_get_inner(req, u.header_host(), u.path, u.prepend_slash, keep_alive, range_start)
}

/// Connect TCP with explicit connect & I/O timeouts.
pub async fn open_tcp_with_timeout(
    sock: &mut TcpSocket<'_>,
    ip: embassy_net::IpAddress,
    port: u16,
    connect_timeout_s: u64,
    io_timeout_s: u64,
) -> Result<(), &'static str> {
    sock.set_timeout(Some(Duration::from_secs(io_timeout_s)));
    embassy_time::with_timeout(Duration::from_secs(connect_timeout_s), sock.connect((ip, port)))
        .await
        .map_err(|_| "connect timeout")?
        .map_err(|_| "connect failed")
}

/// `Clone`-able split-TCP wrapper enabling `embedded_tls::TlsConnection::split()` for cancel-safe
/// pinned reads alongside concurrent writes (used by TLS Stratum and `mqtts://`).
#[derive(Clone, Copy)]
pub struct SplitTcp<'s, 'a> {
    rx: &'s core::cell::RefCell<embassy_net::tcp::TcpReader<'a>>,
    tx: &'s core::cell::RefCell<embassy_net::tcp::TcpWriter<'a>>,
}

impl<'s, 'a> SplitTcp<'s, 'a> {
    pub fn new(
        rx: &'s core::cell::RefCell<embassy_net::tcp::TcpReader<'a>>,
        tx: &'s core::cell::RefCell<embassy_net::tcp::TcpWriter<'a>>,
    ) -> Self {
        Self { rx, tx }
    }
}

impl embedded_io_async::ErrorType for SplitTcp<'_, '_> {
    type Error = embassy_net::tcp::Error;
}

impl embedded_io_async::Read for SplitTcp<'_, '_> {
    // SAFETY/INVARIANT: `rx` is a dedicated RefCell borrowed exclusively by this single `&mut self` read half.
    #[allow(clippy::await_holding_refcell_ref)]
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
        let mut rx = self.rx.borrow_mut();
        rx.read(buf).await
    }
}

impl embedded_io_async::Write for SplitTcp<'_, '_> {
    // SAFETY/INVARIANT: `tx` is a dedicated RefCell borrowed exclusively by this single `&mut self` write half.
    #[allow(clippy::await_holding_refcell_ref)]
    async fn write(&mut self, buf: &[u8]) -> Result<usize, Self::Error> {
        let mut tx = self.tx.borrow_mut();
        tx.write(buf).await
    }

    #[allow(clippy::await_holding_refcell_ref)]
    async fn flush(&mut self) -> Result<(), Self::Error> {
        let mut tx = self.tx.borrow_mut();
        tx.flush().await
    }
}

/// Wrapper around `TlsConnection` converting clean peer `CloseNotify` (`TlsError::ConnectionClosed`)
/// into `Ok(0)` EOF so close-delimited HTTPS/OTA reads never treat graceful TLS shutdown as an error.
pub struct CleanTls<'a, S: AsyncRead + AsyncWrite>(pub TlsConnection<'a, S, Aes128GcmSha256>);

impl<S: AsyncRead + AsyncWrite> embedded_io_async::ErrorType for CleanTls<'_, S> {
    type Error = embedded_tls::TlsError;
}

impl<S: AsyncRead + AsyncWrite> AsyncRead for CleanTls<'_, S> {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
        match self.0.read(buf).await {
            Err(embedded_tls::TlsError::ConnectionClosed) => Ok(0),
            other => other,
        }
    }
}

impl<S: AsyncRead + AsyncWrite> AsyncWrite for CleanTls<'_, S> {
    async fn write(&mut self, buf: &[u8]) -> Result<usize, Self::Error> {
        self.0.write(buf).await
    }

    async fn flush(&mut self) -> Result<(), Self::Error> {
        self.0.flush().await
    }
}

/// Minimal ASN.1 DER length+element reader returning `(tag, value_slice, rest)`.
fn der_read_tlv(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = data.split_first()?;
    let (&len0, rest) = rest.split_first()?;
    let (len, rest) = if len0 & 0x80 == 0 {
        (len0 as usize, rest)
    } else {
        let n = (len0 & 0x7F) as usize;
        if n == 0 || n > 2 || rest.len() < n {
            return None;
        }
        let mut l = 0usize;
        for &b in &rest[..n] {
            l = (l << 8) | (b as usize);
        }
        (l, &rest[n..])
    };
    if rest.len() < len {
        return None;
    }
    Some((tag, &rest[..len], &rest[len..]))
}

/// Extract `(spki_der_full, subject_public_key_bytes)` from an X.509 DER certificate.
fn x509_extract_spki(cert_der: &[u8]) -> Option<(&[u8], &[u8])> {
    let (tag, cert_seq, _) = der_read_tlv(cert_der)?;
    if tag != 0x30 {
        return None;
    }
    let (tag, mut tbs, _) = der_read_tlv(cert_seq)?;
    if tag != 0x30 {
        return None;
    }
    if tbs.first() == Some(&0xA0) {
        let (_, _, next) = der_read_tlv(tbs)?;
        tbs = next;
    }
    for _ in 0..5 {
        let (_, _, next) = der_read_tlv(tbs)?;
        tbs = next;
    }
    let spki_start = tbs;
    let (tag, spki_inner, spki_after) = der_read_tlv(tbs)?;
    if tag != 0x30 {
        return None;
    }
    let spki_der = &spki_start[..spki_start.len() - spki_after.len()];
    let (alg_tag, _, rest) = der_read_tlv(spki_inner)?;
    if alg_tag != 0x30 {
        return None;
    }
    let (pk_tag, pk_bits, _) = der_read_tlv(rest)?;
    if pk_tag != 0x03 || pk_bits.first() != Some(&0) {
        return None;
    }
    Some((spki_der, &pk_bits[1..]))
}

/// Cryptographic `embedded-tls` verifier supporting optional SHA-256 leaf DER or SPKI certificate pinning.
/// When `pin` is `Some`, verifies both leaf pin match AND TLS 1.3 `CertificateVerify` ECDSA P-256 signature.
struct PinnedVerifier {
    pin: Option<[u8; 32]>,
    transcript_hash: Option<[u8; 32]>,
    leaf_pubkey: [u8; 65],
    leaf_pubkey_len: u8,
}

impl PinnedVerifier {
    fn new(pin: Option<[u8; 32]>) -> Self {
        Self {
            pin,
            transcript_hash: None,
            leaf_pubkey: [0u8; 65],
            leaf_pubkey_len: 0,
        }
    }
}

impl<CipherSuite: TlsCipherSuite> TlsVerifier<CipherSuite> for PinnedVerifier {
    fn set_hostname_verification(&mut self, _hostname: &str) -> Result<(), TlsError> {
        Ok(())
    }

    fn verify_certificate(
        &mut self,
        transcript: &CipherSuite::Hash,
        cert: CertificateRef,
    ) -> Result<(), TlsError> {
        let Some(expected) = self.pin else {
            return Ok(());
        };
        let Some(first) = cert.entries.first() else {
            return Err(TlsError::InvalidCertificate);
        };
        let der = match *first {
            CertificateEntryRef::X509(b) | CertificateEntryRef::RawPublicKey(b) => b,
        };
        let cert_digest = crate::sha256_miner::sha256(der);
        let (spki_der, pubkey) = x509_extract_spki(der).ok_or(TlsError::InvalidCertificate)?;
        let spki_digest = crate::sha256_miner::sha256(spki_der);
        if !crate::sha256_miner::ct_eq_32(&cert_digest, &expected)
            && !crate::sha256_miner::ct_eq_32(&spki_digest, &expected)
        {
            return Err(TlsError::InvalidCertificate);
        }
        if pubkey.is_empty() || pubkey.len() > self.leaf_pubkey.len() {
            return Err(TlsError::InvalidCertificate);
        }
        self.leaf_pubkey[..pubkey.len()].copy_from_slice(pubkey);
        self.leaf_pubkey_len = pubkey.len() as u8;
        use p256::ecdsa::signature::digest::Digest as _;
        let th_bytes = transcript.clone().finalize();
        if th_bytes.len() != 32 {
            return Err(TlsError::InvalidCertificate);
        }
        let mut th = [0u8; 32];
        th.copy_from_slice(&th_bytes);
        self.transcript_hash = Some(th);
        Ok(())
    }

    fn verify_signature(&mut self, verify: CertificateVerifyRef) -> Result<(), TlsError> {
        if self.pin.is_none() {
            return Ok(());
        }
        let th = self.transcript_hash.take().ok_or(TlsError::InvalidSignature)?;
        let pk_len = self.leaf_pubkey_len as usize;
        if pk_len == 0 {
            return Err(TlsError::InvalidSignature);
        }
        const CTX: &[u8] = b"TLS 1.3, server CertificateVerify\x00";
        let mut msg = [0u8; 64 + 34 + 32];
        msg[..64].fill(0x20);
        msg[64..98].copy_from_slice(CTX);
        msg[98..130].copy_from_slice(&th);
        match verify.signature_scheme {
            embedded_tls::SignatureScheme::EcdsaSecp256r1Sha256 => {
                use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier as _};
                let vk = VerifyingKey::from_sec1_bytes(&self.leaf_pubkey[..pk_len])
                    .map_err(|_| TlsError::InvalidSignature)?;
                let sig = Signature::from_der(verify.signature)
                    .map_err(|_| TlsError::InvalidSignature)?;
                vk.verify(&msg, &sig)
                    .map_err(|_| TlsError::InvalidSignature)
            }
            _ => Err(TlsError::InvalidSignatureScheme),
        }
    }
}

/// Custom `CryptoProvider` omitting client-cert ECDSA signing (dead-stripping ~11.5 KB of unused
/// `p256::ecdsa::SigningKey` / `client_cert_verify` codegen) while enabling optional SHA-256 pinning.
struct PinProvider<'a> {
    rng: &'a mut HalRng,
    verifier: PinnedVerifier,
}

impl CryptoProvider for PinProvider<'_> {
    type CipherSuite = Aes128GcmSha256;
    type Signature = [u8; 0];

    fn rng(&mut self) -> impl rand_core::CryptoRng + rand_core::RngCore {
        &mut *self.rng
    }

    fn verifier(&mut self) -> Result<&mut impl TlsVerifier<Self::CipherSuite>, TlsError> {
        Ok(&mut self.verifier)
    }
}

/// Unified concrete HTTP/HTTPS stream backed by `SplitTcp` so `TlsConnection` and `read_http_head`
/// monomorphize ONCE across HTTPS, OTA, webhooks, pool probes, Stratum TLS, and mqtts (-10-20 KB .text).
pub enum HttpStream<'a, 's: 'a, 'b: 's> {
    Tcp(&'a mut TcpSocket<'b>),
    Tls(&'a mut CleanTls<'s, SplitTcp<'s, 'b>>),
}

#[derive(Debug)]
pub struct HttpIoErr;

impl core::fmt::Display for HttpIoErr {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("http io")
    }
}

impl core::error::Error for HttpIoErr {}

impl embedded_io_async::Error for HttpIoErr {
    fn kind(&self) -> embedded_io_async::ErrorKind {
        embedded_io_async::ErrorKind::Other
    }
}

impl ErrorType for HttpStream<'_, '_, '_> {
    type Error = HttpIoErr;
}

impl AsyncRead for HttpStream<'_, '_, '_> {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
        match self {
            HttpStream::Tcp(s) => s.read(buf).await.map_err(|_| HttpIoErr),
            HttpStream::Tls(t) => t.read(buf).await.map_err(|_| HttpIoErr),
        }
    }
}

impl AsyncWrite for HttpStream<'_, '_, '_> {
    async fn write(&mut self, buf: &[u8]) -> Result<usize, Self::Error> {
        match self {
            HttpStream::Tcp(s) => s.write(buf).await.map_err(|_| HttpIoErr),
            HttpStream::Tls(t) => t.write(buf).await.map_err(|_| HttpIoErr),
        }
    }

    async fn flush(&mut self) -> Result<(), Self::Error> {
        match self {
            HttpStream::Tcp(s) => s.flush().await.map_err(|_| HttpIoErr),
            HttpStream::Tls(t) => t.flush().await.map_err(|_| HttpIoErr),
        }
    }
}

/// Typed transport error distinguishing TCP I/O failures from TLS alert/record errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportErr {
    Io,
    Tls,
}

/// Unified split-I/O read half shared by TLS Stratum (`net_tasks.rs`) and `mqtts://` (`mqtt.rs`).
pub enum TransportRx<'t, 's: 't, 'a: 's> {
    Tcp(&'t core::cell::RefCell<embassy_net::tcp::TcpReader<'a>>),
    Tls(embedded_tls::TlsReader<'t, SplitTcp<'s, 'a>, Aes128GcmSha256>),
}

/// Unified split-I/O write half shared by TLS Stratum (`net_tasks.rs`) and `mqtts://` (`mqtt.rs`).
pub enum TransportTx<'t, 's: 't, 'a: 's> {
    Tcp(&'t core::cell::RefCell<embassy_net::tcp::TcpWriter<'a>>),
    Tls(embedded_tls::TlsWriter<'t, SplitTcp<'s, 'a>, Aes128GcmSha256>),
}

impl<'t, 's: 't, 'a: 's> TransportRx<'t, 's, 'a> {
    // SAFETY/INVARIANT: `Tcp(r)` points to the dedicated rx RefCell owned exclusively by this `TransportRx`.
    #[allow(clippy::await_holding_refcell_ref)]
    pub async fn read(&mut self, buf: &mut [u8]) -> Result<usize, TransportErr> {
        match self {
            Self::Tcp(r) => {
                let mut rx = r.borrow_mut();
                rx.read(buf).await.map_err(|_| TransportErr::Io)
            }
            Self::Tls(t) => match t.read(buf).await {
                Ok(n) => Ok(n),
                Err(TlsError::ConnectionClosed) => Ok(0),
                Err(_) => Err(TransportErr::Tls),
            },
        }
    }
}

#[allow(clippy::await_holding_refcell_ref)]
impl<'t, 's: 't, 'a: 's> TransportTx<'t, 's, 'a> {
    pub async fn write_raw(&mut self, buf: &[u8]) -> Result<(), TransportErr> {
        match self {
            Self::Tcp(w) => {
                let mut tx = w.borrow_mut();
                tx.write_all(buf).await.map_err(|_| TransportErr::Io)
            }
            Self::Tls(t) => t.write_all(buf).await.map_err(|_| TransportErr::Tls),
        }
    }

    pub async fn flush(&mut self) -> Result<(), TransportErr> {
        match self {
            Self::Tcp(w) => {
                let mut tx = w.borrow_mut();
                tx.flush().await.map_err(|_| TransportErr::Io)
            }
            Self::Tls(t) => t.flush().await.map_err(|_| TransportErr::Tls),
        }
    }

    pub async fn write_and_flush(&mut self, buf: &[u8]) -> Result<(), TransportErr> {
        self.write_raw(buf).await?;
        self.flush().await
    }
}

/// Open an `embedded-tls` session over `SplitTcp` with optional SHA-256 leaf DER/SPKI pinning.
/// Concrete on `SplitTcp` so `embedded-tls` monomorphizes ONLY ONCE across the entire firmware.
pub async fn open_tls_io_pinned<'a, 's: 'a, 'b: 's>(
    sock: SplitTcp<'s, 'b>,
    host: &str,
    tls_rx: &'a mut [u8],
    tls_tx: &'a mut [u8],
    timeout_s: u64,
    pin: Option<[u8; 32]>,
) -> Result<TlsConnection<'a, SplitTcp<'s, 'b>, Aes128GcmSha256>, &'static str> {
    if esp_alloc::HEAP.free() < 6_144 {
        return Err("low heap for tls handshake");
    }
    let cfg = if host.parse::<core::net::IpAddr>().is_ok() {
        TlsConfig::new()
    } else {
        TlsConfig::new().with_server_name(host)
    };
    let mut tls: TlsConnection<'a, SplitTcp<'s, 'b>, Aes128GcmSha256> =
        TlsConnection::new(sock, tls_rx, tls_tx);
    let mut rng = HalRng(Rng::new());
    let provider = PinProvider {
        rng: &mut rng,
        verifier: PinnedVerifier::new(pin),
    };
    let open_fut = alloc::boxed::Box::pin(tls.open(TlsContext::new(&cfg, provider)));
    embassy_time::with_timeout(Duration::from_secs(timeout_s), open_fut)
        .await
        .map_err(|_| "tls handshake timeout")?
        .map_err(|e| match e {
            TlsError::InvalidCertificate => "tls cert pin mismatch",
            TlsError::InvalidSignature | TlsError::InvalidSignatureScheme => {
                "tls cert signature verify failed"
            }
            _ => "tls handshake failed",
        })?;
    Ok(tls)
}

/// Open an unpinned `embedded-tls` session over `SplitTcp`.
pub async fn open_tls_split<'a, 's: 'a, 'b: 's>(
    sock: SplitTcp<'s, 'b>,
    host: &str,
    tls_rx: &'a mut [u8],
    tls_tx: &'a mut [u8],
    timeout_s: u64,
) -> Result<CleanTls<'a, SplitTcp<'s, 'b>>, &'static str> {
    open_tls_io_pinned(sock, host, tls_rx, tls_tx, timeout_s, None)
        .await
        .map(CleanTls)
}

pub struct BufferedStream<'a, R> {
    pub inner: &'a mut R,
    pub rx: [u8; 256],
    pub pos: usize,
    pub len: usize,
    pub io_timeout: Duration,
}

impl<'a, R: AsyncRead> BufferedStream<'a, R> {
    pub fn new(inner: &'a mut R, io_timeout: Duration) -> Self {
        Self {
            inner,
            rx: [0u8; 256],
            pos: 0,
            len: 0,
            io_timeout,
        }
    }

    pub async fn read_byte(&mut self) -> Option<u8> {
        if self.pos >= self.len {
            self.pos = 0;
            self.len = match embassy_time::with_timeout(self.io_timeout, self.inner.read(&mut self.rx)).await {
                Ok(Ok(n)) if n > 0 => n,
                _ => return None,
            };
        }
        let b = self.rx[self.pos];
        self.pos += 1;
        Some(b)
    }

    pub async fn read_some(&mut self, out: &mut [u8]) -> Result<usize, &'static str> {
        if out.is_empty() {
            return Ok(0);
        }
        if self.pos < self.len {
            let n = out.len().min(self.len - self.pos);
            out[..n].copy_from_slice(&self.rx[self.pos..self.pos + n]);
            self.pos += n;
            return Ok(n);
        }
        match embassy_time::with_timeout(self.io_timeout, self.inner.read(out)).await {
            Ok(Ok(n)) => Ok(n),
            Ok(Err(_)) | Err(_) => Err("http read timeout"),
        }
    }
}

pub struct HttpHead {
    pub status: u16,
    pub content_length: Option<usize>,
    pub content_range_start: Option<u32>,
    pub chunked: bool,
    pub close_conn: bool,
    pub location_overflow: bool,
}

/// Stream HTTP response status + headers line-by-line (bounded to 16 KB / 256 lines).
/// Pass `Some(&mut loc)` only when redirects need `Location`.
pub async fn read_http_head<R: AsyncRead>(
    bs: &mut BufferedStream<'_, R>,
    mut loc_out: Option<&mut String<768>>,
) -> Result<HttpHead, &'static str> {
    const MAX_HDR_BYTES: usize = 16_384;
    const MAX_HDR_LINES: u16 = 256;

    if let Some(loc) = loc_out.as_deref_mut() {
        loc.clear();
    }
    let mut head = HttpHead {
        status: 0,
        content_length: None,
        content_range_start: None,
        chunked: false,
        close_conn: false,
        location_overflow: false,
    };
    let mut interim_skips = 0u8;
    let mut hdr_lines = 0u16;
    let mut total_bytes = 0usize;
    let mut line_key = [0u8; 32];
    let mut line_val = [0u8; 128];
    let mut key_len = 0usize;
    let mut val_len = 0usize;
    let mut saw_colon = false;
    let mut is_loc_hdr = false;
    let mut line_chars = 0usize;

    loop {
        let b = bs.read_byte().await.ok_or("http header read error")?;
        total_bytes += 1;
        if total_bytes > MAX_HDR_BYTES {
            return Err("http headers too large");
        }
        if b == b'\r' {
            continue;
        }
        if b == b'\n' {
            if line_chars == 0 {
                // Skip RFC 9110 1xx interim responses (e.g. 100 Continue, 103 Early Hints).
                if (100..200).contains(&head.status) && interim_skips < 4 {
                    interim_skips += 1;
                    head = HttpHead {
                        status: 0,
                        content_length: None,
                        content_range_start: None,
                        chunked: false,
                        close_conn: false,
                        location_overflow: false,
                    };
                    if let Some(loc) = loc_out.as_deref_mut() {
                        loc.clear();
                    }
                    hdr_lines = 0;
                    key_len = 0;
                    val_len = 0;
                    saw_colon = false;
                    is_loc_hdr = false;
                    continue;
                }
                break;
            }
            if hdr_lines == 0 {
                if let Ok(s) = core::str::from_utf8(&line_key[..key_len]) {
                    head.status = s
                        .split_ascii_whitespace()
                        .nth(1)
                        .and_then(|c| c.parse::<u16>().ok())
                        .unwrap_or(0);
                    if s.starts_with("HTTP/1.0") {
                        head.close_conn = true;
                    }
                }
            } else if saw_colon
                && let (Ok(k), Ok(v)) = (
                    core::str::from_utf8(&line_key[..key_len]),
                    core::str::from_utf8(&line_val[..val_len]),
                )
            {
                let kt = k.trim_ascii();
                let vt = v.trim_ascii();
                if kt.eq_ignore_ascii_case("content-length") {
                    if let Ok(cl) = vt.parse::<usize>() {
                        head.content_length = Some(cl);
                    }
                } else if kt.eq_ignore_ascii_case("content-range") {
                    if let Some(after_bytes) = crate::strip_prefix_ascii_case(vt, "bytes ")
                        && let Some((start_s, _)) = after_bytes.trim_ascii().split_once('-')
                    {
                        head.content_range_start = start_s.trim_ascii().parse::<u32>().ok();
                    }
                } else if kt.eq_ignore_ascii_case("transfer-encoding")
                    && vt
                        .split(',')
                        .any(|tok| tok.trim_ascii().eq_ignore_ascii_case("chunked"))
                {
                    head.chunked = true;
                } else if kt.eq_ignore_ascii_case("connection")
                    && vt
                        .split(',')
                        .any(|tok| tok.trim_ascii().eq_ignore_ascii_case("close"))
                {
                    head.close_conn = true;
                }
            }
            hdr_lines += 1;
            if hdr_lines > MAX_HDR_LINES {
                return Err("too many http headers");
            }
            key_len = 0;
            val_len = 0;
            saw_colon = false;
            is_loc_hdr = false;
            line_chars = 0;
            continue;
        }
        line_chars += 1;
        if hdr_lines == 0 {
            if key_len < line_key.len() {
                line_key[key_len] = b;
                key_len += 1;
            }
        } else if !saw_colon {
            if b == b':' {
                saw_colon = true;
                is_loc_hdr = loc_out.is_some()
                    && core::str::from_utf8(&line_key[..key_len])
                        .is_ok_and(|k| k.trim_ascii().eq_ignore_ascii_case("location"));
                if is_loc_hdr {
                    if let Some(loc) = loc_out.as_deref_mut() {
                        loc.clear();
                    }
                    head.location_overflow = false;
                }
            } else if key_len < line_key.len() {
                line_key[key_len] = b;
                key_len += 1;
            }
        } else if is_loc_hdr {
            if let Some(loc) = loc_out.as_deref_mut()
                && !(loc.is_empty() && (b == b' ' || b == b'\t'))
                && (!b.is_ascii() || loc.push(b as char).is_err())
            {
                head.location_overflow = true;
            }
        } else if val_len < line_val.len() {
            line_val[val_len] = b;
            val_len += 1;
        }
    }

    if let Some(loc) = loc_out {
        while loc.ends_with([' ', '\t']) {
            loc.pop();
        }
    }
    Ok(head)
}

pub struct ChunkedReader<'a, 'b, R> {
    bs: &'a mut BufferedStream<'b, R>,
    rem_in_chunk: usize,
    done: bool,
    hdr_line: [u8; 32],
}

impl<'a, 'b, R: AsyncRead> ChunkedReader<'a, 'b, R> {
    pub fn new(bs: &'a mut BufferedStream<'b, R>) -> Self {
        Self {
            bs,
            rem_in_chunk: 0,
            done: false,
            hdr_line: [0u8; 32],
        }
    }

    async fn consume_crlf(&mut self) -> Result<(), &'static str> {
        let b = self.bs.read_byte().await.ok_or("bad chunk terminator")?;
        if b == b'\r' {
            if self.bs.read_byte().await != Some(b'\n') {
                return Err("bad chunk terminator");
            }
            Ok(())
        } else if b == b'\n' {
            Ok(())
        } else {
            Err("bad chunk terminator")
        }
    }

    async fn read_chunk_size(&mut self) -> Result<usize, &'static str> {
        let mut len = 0usize;
        let mut saw_semi = false;
        let mut total = 0usize;
        loop {
            let b = self.bs.read_byte().await.ok_or("chunk hdr read error")?;
            total += 1;
            if total > 256 {
                return Err("chunk hdr too long");
            }
            if b == b'\r' {
                continue;
            }
            if b == b'\n' {
                if len == 0 {
                    continue;
                }
                let s = core::str::from_utf8(&self.hdr_line[..len]).map_err(|_| "bad chunk hdr")?;
                return usize::from_str_radix(s.trim_ascii(), 16).map_err(|_| "bad chunk size");
            }
            if b == b';' {
                saw_semi = true;
            } else if !saw_semi {
                if len >= self.hdr_line.len() {
                    return Err("bad chunk size");
                }
                self.hdr_line[len] = b;
                len += 1;
            }
        }
    }

    async fn drain_trailers(&mut self) {
        let mut tlen = 0usize;
        for _ in 0..2048 {
            let Some(b) = self.bs.read_byte().await else {
                break;
            };
            if b == b'\r' {
                continue;
            }
            if b == b'\n' {
                if tlen == 0 {
                    break;
                }
                tlen = 0;
            } else {
                tlen += 1;
            }
        }
    }

    pub async fn read_chunk(&mut self, buf: &mut [u8]) -> Result<usize, &'static str> {
        if self.done || buf.is_empty() {
            return Ok(0);
        }
        if self.rem_in_chunk == 0 {
            let sz = self.read_chunk_size().await?;
            if sz == 0 {
                self.done = true;
                self.drain_trailers().await;
                return Ok(0);
            }
            self.rem_in_chunk = sz;
        }
        let want = buf.len().min(self.rem_in_chunk);
        let n = self.bs.read_some(&mut buf[..want]).await?;
        if n == 0 {
            return Err("unexpected chunked EOF");
        }
        self.rem_in_chunk -= n;
        if self.rem_in_chunk == 0 {
            self.consume_crlf().await?;
        }
        Ok(n)
    }
}

/// Read an entire HTTP/1.x body (`chunked`, `Content-Length`, or close-delimited) into `body_out`.
/// Rejects truncated bodies and bodies larger than `body_out.len()`.
pub async fn read_body_into<R: AsyncRead>(
    bs: &mut BufferedStream<'_, R>,
    head: &HttpHead,
    body_out: &mut [u8],
) -> Option<usize> {
    let mut written = 0usize;
    if head.chunked {
        let mut cr = ChunkedReader::new(bs);
        let mut probe = [0u8; 1];
        loop {
            let avail = body_out.len().saturating_sub(written);
            if avail > 0 {
                let n = cr.read_chunk(&mut body_out[written..written + avail]).await.ok()?;
                if n == 0 {
                    return Some(written);
                }
                written += n;
            } else {
                let n = cr.read_chunk(&mut probe).await.ok()?;
                return if n == 0 { Some(written) } else { None };
            }
        }
    } else if let Some(expected) = head.content_length {
        if expected > body_out.len() {
            return None;
        }
        while written < expected {
            let n = bs.read_some(&mut body_out[written..expected]).await.ok()?;
            if n == 0 {
                return None;
            }
            written += n;
        }
        Some(written)
    } else {
        loop {
            if written >= body_out.len() {
                let mut probe = [0u8; 1];
                return match bs.read_some(&mut probe).await {
                    Ok(0) => Some(written),
                    _ => None,
                };
            }
            match bs.read_some(&mut body_out[written..]).await {
                Ok(0) => return (written > 0).then_some(written),
                Ok(n) => written += n,
                Err(_) => return None,
            }
        }
    }
}

/// Send an HTTP request buffer cleanly.
pub async fn send_all<W: AsyncWrite>(stream: &mut W, req: &[u8]) -> Result<(), &'static str> {
    stream.write_all(req).await.map_err(|_| "http send failed")?;
    stream.flush().await.map_err(|_| "http flush failed")?;
    Ok(())
}

async fn run_get_batch(
    stream: &mut HttpStream<'_, '_, '_>,
    hdr_host: &str,
    paths: &[&str],
    idx: &mut usize,
    req: &mut String<256>,
    body_buf: &mut [u8],
    on_resp: &mut dyn FnMut(usize, &str),
) -> bool {
    let mut bs = BufferedStream::new(stream, Duration::from_secs(4));
    let mut reused = false;
    while *idx < paths.len() {
        req.clear();
        let keep_alive = *idx + 1 < paths.len();
        if write_http_get(req, hdr_host, paths[*idx], false, keep_alive).is_err() {
            return false;
        }
        if send_all(bs.inner, req.as_bytes()).await.is_err() {
            return reused;
        }
        let Ok(head) = read_http_head(&mut bs, None).await else {
            return reused;
        };
        if head.status != 200 {
            return false;
        }
        let Some(n) = read_body_into(&mut bs, &head, body_buf).await else {
            return false;
        };
        if let Ok(body) = core::str::from_utf8(&body_buf[..n]) {
            on_resp(*idx, body);
        }
        *idx += 1;
        reused = true;
        let closed = head.close_conn || (!head.chunked && head.content_length.is_none());
        if closed {
            return true;
        }
    }
    false
}

/// Plain-HTTP sibling to `https_get_many_ip` for local LAN servers (zero TLS RAM).
pub async fn http_get_many(
    stack: Stack<'static>,
    host: &str,
    port: u16,
    hdr_host: &str,
    paths: &[&str],
    body_buf: &mut [u8],
    on_resp: &mut dyn FnMut(usize, &str),
) {
    let Ok(Some(ip)) =
        embassy_time::with_timeout(Duration::from_secs(4), crate::resolve_host(stack, host)).await
    else {
        return;
    };
    let Some(mut rx_buf) = try_alloc_vec(1024, 0u8) else {
        return;
    };
    let Some(mut tx_buf) = try_alloc_vec(512, 0u8) else {
        return;
    };

    let mut idx = 0usize;
    let mut req: String<256> = String::new();
    while idx < paths.len() {
        let mut sock = TcpSocket::new(stack, &mut rx_buf, &mut tx_buf);
        if open_tcp_with_timeout(&mut sock, ip, port, 3, 5).await.is_err() {
            return;
        }
        let mut stream = HttpStream::Tcp(&mut sock);
        if !run_get_batch(&mut stream, hdr_host, paths, &mut idx, &mut req, body_buf, on_resp).await
        {
            return;
        }
    }
}

/// Send one or more HTTPS `GET` requests to a pre-resolved `(IpAddress, port)` so callers can
/// perform DNS before locking `TLS_GATE`, asserting `TLS_ACTIVE`, and allocating 17.6 KB TLS buffers.
#[allow(clippy::too_many_arguments)]
pub async fn https_get_many_ip_port(
    stack: Stack<'static>,
    host: &str,
    ip: embassy_net::IpAddress,
    port: u16,
    hdr_host: &str,
    paths: &[&str],
    tls_rx: &mut [u8],
    tls_tx: &mut [u8],
    body_buf: &mut [u8],
    on_resp: &mut dyn FnMut(usize, &str),
) {
    let Some(mut rx_buf) = try_alloc_vec(1536, 0u8) else {
        return;
    };
    let Some(mut tx_buf) = try_alloc_vec(512, 0u8) else {
        return;
    };

    let mut idx = 0usize;
    let mut req: String<256> = String::new();
    while idx < paths.len() {
        let mut sock = TcpSocket::new(stack, &mut rx_buf, &mut tx_buf);
        if let Err(e) = open_tcp_with_timeout(&mut sock, ip, port, 4, 8).await {
            log::warn!("TLS {}: {}", host, e);
            return;
        }
        let (rx_raw, tx_raw) = sock.split();
        let rx_cell = core::cell::RefCell::new(rx_raw);
        let tx_cell = core::cell::RefCell::new(tx_raw);
        let mut tls = match open_tls_split(SplitTcp::new(&rx_cell, &tx_cell), host, tls_rx, tls_tx, 6).await {
            Ok(t) => t,
            Err(e) => {
                log::warn!("TLS {}: {}", host, e);
                return;
            }
        };
        let mut stream = HttpStream::Tls(&mut tls);
        if !run_get_batch(&mut stream, hdr_host, paths, &mut idx, &mut req, body_buf, on_resp).await
        {
            return;
        }
    }
}

/// Send one or more HTTPS `GET` requests on port 443 to a pre-resolved `IpAddress`.
#[allow(clippy::too_many_arguments)]
pub async fn https_get_many_ip(
    stack: Stack<'static>,
    host: &str,
    ip: embassy_net::IpAddress,
    paths: &[&str],
    tls_rx: &mut [u8],
    tls_tx: &mut [u8],
    body_buf: &mut [u8],
    on_resp: &mut dyn FnMut(usize, &str),
) {
    https_get_many_ip_port(stack, host, ip, 443, host, paths, tls_rx, tls_tx, body_buf, on_resp)
        .await;
}
