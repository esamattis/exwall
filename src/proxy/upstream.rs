//! The outbound HTTP clients, built once and shared by every connection.

use crate::BoxFuture;
use rama::{
    Layer, Service,
    dns::client::LinuxDnsResolver,
    error::BoxError,
    extensions::{Extensions, ExtensionsRef},
    http::{
        Request, Response, Version,
        client::{EasyHttpWebClient, HttpPooledConnectorConfig},
        layer::{
            map_response_body::MapResponseBodyLayer, remove_header::RemoveResponseHeaderLayer,
            required_header::AddRequiredRequestHeadersLayer,
        },
    },
    net::{
        address::SocketAddress, client::EstablishedClientConnection, conn::ConnectionHealthWatcher,
        stream::SocketInfo,
    },
    rt::Executor,
    service::BoxService,
    tls::client::TlsClientConfig,
};
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

/// The most upstream connections the pool keeps, open or idle, across all origins.
///
/// When every slot is in use, a request waits for a connection to its origin to
/// free up or for an idle connection to evict. The limit is far above the
/// client connection limit so that the pool only bounds runaway growth.
const POOL_MAX_CONNECTIONS: usize = 4096;

/// How long an idle pooled connection may be reused.
///
/// This stays below common server keep-alive timeouts, such as Apache's five
/// seconds, so a request is rarely sent on a connection the server is closing.
const POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(4);

/// How long one upstream DNS lookup may wait before failing.
///
/// Matches the DNS proxy's upstream deadline and sits above musl's five-second
/// resolver retry window so a single dropped packet can still recover.
const DNS_TIMEOUT: Duration = Duration::from_secs(10);

/// How long upstream DNS answers stay in the in-process cache.
///
/// Kept short so fast-rotating CDN addresses refresh promptly while still
/// absorbing bursts when a local forwarder returns zero-TTL answers.
const DNS_CACHE_TTL: Duration = Duration::from_secs(30);

/// What a request needs to know about its upstream connection after the fact.
#[derive(Debug)]
struct Recorded {
    /// The connection's remote address, if the transport reported one.
    peer: Option<SocketAddress>,
    /// The health flag the connection pool checks before handing the connection out.
    health: Arc<ConnectionHealthWatcher>,
}

/// The upstream connection that carries one request, once the client has one.
///
/// The proxy inserts one into a request's extensions before sending it, and the
/// client records the connection it picks, new or pooled, before writing the
/// request. When the upstream then fails to answer in time, the proxy can name the
/// address it was waiting on and keep the pool from handing the connection out
/// again. A request that never got a connection leaves it empty.
///
/// Only the address and the health flag are kept, never the connection's whole
/// extension store, so a request cannot keep connection state alive.
#[derive(Debug, Clone, Default, rama::extensions::Extension)]
pub struct UpstreamConnection(Arc<Mutex<Option<Recorded>>>);

impl UpstreamConnection {
    /// Remember the address and health flag of the connection the request was handed.
    fn record(&self, extensions: &Extensions) {
        let recorded = Recorded {
            peer: extensions.get_ref::<SocketInfo>().map(SocketInfo::peer_addr),
            health: extensions.get_arc_or_insert(|| Arc::new(ConnectionHealthWatcher::default())),
        };
        *self.lock() = Some(recorded);
    }

    /// Lock the recorded connection, ignoring poisoning from a panicked holder.
    fn lock(&self) -> std::sync::MutexGuard<'_, Option<Recorded>> {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Whether the request was handed a connection.
    pub fn is_connected(&self) -> bool {
        self.lock().is_some()
    }

    /// The remote address of the request's connection, if it has one.
    pub fn peer(&self) -> Option<SocketAddress> {
        self.lock().as_ref().and_then(|recorded| recorded.peer)
    }

    /// Keep the connection pool from handing the request's connection out again.
    ///
    /// A connection that did not answer in time may be dead without either side
    /// having noticed, such as after a NAT or the server silently dropped it.
    /// Requests already using it are not interrupted.
    pub fn discard(&self) {
        if let Some(recorded) = self.lock().as_ref() {
            recorded.health.mark_broken();
        }
    }
}

/// A connector layer that records the connection each request is handed in the
/// request's [`UpstreamConnection`], if it carries one.
struct RecordConnection<S> {
    /// The connector that picks or opens the connection.
    inner: S,
}

impl<S, Body, Connection, Sent> Service<Request<Body>> for RecordConnection<S>
where
    S: Service<Request<Body>, Output = EstablishedClientConnection<Connection, Request<Sent>>>,
    Body: Send + 'static,
    Connection: ExtensionsRef + Send + 'static,
    Sent: Send + 'static,
{
    type Output = S::Output;
    type Error = S::Error;

    /// Get a connection from the inner connector and record it for the request.
    async fn serve(&self, request: Request<Body>) -> Result<Self::Output, Self::Error> {
        let slot = request.extensions().get_ref::<UpstreamConnection>().cloned();
        let started = Instant::now();
        let established = self.inner.serve(request).await?;
        let peer = established.conn.extensions().get_ref::<SocketInfo>().map(SocketInfo::peer_addr);
        if let Some(slot) = slot {
            slot.record(established.conn.extensions());
        }
        tracing::debug!(
            upstream = peer.map(|addr| addr.to_string()).unwrap_or_else(|| "unknown".into()),
            elapsed_ms = started.elapsed().as_millis(),
            "upstream connection ready",
        );
        Ok(established)
    }
}

/// Sends authorized requests to their destinations.
pub trait Upstream: Send + Sync {
    /// Forward one request and return the upstream response with a streaming body.
    fn send(&self, request: Request) -> BoxFuture<'_, Result<Response, BoxError>>;

    /// Forward a WebSocket handshake over HTTP/1.1, keeping its upgrade headers.
    ///
    /// A `101 Switching Protocols` response carries the pending upgraded connection
    /// in its extensions, ready for `rama::http::io::upgrade::handle_upgrade`.
    fn websocket(&self, request: Request) -> BoxFuture<'_, Result<Response, BoxError>>;
}

/// Build the shared upstream DNS resolver.
///
/// Uses Rama's Linux resolver so IPv4 and IPv6 lookups run independently rather
/// than sharing a single `AF_UNSPEC` `getaddrinfo` call, with a ten-second
/// timeout and a short in-process cache.
fn upstream_dns_resolver() -> LinuxDnsResolver {
    LinuxDnsResolver::builder().with_timeout(DNS_TIMEOUT).with_cache_ttl(DNS_CACHE_TTL).build()
}

/// The production clients: direct connections, verified TLS, and pooled connections.
pub struct HttpUpstream {
    /// The layered Rama client for ordinary requests.
    client: BoxService<Request, Response, BoxError>,
    /// The HTTP/1.1-only client for WebSocket handshakes.
    websocket: BoxService<Request, Response, BoxError>,
}

impl HttpUpstream {
    /// Build the clients once, spawning connection tasks on `exec`.
    ///
    /// There are no automatic redirects or upstream proxies: every request is
    /// independently filtered. Upstream certificates are verified by rustls'
    /// default verifier.
    ///
    /// Ordinary requests share pooled connections per scheme, host, and port, and
    /// HTTP/2 connections carry concurrent requests. Reuse avoids a new TCP and TLS
    /// handshake for every request, which made bursts of small requests, such as
    /// package manager metadata lookups, several times slower than direct access.
    /// Pooling happens after authorization, so it does not change which requests
    /// are allowed.
    ///
    /// Both clients record the connection a request is handed in the request's
    /// [`UpstreamConnection`] extension, if it has one.
    ///
    /// The WebSocket client offers only `http/1.1` over TLS, because an HTTP/1.1
    /// upgrade cannot happen on HTTP/2, and it keeps the response's `Upgrade` and
    /// `Connection` headers, which the client needs to accept the handshake. It
    /// never pools, because an upgraded connection cannot serve another request.
    pub fn new(exec: Executor) -> Self {
        let dns = upstream_dns_resolver();
        let client = EasyHttpWebClient::connector_builder()
            .with_default_transport_connector()
            .with_dns_address_resolver(dns.clone())
            .without_tls_proxy_support()
            .without_proxy_support()
            .with_tls_support_using_rustls_and_default_http_version(
                TlsClientConfig::new().with_alpn_http_auto(),
                Version::HTTP_11,
            )
            .with_default_http_connector(exec.clone())
            // Box the connector so its deeply nested TLS and HTTP connection
            // futures live on the heap. Polling them inline under the pool
            // overflows the worker thread stack in debug builds.
            .map_connector(|connector| connector.boxed())
            .try_with_connection_pool(HttpPooledConnectorConfig {
                max_total: POOL_MAX_CONNECTIONS,
                idle_timeout: Some(POOL_IDLE_TIMEOUT),
                ..HttpPooledConnectorConfig::default()
            })
            .expect("the connection pool limits are non-zero")
            .map_connector(|inner| RecordConnection {
                inner,
            })
            .build_client();
        let client = (
            MapResponseBodyLayer::new_boxed_streaming_body(),
            RemoveResponseHeaderLayer::hop_by_hop(),
            AddRequiredRequestHeadersLayer::new(),
        )
            .into_layer(client);
        // The same connector, except that TLS offers only HTTP/1.1.
        let websocket = EasyHttpWebClient::connector_builder()
            .with_default_transport_connector()
            .with_dns_address_resolver(dns)
            .without_tls_proxy_support()
            .without_proxy_support()
            .with_tls_support_using_rustls_and_default_http_version(
                TlsClientConfig::new().with_alpn_http_1(),
                Version::HTTP_11,
            )
            .with_default_http_connector(exec)
            .without_connection_pool()
            .map_connector(|inner| RecordConnection {
                inner,
            })
            .build_client();
        let websocket = (
            MapResponseBodyLayer::new_boxed_streaming_body(),
            AddRequiredRequestHeadersLayer::new(),
        )
            .into_layer(websocket);
        Self {
            client: client.boxed(),
            websocket: websocket.boxed(),
        }
    }
}

impl Upstream for HttpUpstream {
    /// Send the request through the shared client.
    fn send(&self, request: Request) -> BoxFuture<'_, Result<Response, BoxError>> {
        Box::pin(self.client.serve(request))
    }

    /// Send the handshake through the HTTP/1.1-only client.
    fn websocket(&self, request: Request) -> BoxFuture<'_, Result<Response, BoxError>> {
        Box::pin(self.websocket.serve(request))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rama::http::{Body, StatusCode, body::util::BodyExt, server::HttpServer};
    use rama::service::service_fn;
    use std::{
        convert::Infallible,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
    };
    use tokio::net::TcpListener;

    /// Serve plain HTTP on loopback and count the TCP connections it accepts.
    async fn counting_server() -> (String, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let counter = accepted.clone();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                counter.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let http = HttpServer::auto(Executor::default()).service(service_fn(
                        |_request: Request| async {
                            Ok::<_, Infallible>(Response::new(Body::from("ok")))
                        },
                    ));
                    let _ = http.serve(rama::tcp::TcpStream::new(stream)).await;
                });
            }
        });
        (format!("http://{address}/"), accepted)
    }

    /// Sequential requests to one origin reuse a single upstream connection.
    #[tokio::test]
    async fn requests_to_one_origin_share_a_connection() {
        let (url, accepted) = counting_server().await;
        let upstream = HttpUpstream::new(Executor::default());
        for _ in 0..3 {
            let request = Request::builder().uri(url.as_str()).body(Body::empty()).unwrap();
            let response = upstream.send(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let body = response.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(&body[..], b"ok");
        }
        assert_eq!(accepted.load(Ordering::SeqCst), 1);
    }

    /// Send a GET for `url` that records its connection, and drain the response.
    async fn send_recorded(upstream: &HttpUpstream, url: &str) -> UpstreamConnection {
        let connection = UpstreamConnection::default();
        let request = Request::builder().uri(url).body(Body::empty()).unwrap();
        request.extensions().insert(connection.clone());
        let response = upstream.send(request).await.unwrap();
        response.into_body().collect().await.unwrap();
        connection
    }

    /// A request to an upstream that accepts the connection but never answers still
    /// records the connection, so a timeout can name the address it waited on.
    #[tokio::test]
    async fn records_connections_that_never_answer() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut held = Vec::new();
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                held.push(stream);
            }
        });
        let upstream = HttpUpstream::new(Executor::default());
        let connection = UpstreamConnection::default();
        let request =
            Request::builder().uri(format!("http://{address}/")).body(Body::empty()).unwrap();
        request.extensions().insert(connection.clone());
        let waited = tokio::time::timeout(Duration::from_millis(200), upstream.send(request)).await;
        assert!(waited.is_err(), "the silent upstream answered");
        assert!(connection.is_connected());
        assert_eq!(connection.peer().unwrap().to_string(), address.to_string());
    }

    /// A request records its upstream address, and a discarded connection is not
    /// handed out again.
    #[tokio::test]
    async fn records_and_discards_connections() {
        let (url, accepted) = counting_server().await;
        let upstream = HttpUpstream::new(Executor::default());
        let first = send_recorded(&upstream, &url).await;
        assert!(first.is_connected());
        let peer = first.peer().unwrap();
        assert!(url.contains(&peer.to_string()), "{peer} not in {url}");
        send_recorded(&upstream, &url).await;
        assert_eq!(accepted.load(Ordering::SeqCst), 1);
        first.discard();
        send_recorded(&upstream, &url).await;
        assert_eq!(accepted.load(Ordering::SeqCst), 2);
    }

    /// The upstream DNS resolver uses the configured timeout and short cache TTL.
    #[test]
    fn configures_upstream_dns_resolver() {
        let resolver = upstream_dns_resolver();
        assert_eq!(resolver.timeout(), DNS_TIMEOUT);
        assert_eq!(resolver.cache_ttl(), DNS_CACHE_TTL);
    }
}
