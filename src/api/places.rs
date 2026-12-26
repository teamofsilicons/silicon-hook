//! How many requests one copy takes in and works on at the same time.
//!
//! A copy has little memory, and a request with a large body needs about four
//! times that body while it is stored. So there are places, and a request without
//! one waits. Waiting for a body and working on it are counted apart, and small
//! bodies apart from large ones: a slow or large upload never takes the place of a
//! small webhook, and a request without a body waits for no upload at all.

use std::{
    error::Error as _,
    sync::{Arc, Mutex, PoisonError},
};

use axum::{
    body::{Body, Bytes, HttpBody as _, to_bytes},
    extract::{Request, State},
    middleware::Next,
    response::{IntoResponse as _, Response},
};
use http_body_util::LengthLimitError;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::middleware::is_health_path;
use crate::error::AppError;

/// A body up to this size is small. Most webhooks are.
const SMALL_BODY: u64 = 64 * 1024;
/// With 256 at work, the worst case is 176 MiB of a pod's 256 MiB: 512 small and
/// 48 large bodies that arrived, and three more copies of those at work. The
/// answers with saved requests may take another 48 MiB (`pages.rs`).
const SMALL_ARRIVING: usize = 512;
const LARGE_ARRIVING: usize = 48;
/// Large requests at work. More would not be faster, because all requests share
/// few database connections.
const LARGE_WORKING: usize = 16;

/// The places of one copy.
#[derive(Debug)]
pub(super) struct Places {
    small: Group,
    large: Group,
    largest_body: usize,
}

#[derive(Debug)]
struct Group {
    /// Held from the first byte of the body until the answer, because the body
    /// stays in memory.
    arriving: Semaphore,
    /// Held while the request is worked on, once its body is complete.
    working: Arc<Semaphore>,
}

impl Group {
    async fn work(&self) -> Arc<Working> {
        // Nothing closes these semaphores, so waiting always ends with a place.
        let place = Arc::clone(&self.working).acquire_owned().await.ok();
        Arc::new(Working(Mutex::new(place)))
    }
}

/// The place of a request at work. The request can give it back early, when it
/// only waits.
#[derive(Debug, Default)]
pub(super) struct Working(Mutex<Option<OwnedSemaphorePermit>>);

impl Working {
    pub(super) fn leave(&self) {
        drop(self.0.lock().unwrap_or_else(PoisonError::into_inner).take());
    }
}

impl Places {
    /// Places for `working` small requests at work. No body may be larger than
    /// `largest_body`.
    pub(super) fn new(working: usize, largest_body: usize) -> Self {
        Self {
            small: Group {
                arriving: Semaphore::new(SMALL_ARRIVING.max(working)),
                working: Arc::new(Semaphore::new(working)),
            },
            large: Group {
                arriving: Semaphore::new(LARGE_ARRIVING),
                working: Arc::new(Semaphore::new(LARGE_WORKING)),
            },
            largest_body,
        }
    }

    /// A body that doesn't say how long it is may be large.
    fn group_of(&self, body: &Body) -> &Group {
        match body.size_hint().upper() {
            Some(length) if length <= SMALL_BODY => &self.small,
            _ => &self.large,
        }
    }

    async fn read(&self, body: Body) -> Result<Bytes, AppError> {
        to_bytes(body, self.largest_body).await.map_err(|error| {
            let cause = error
                .source()
                .and_then(|cause| cause.downcast_ref::<LengthLimitError>());
            if cause.is_some() {
                AppError::PayloadTooLarge
            } else {
                AppError::bad_request("invalid_request")
            }
        })
    }
}

/// Reads the body and then runs the request, each with a place. The health
/// addresses need none: a busy copy is not a broken one.
pub(super) async fn take_a_place(
    State(places): State<Arc<Places>>,
    request: Request,
    next: Next,
) -> Response {
    if is_health_path(request.uri().path()) {
        return next.run(request).await;
    }
    let (mut parts, body) = request.into_parts();
    if body.is_end_stream() {
        let working = places.small.work().await;
        parts.extensions.insert(Arc::clone(&working));
        return next.run(Request::from_parts(parts, body)).await;
    }
    if usize::try_from(body.size_hint().lower()).map_or(true, |length| length > places.largest_body)
    {
        return AppError::PayloadTooLarge.into_response();
    }
    let group = places.group_of(&body);
    let _arriving = group.arriving.acquire().await;
    let body = match places.read(body).await {
        Ok(body) => body,
        Err(error) => return error.into_response(),
    };
    let working = group.work().await;
    parts.extensions.insert(Arc::clone(&working));
    next.run(Request::from_parts(parts, Body::from(body))).await
}

#[cfg(test)]
mod tests {
    use std::{
        convert::Infallible,
        io::Write as _,
        net::{SocketAddr, TcpStream},
        sync::Arc,
        time::Duration,
    };

    use axum::{
        Router,
        body::{Body, Bytes},
        middleware,
        routing::any,
    };
    use http::{Request, StatusCode};
    use tokio::sync::Semaphore;
    use tower::ServiceExt as _;

    use super::{Group, Places, take_a_place};

    type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

    const LARGEST: usize = 1024 * 1024;

    fn group(arriving: usize, working: usize) -> Group {
        Group {
            arriving: Semaphore::new(arriving),
            working: Arc::new(Semaphore::new(working)),
        }
    }

    /// Places for 20 small and 3 large bodies, on a real connection too.
    async fn app() -> Result<(Router, SocketAddr)> {
        let places = Places {
            small: group(20, 2),
            large: group(3, 2),
            largest_body: LARGEST,
        };
        let app = Router::new()
            .route(
                "/",
                any(|body: Bytes| async move { body.len().to_string() }),
            )
            .layer(middleware::from_fn_with_state(
                Arc::new(places),
                take_a_place,
            ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let served = app.clone();
        tokio::spawn(async move {
            let _ = axum::serve(listener, served).await;
        });
        Ok((app, address))
    }

    /// Starts `count` uploads of `length` bytes and never finishes them.
    async fn leave_open(
        address: SocketAddr,
        count: usize,
        length: usize,
    ) -> Result<Vec<TcpStream>> {
        let mut open = Vec::new();
        for _ in 0..count {
            let mut connection = TcpStream::connect(address)?;
            write!(
                connection,
                "POST / HTTP/1.1\r\nhost: hook\r\ncontent-length: {length}\r\n\r\nstart"
            )?;
            open.push(connection);
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        Ok(open)
    }

    /// The answer, or `None` while the request waits for a place.
    async fn send(app: &Router, body: impl Into<Body>) -> Result<Option<StatusCode>> {
        let answer = app.clone().oneshot(Request::post("/").body(body.into())?);
        match tokio::time::timeout(Duration::from_millis(500), answer).await {
            Ok(response) => Ok(Some(response?.status())),
            Err(_waiting) => Ok(None),
        }
    }

    #[tokio::test]
    async fn uploads_that_never_end_do_not_stop_small_requests() -> Result<()> {
        let (app, address) = app().await?;
        let large = leave_open(address, 8, LARGEST).await?;
        let small = leave_open(address, 10, 200).await?;

        assert_eq!(send(&app, Body::empty()).await?, Some(StatusCode::OK));
        assert_eq!(send(&app, "{}").await?, Some(StatusCode::OK));
        assert_eq!(send(&app, vec![0_u8; 200_000]).await?, None);

        // The places of senders that gave up are free again.
        drop((large, small));
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(send(&app, vec![0_u8; 200_000]).await?, Some(StatusCode::OK));
        Ok(())
    }

    #[tokio::test]
    async fn requests_without_a_body_wait_for_no_upload() -> Result<()> {
        let (app, address) = app().await?;
        let _open = leave_open(address, 25, 200).await?;
        assert_eq!(send(&app, "{}").await?, None);
        assert_eq!(send(&app, Body::empty()).await?, Some(StatusCode::OK));
        Ok(())
    }

    #[tokio::test]
    async fn a_body_past_the_limit_is_refused_with_and_without_a_length() -> Result<()> {
        let (app, _) = app().await?;
        let too_large = vec![0_u8; LARGEST + 1];
        assert_eq!(
            send(&app, too_large.clone()).await?,
            Some(StatusCode::PAYLOAD_TOO_LARGE)
        );
        let pieces = futures::stream::iter([Ok::<_, Infallible>(Bytes::from(too_large))]);
        assert_eq!(
            send(&app, Body::from_stream(pieces)).await?,
            Some(StatusCode::PAYLOAD_TOO_LARGE)
        );
        Ok(())
    }
}
