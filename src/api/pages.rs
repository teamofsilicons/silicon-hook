//! How much memory the answers with saved requests take in one copy.
//!
//! A saved request can be 1 MiB, and JSON may write it six times as long. An
//! answer stays in memory until its caller has read it, so a few slow callers
//! could fill a pod. That is why all these answers share one amount of memory,
//! and a request waits until there is room for its answer. An account has only a
//! few answers at a time and a limited time to read each one, so nobody holds up
//! the others.

use std::{
    collections::{HashMap, VecDeque},
    io::{self, Write},
    mem,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard, PoisonError, Weak},
    task::{Context, Poll},
    time::Duration,
};

use axum::{
    body::{Body, Bytes},
    response::{IntoResponse as _, Response},
};
use futures::Stream;
use http::header;
use serde::Serialize;
use tokio::{
    sync::{AcquireError, OwnedSemaphorePermit, Semaphore},
    task::JoinHandle,
};

use super::places::Working;
use crate::{application::HistoryPage, domain::AccountUuid, error::AppError};

/// Answers are kept and sent in pieces of this size. The connection takes up to
/// 16 of them ahead, so an answer that is cut off leaves at most 256 KiB behind.
const PIECE: usize = 16 * 1024;
/// All answers together: 48 MiB, counted in pieces.
const MEMORY: usize = 48 * 1024 * 1024 / PIECE;
/// What one answer needs while it is built: 12 MiB for a page of 4 MiB from the
/// database, the same again as JSON, and one request more on each side.
const BUILDING: u32 = 768;
/// Answers one account has at a time. Its next request waits for its own answers
/// and for nobody else's.
const FOR_ONE_ACCOUNT: usize = 2;
/// Enough for a full page at 0.6 Mbit/s.
const READING_TIME: Duration = Duration::from_secs(60);

/// The memory for answers of one copy.
#[derive(Debug)]
pub(super) struct Pages {
    memory: Arc<Semaphore>,
    accounts: Mutex<HashMap<AccountUuid, Weak<Semaphore>>>,
    reading_time: Duration,
}

impl Default for Pages {
    fn default() -> Self {
        Self {
            memory: Arc::new(Semaphore::new(MEMORY)),
            accounts: Mutex::default(),
            reading_time: READING_TIME,
        }
    }
}

impl Pages {
    /// Waits until there is room for one more answer to this account. Meanwhile
    /// the request gives its place at work to others.
    pub(super) async fn room(
        &self,
        account: &AccountUuid,
        working: &Working,
    ) -> Result<Room, AppError> {
        working.leave();
        // Nothing closes these semaphores, so waiting always ends with room.
        let closed = |error: AcquireError| AppError::internal(error);
        let turn = self
            .turns_of(account)
            .acquire_owned()
            .await
            .map_err(closed)?;
        let memory = Arc::clone(&self.memory)
            .acquire_many_owned(BUILDING)
            .await
            .map_err(closed)?;
        Ok(Room {
            memory,
            turn,
            reading_time: self.reading_time,
        })
    }

    fn turns_of(&self, account: &AccountUuid) -> Arc<Semaphore> {
        let mut accounts = lock(&self.accounts);
        if let Some(turns) = accounts.get(account).and_then(Weak::upgrade) {
            return turns;
        }
        // Only accounts with an answer or a waiting request are remembered.
        accounts.retain(|_, turns| turns.strong_count() > 0);
        let turns = Arc::new(Semaphore::new(FOR_ONE_ACCOUNT));
        accounts.insert(account.clone(), Arc::downgrade(&turns));
        turns
    }
}

/// Room for one answer. It is free again when the answer is sent, cut off or
/// dropped.
#[derive(Debug)]
pub(super) struct Room {
    memory: OwnedSemaphorePermit,
    turn: OwnedSemaphorePermit,
    reading_time: Duration,
}

impl Room {
    /// Answers with a page. Each record is freed as soon as it is written.
    pub(super) fn page<Record, Item: Serialize>(
        self,
        page: HistoryPage<Record>,
        item: impl Fn(&Record) -> Item,
    ) -> Result<Response, AppError> {
        let json = page_json(page, item).map_err(AppError::internal)?;
        Ok(self.answer(json))
    }

    /// Answers with one record.
    pub(super) fn record(self, record: &impl Serialize) -> Result<Response, AppError> {
        let mut json = Json::default();
        serde_json::to_writer(&mut json, record).map_err(AppError::internal)?;
        Ok(self.answer(json))
    }

    fn answer(mut self, json: Json) -> Response {
        let (pieces, length) = json.finish();
        // Building it needed more than keeping it does.
        let spare = self.memory.num_permits().saturating_sub(pieces.len());
        drop(self.memory.split(spare));
        let unread = Arc::new(Mutex::new(Some(Unread {
            pieces,
            memory: self.memory,
            _turn: self.turn,
        })));
        let clock = tokio::spawn(cut_off(Arc::downgrade(&unread), self.reading_time));
        let answer = Answer {
            unread,
            left: length,
            clock,
        };
        (
            [
                (header::CONTENT_TYPE, "application/json".to_owned()),
                (header::CONTENT_LENGTH, length.to_string()),
            ],
            Body::from_stream(answer),
        )
            .into_response()
    }
}

fn page_json<Record, Item: Serialize>(
    page: HistoryPage<Record>,
    item: impl Fn(&Record) -> Item,
) -> io::Result<Json> {
    let mut json = Json::default();
    json.write_all(b"{\"items\":[")?;
    for (number, record) in page.items.into_iter().enumerate() {
        if number > 0 {
            json.write_all(b",")?;
        }
        serde_json::to_writer(&mut json, &item(&record))?;
    }
    json.write_all(b"],\"next_cursor\":")?;
    serde_json::to_writer(&mut json, &page.next_cursor)?;
    json.write_all(b"}")?;
    Ok(json)
}

/// JSON in pieces, so that it never has to be copied into something larger.
#[derive(Debug, Default)]
struct Json {
    full: VecDeque<Bytes>,
    last: Vec<u8>,
}

impl Json {
    fn finish(mut self) -> (VecDeque<Bytes>, usize) {
        if !self.last.is_empty() {
            self.full.push_back(self.last.into());
        }
        let length = self.full.iter().map(Bytes::len).sum();
        (self.full, length)
    }
}

impl Write for Json {
    fn write(&mut self, text: &[u8]) -> io::Result<usize> {
        let fits = text.len().min(PIECE - self.last.len());
        self.last.extend_from_slice(&text[..fits]);
        if self.last.len() == PIECE {
            self.full.push_back(mem::take(&mut self.last).into());
        }
        Ok(fits)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The part of an answer that its connection has not taken yet.
#[derive(Debug)]
struct Unread {
    pieces: VecDeque<Bytes>,
    memory: OwnedSemaphorePermit,
    _turn: OwnedSemaphorePermit,
}

/// An answer on its way. A connection that is stuck does not ask for more, so
/// the clock runs apart from it.
#[derive(Debug)]
struct Answer {
    unread: Arc<Mutex<Option<Unread>>>,
    left: usize,
    clock: JoinHandle<()>,
}

/// Frees what was not read in time. When the caller goes on reading, the
/// connection ends too early, which no client takes for a complete answer.
async fn cut_off(unread: Weak<Mutex<Option<Unread>>>, reading_time: Duration) {
    tokio::time::sleep(reading_time).await;
    let rest = unread
        .upgrade()
        .and_then(|unread| lock(&unread).take())
        .map_or(0, |unread| unread.pieces.len());
    if rest > 0 {
        tracing::warn!(
            seconds = reading_time.as_secs(),
            unread_kib = rest * PIECE / 1024,
            "an answer was cut off because the caller did not read it in time"
        );
    }
}

impl Stream for Answer {
    type Item = io::Result<Bytes>;

    fn poll_next(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let answer = self.get_mut();
        if answer.left == 0 {
            return Poll::Ready(None);
        }
        let mut unread = lock(&answer.unread);
        let next = unread.as_mut().and_then(|unread| {
            drop(unread.memory.split(1));
            unread.pieces.pop_front()
        });
        let Some(piece) = next else {
            answer.left = 0;
            return Poll::Ready(Some(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the answer was not read in time",
            ))));
        };
        answer.left = answer.left.saturating_sub(piece.len());
        if answer.left == 0 {
            *unread = None;
        }
        Poll::Ready(Some(Ok(piece)))
    }
}

impl Drop for Answer {
    fn drop(&mut self) {
        self.clock.abort();
    }
}

fn lock<T>(shared: &Mutex<T>) -> MutexGuard<'_, T> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use std::{
        io::Read as _,
        net::{SocketAddr, TcpStream},
    };

    use anyhow::{Context as _, Result};
    use axum::{Extension, Router, extract::Path, routing::get};
    use serde_json::{Value, json};

    use super::*;

    const SHORT: Duration = Duration::from_millis(1500);

    /// Serves pages of 4 MiB at `/{account}`, with room for four accounts.
    async fn serve(reading_time: Duration) -> Result<(Arc<Pages>, SocketAddr)> {
        let pages = Arc::new(Pages {
            reading_time,
            ..Pages::default()
        });
        let app = Router::new()
            .route(
                "/{account}",
                get(
                    |Extension(pages): Extension<Arc<Pages>>, Path(account): Path<String>| async move {
                        let account = AccountUuid::new(account)
                            .map_err(|_| AppError::validation("invalid_account"))?;
                        let room = pages.room(&account, &Working::default()).await?;
                        room.page(page(4, 1024 * 1024), |text| json!({"text": text}))
                    },
                ),
            )
            .layer(Extension(Arc::clone(&pages)));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Ok((pages, address))
    }

    fn page(count: usize, length: usize) -> HistoryPage<String> {
        HistoryPage {
            items: vec!["\"x".repeat(length / 2); count],
            next_cursor: Some("next".to_owned()),
        }
    }

    /// Asks for a page and doesn't read the answer.
    fn ask(address: SocketAddr, account: &str) -> Result<TcpStream> {
        let mut connection = TcpStream::connect(address)?;
        write!(
            connection,
            "GET /{account} HTTP/1.1\r\nHost: hook\r\nConnection: close\r\n\r\n"
        )?;
        Ok(connection)
    }

    /// Reads the whole answer; an answer that was cut off is an error.
    async fn read(mut connection: TcpStream) -> Result<Value> {
        tokio::task::spawn_blocking(move || {
            connection.set_read_timeout(Some(Duration::from_secs(10)))?;
            let mut answer = String::new();
            connection.read_to_string(&mut answer)?;
            let (_, json) = answer.split_once("\r\n\r\n").unwrap_or_default();
            Ok(serde_json::from_str(json)?)
        })
        .await?
    }

    async fn wait() {
        tokio::time::sleep(Duration::from_millis(300)).await;
    }

    #[tokio::test]
    async fn an_answer_is_the_same_json_as_before() -> Result<()> {
        let pages = Pages::default();
        let account = AccountUuid::new("8HV")?;
        for (count, length) in [(0, 0), (1, 10), (3, 5_460), (3, 200_000)] {
            let expected = serde_json::to_vec(&json!({
                "items": page(count, length).items, "next_cursor": "next",
            }))?;
            let room = pages.room(&account, &Working::default()).await?;
            let response = room.page(page(count, length), String::clone)?;
            assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
            assert_eq!(
                response.headers()[header::CONTENT_LENGTH],
                expected.len().to_string()
            );
            let body = axum::body::to_bytes(response.into_body(), usize::MAX).await?;
            assert!(body == expected, "{count} records of {length} bytes");
            assert_eq!(pages.memory.available_permits(), MEMORY);
        }
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn one_account_that_does_not_read_holds_up_only_itself() -> Result<()> {
        let (pages, address) = serve(READING_TIME).await?;
        let mut unread = Vec::new();
        for _ in 0..10 {
            unread.push(ask(address, "slow")?);
        }
        wait().await;
        // Two answers of 6 MiB wait to be read, and the other eight hold nothing.
        // While an answer is built it needs more, and a test build is slow.
        let taken = || (MEMORY - pages.memory.available_permits()) * PIECE;
        tokio::time::timeout(Duration::from_secs(20), async {
            while !(1..14 * 1024 * 1024).contains(&taken()) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .with_context(|| format!("{} bytes are taken", taken()))?;
        for _ in 0..5 {
            let answer = read(ask(address, "other")?).await?;
            assert_eq!(answer["items"].as_array().map(Vec::len), Some(4));
        }
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_answer_nobody_reads_is_cut_off_and_its_memory_is_free_again() -> Result<()> {
        let (pages, address) = serve(SHORT).await?;
        let mut unread = Vec::new();
        for account in ["a", "b", "c", "d", "e", "f"] {
            unread.push(ask(address, account)?);
            unread.push(ask(address, account)?);
        }
        wait().await;
        assert!(pages.memory.available_permits() < BUILDING as usize);
        // Everything is taken, so this one waits until the first are cut off.
        let answer = read(ask(address, "patient")?).await?;
        assert_eq!(answer["next_cursor"], "next");
        tokio::time::sleep(SHORT + SHORT).await;
        assert_eq!(pages.memory.available_permits(), MEMORY);
        let Some(first) = unread.into_iter().next() else {
            anyhow::bail!("nobody asked");
        };
        assert!(read(first).await.is_err(), "it must not look complete");
        assert!(lock(&pages.accounts).len() <= 7);
        Ok(())
    }
}
