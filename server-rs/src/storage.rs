//! Object storage for attachments: MinIO / S3, or memory (tests).

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::Mutex;

use async_trait_shim::BoxFuture;
use bytes::Bytes;
use futures_util::Stream;
use s3::creds::Credentials;
use s3::error::S3Error;
use s3::{Bucket, BucketConfiguration, Region};
use tokio::io::{AsyncRead, AsyncReadExt};

#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("storage: object not found")]
    NotFound,
    /// The reader did not provide exactly the declared size.
    #[error("storage: size mismatch")]
    SizeMismatch,
    /// The reader failed (e.g. the client body exceeded its limit or broke off).
    #[error("storage: reading the upload failed: {0}")]
    Read(std::io::Error),
    #[error("storage: {0}")]
    Backend(String),
}

pub type ByteStream = Pin<Box<dyn Stream<Item = Result<Bytes, std::io::Error>> + Send>>;

/// Minimal streaming object store.
pub trait Store: Send + Sync {
    /// Stores exactly `size` bytes read from `r` under `key`. If `r` yields fewer bytes,
    /// `SizeMismatch` is returned and nothing is left behind. Bytes beyond `size` are not read.
    fn put<'a>(
        &'a self,
        key: &'a str,
        r: Pin<Box<dyn AsyncRead + Send + 'a>>,
        size: u64,
    ) -> BoxFuture<'a, Result<(), StorageError>>;
    /// Opens the object and returns its content stream and size.
    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(ByteStream, u64), StorageError>>;
    /// The bytes `start..end` (end exclusive) of an object of at least `end` bytes, read in
    /// pieces of at most [`RANGE_PIECE`]: never the whole of a large range in memory.
    fn get_range(&self, key: &str, start: u64, end: u64) -> ByteStream;
    /// Removes the object; a missing object is not an error.
    fn delete<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(), StorageError>>;
}

pub mod async_trait_shim {
    pub type BoxFuture<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;
}

/// Uploads up to this size are buffered in memory; larger ones are spooled to a temp file
/// (S3 needs a known, replayable body).
const MEMORY_SPOOL_LIMIT: u64 = 32 << 20;

/// How much of a range is asked of the storage service at a time.
const RANGE_PIECE: u64 = 4 << 20;

/// Reads exactly `size` bytes; fewer means SizeMismatch.
async fn read_exact_all(
    r: &mut (dyn AsyncRead + Send + Unpin),
    size: u64,
) -> Result<Vec<u8>, StorageError> {
    let mut buf = Vec::with_capacity(size.min(MEMORY_SPOOL_LIMIT) as usize);
    let mut limited = r.take(size);
    limited
        .read_to_end(&mut buf)
        .await
        .map_err(StorageError::Read)?;
    if buf.len() as u64 != size {
        return Err(StorageError::SizeMismatch);
    }
    Ok(buf)
}

/// How many times one call to the storage service is made before giving up.
const ATTEMPTS: u32 = 3;
/// The wait before the second attempt; each later wait is four times longer.
const FIRST_WAIT: std::time::Duration = std::time::Duration::from_millis(250);

/// An HTTP status that may well be different on the next attempt. (Not 507: a service that is
/// out of room stays so.)
fn passing_status(code: u16) -> bool {
    (code >= 500 && code != 507) || code == 429 || code == 408
}

/// A failure of the service or of the network on the way to it, not of the request itself.
fn passing_error(e: &S3Error) -> bool {
    match e {
        S3Error::HttpFailWithBody(code, _) => passing_status(*code),
        S3Error::HttpFail | S3Error::Reqwest(_) | S3Error::Io(_) => true,
        _ => false,
    }
}

/// Runs `op` again, after a short wait, while `again` says its outcome is a passing failure;
/// the last outcome is returned as it is.
async fn with_retry<T, E, F, Fut>(what: &str, again: impl Fn(&Result<T, E>) -> bool, mut op: F) -> Result<T, E>
where
    E: std::fmt::Display,
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, E>>,
{
    let mut wait = FIRST_WAIT;
    let mut attempt = 1;
    loop {
        let out = op().await;
        if attempt >= ATTEMPTS || !again(&out) {
            return out;
        }
        match &out {
            Err(e) => tracing::warn!(error = %e, attempt, "object storage: {what} failed, trying again"),
            Ok(_) => tracing::warn!(attempt, "object storage: {what} refused, trying again"),
        }
        tokio::time::sleep(wait).await;
        wait *= 4;
        attempt += 1;
    }
}

/// `with_retry` for calls whose answer is an HTTP status.
async fn retry_status<F, Fut>(what: &str, op: F) -> Result<u16, S3Error>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<u16, S3Error>>,
{
    with_retry(
        what,
        |out| match out {
            Ok(code) => passing_status(*code),
            Err(e) => passing_error(e),
        },
        op,
    )
    .await
}

pub struct Minio {
    bucket: Box<Bucket>,
}

impl Minio {
    /// Connects and creates the bucket if needed.
    pub async fn connect(
        endpoint: &str,
        access: &str,
        secret: &str,
        bucket: &str,
        use_ssl: bool,
        region: &str,
    ) -> Result<Minio, String> {
        let scheme = if use_ssl { "https" } else { "http" };
        let region = Region::Custom {
            region: if region.is_empty() {
                "us-east-1".into()
            } else {
                region.into()
            },
            endpoint: format!("{scheme}://{endpoint}"),
        };
        let creds = Credentials::new(Some(access), Some(secret), None, None, None)
            .map_err(|e| e.to_string())?;
        let b = Bucket::new(bucket, region.clone(), creds.clone())
            .map_err(|e| e.to_string())?
            .with_path_style();
        // Listing one object tells whether the bucket is there. (Not `exists()`: it lists all
        // the buckets of the account, which a key limited to one bucket may not do and whose
        // answer some services, Backblaze B2 among them, give in another shape.)
        let missing = match b.list_page(String::new(), None, None, None, Some(1)).await {
            Ok((_, code)) if (200..300).contains(&code) => false,
            Ok((_, 404)) => true,
            Ok((_, code)) => return Err(format!("minio bucket check: HTTP {code}")),
            Err(e) => {
                // A missing bucket also lands here: MinIO answers 404 with an `<Error>` body,
                // which the client then fails to read as a listing ("missing field `Name`").
                let msg = e.to_string();
                if !(msg.contains("NoSuchBucket") || msg.contains("404") || msg.contains("missing field")) {
                    return Err(format!("minio bucket check: {msg}"));
                }
                true
            }
        };
        if missing {
            if let Err(e) =
                Bucket::create_with_path_style(bucket, region, creds, BucketConfiguration::default()).await
            {
                // Another instance may have created it concurrently.
                if b.list_page(String::new(), None, None, None, Some(1)).await.is_err() {
                    return Err(format!("minio make bucket: {e}"));
                }
            }
        }
        Ok(Minio { bucket: b })
    }
}

impl Store for Minio {
    fn put<'a>(
        &'a self,
        key: &'a str,
        mut r: Pin<Box<dyn AsyncRead + Send + 'a>>,
        size: u64,
    ) -> BoxFuture<'a, Result<(), StorageError>> {
        Box::pin(async move {
            let path = format!("/{key}");
            let result = if size <= MEMORY_SPOOL_LIMIT {
                let buf = read_exact_all(&mut r, size).await?;
                let (bucket, path, buf) = (&self.bucket, &path, &buf);
                retry_status("put object", || async move {
                    bucket
                        .put_object_with_content_type(path, buf, "application/octet-stream")
                        .await
                        .map(|resp| resp.status_code())
                })
                .await
            } else {
                // Local temp-file failures (e.g. disk full) are storage failures (503), not
                // client read errors.
                let local = |e: std::io::Error| StorageError::Backend(format!("spool upload: {e}"));
                let tmp = tempfile::NamedTempFile::new().map_err(local)?;
                let mut f = tokio::fs::File::from_std(tmp.reopen().map_err(local)?);
                let mut limited = (&mut r).take(size);
                let mut buf = vec![0u8; 64 << 10];
                let mut n: u64 = 0;
                loop {
                    let k = limited.read(&mut buf).await.map_err(StorageError::Read)?;
                    if k == 0 {
                        break;
                    }
                    tokio::io::AsyncWriteExt::write_all(&mut f, &buf[..k]).await.map_err(local)?;
                    n += k as u64;
                }
                tokio::io::AsyncWriteExt::flush(&mut f).await.map_err(local)?;
                if n != size {
                    return Err(StorageError::SizeMismatch);
                }
                drop(f);
                // The spooled file is read again from its start on every attempt.
                let (bucket, path, spooled) = (&self.bucket, &path, tmp.path());
                retry_status("put object", || async move {
                    let mut f = tokio::fs::File::open(spooled).await?;
                    bucket
                        .put_object_stream_with_content_type(&mut f, path, "application/octet-stream")
                        .await
                        .map(|resp| resp.status_code())
                })
                .await
            };
            match result {
                Ok(code) if (200..300).contains(&code) => Ok(()),
                Ok(code) => {
                    let _ = self.bucket.delete_object(&path).await;
                    Err(StorageError::Backend(format!("put object: HTTP {code}")))
                }
                Err(e) => {
                    let _ = self.bucket.delete_object(&path).await;
                    Err(StorageError::Backend(e.to_string()))
                }
            }
        })
    }

    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(ByteStream, u64), StorageError>> {
        Box::pin(async move {
            let path = format!("/{key}");
            let (bucket, path) = (&self.bucket, &path);
            let head = with_retry(
                "head object",
                |out| match out {
                    Ok((_, code)) => passing_status(*code),
                    Err(e) => passing_error(e),
                },
                || async move { bucket.head_object(path).await },
            )
            .await;
            let size = match head {
                Ok((head, 200)) => head.content_length.unwrap_or(0).max(0) as u64,
                Ok((_, 404)) => return Err(StorageError::NotFound),
                Ok((_, code)) => {
                    return Err(StorageError::Backend(format!("head object: HTTP {code}")))
                }
                Err(e) => {
                    let msg = e.to_string();
                    if msg.contains("404") {
                        return Err(StorageError::NotFound);
                    }
                    return Err(StorageError::Backend(msg));
                }
            };
            // Only opening the object is tried again: once its bytes are on their way to the
            // client, a break is the client's to resume.
            let resp = with_retry(
                "get object",
                |out: &Result<s3::request::ResponseDataStream, S3Error>| match out {
                    Ok(resp) => passing_status(resp.status_code),
                    Err(e) => passing_error(e),
                },
                || async move { bucket.get_object_stream(path).await },
            )
            .await
            .map_err(|e| StorageError::Backend(e.to_string()))?;
            if !(200..300).contains(&resp.status_code) && resp.status_code != 404 {
                return Err(StorageError::Backend(format!("get object: HTTP {}", resp.status_code)));
            }
            if resp.status_code == 404 {
                return Err(StorageError::NotFound);
            }
            use futures_util::StreamExt;
            // The response is itself the stream of the body's chunks.
            let stream = resp
                .map(|r| r.map_err(|e| std::io::Error::other(e.to_string())));
            Ok((Box::pin(stream) as ByteStream, size))
        })
    }

    fn get_range(&self, key: &str, start: u64, end: u64) -> ByteStream {
        let bucket = self.bucket.clone();
        let path = format!("/{key}");
        Box::pin(futures_util::stream::try_unfold(start, move |at| {
            let (bucket, path) = (bucket.clone(), path.clone());
            async move {
                if at >= end {
                    return Ok(None);
                }
                let last = end.min(at + RANGE_PIECE) - 1; // inclusive, as in the header
                let (bucket, path) = (&bucket, &path);
                let resp = with_retry(
                    "get object range",
                    |out: &Result<s3::request::ResponseData, S3Error>| match out {
                        Ok(resp) => passing_status(resp.status_code()),
                        Err(e) => passing_error(e),
                    },
                    || async move { bucket.get_object_range(path, at, Some(last)).await },
                )
                .await
                .map_err(|e| std::io::Error::other(e.to_string()))?;
                let piece = resp.bytes().clone();
                // Anything but exactly these bytes would shift the rest of the file.
                if resp.status_code() != 206 || piece.len() as u64 != last + 1 - at {
                    return Err(std::io::Error::other(format!("get object range: HTTP {}, {} bytes", resp.status_code(), piece.len())));
                }
                Ok(Some((piece, last + 1)))
            }
        }))
    }

    fn delete<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(), StorageError>> {
        Box::pin(async move {
            let (bucket, path) = (&self.bucket, &format!("/{key}"));
            let out = retry_status("delete object", || async move {
                bucket.delete_object(path).await.map(|r| r.status_code())
            })
            .await;
            match out {
                Ok(code) if (200..300).contains(&code) || code == 404 => Ok(()),
                Ok(code) => Err(StorageError::Backend(format!("delete object: HTTP {code}"))),
                Err(e) => Err(StorageError::Backend(e.to_string())),
            }
        })
    }
}

/// In-memory store for tests.
#[derive(Default)]
pub struct Memory {
    objects: Mutex<HashMap<String, Vec<u8>>>,
}

impl Store for Memory {
    fn put<'a>(
        &'a self,
        key: &'a str,
        mut r: Pin<Box<dyn AsyncRead + Send + 'a>>,
        size: u64,
    ) -> BoxFuture<'a, Result<(), StorageError>> {
        Box::pin(async move {
            let buf = read_exact_all(&mut r, size).await?;
            self.objects.lock().unwrap().insert(key.to_string(), buf);
            Ok(())
        })
    }
    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(ByteStream, u64), StorageError>> {
        Box::pin(async move {
            let b = self
                .objects
                .lock()
                .unwrap()
                .get(key)
                .cloned()
                .ok_or(StorageError::NotFound)?;
            let n = b.len() as u64;
            let s = futures_util::stream::once(async move { Ok(Bytes::from(b)) });
            Ok((Box::pin(s) as ByteStream, n))
        })
    }
    fn get_range(&self, key: &str, start: u64, end: u64) -> ByteStream {
        let part = self
            .objects
            .lock()
            .unwrap()
            .get(key)
            .and_then(|b| b.get(start as usize..end as usize))
            .map(Bytes::copy_from_slice)
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound));
        Box::pin(futures_util::stream::once(async move { part }))
    }
    fn delete<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(), StorageError>> {
        Box::pin(async move {
            self.objects.lock().unwrap().remove(key);
            Ok(())
        })
    }
}

#[cfg(test)]
mod retry_tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    fn again(out: &Result<u16, String>) -> bool {
        match out {
            Ok(code) => passing_status(*code),
            Err(_) => true,
        }
    }

    #[test]
    fn which_statuses_pass() {
        for code in [500, 502, 503, 504, 429, 408] {
            assert!(passing_status(code), "{code}");
        }
        for code in [200, 204, 400, 401, 403, 404, 409, 507] {
            assert!(!passing_status(code), "{code}");
        }
        assert!(passing_error(&S3Error::HttpFailWithBody(503, String::new())));
        assert!(passing_error(&S3Error::Io(std::io::Error::other("reset"))));
        assert!(!passing_error(&S3Error::HttpFailWithBody(403, String::new())));
        assert!(!passing_error(&S3Error::MaxExpiry(1)));
    }

    #[tokio::test]
    async fn a_passing_failure_is_tried_again() {
        let calls = AtomicU32::new(0);
        let out = with_retry("test", again, || async {
            match calls.fetch_add(1, Ordering::SeqCst) {
                0 => Err("connection reset".to_string()),
                1 => Ok(503),
                _ => Ok(200),
            }
        })
        .await;
        assert_eq!(out, Ok(200));
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn it_gives_up_after_the_last_attempt() {
        let calls = AtomicU32::new(0);
        let out = with_retry("test", again, || async {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok::<u16, String>(503)
        })
        .await;
        assert_eq!(out, Ok(503));
        assert_eq!(calls.load(Ordering::SeqCst), ATTEMPTS);
    }

    #[tokio::test]
    async fn a_refusal_is_not_tried_again() {
        let calls = AtomicU32::new(0);
        let out = with_retry("test", again, || async {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok::<u16, String>(403)
        })
        .await;
        assert_eq!(out, Ok(403));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
}

#[cfg(test)]
mod s3_tests {
    use super::*;

    /// A round trip against a real S3 service (MinIO, Backblaze B2, ...): a small object (sent
    /// from memory) and one over the spool limit (sent as a stream), read back, compared and
    /// deleted. Not run by default; it needs a bucket:
    ///   S3_TEST_ENDPOINT=host[:port] S3_TEST_BUCKET=... S3_TEST_ACCESS_KEY=... \
    ///   S3_TEST_SECRET_KEY=... [S3_TEST_REGION=...] [S3_TEST_SSL=false] \
    ///   cargo test s3_round_trip -- --ignored
    #[tokio::test]
    #[ignore]
    async fn s3_round_trip() {
        use futures_util::StreamExt;
        let var = |k: &str| std::env::var(k).unwrap_or_default();
        let store = Minio::connect(
            &var("S3_TEST_ENDPOINT"),
            &var("S3_TEST_ACCESS_KEY"),
            &var("S3_TEST_SECRET_KEY"),
            &var("S3_TEST_BUCKET"),
            var("S3_TEST_SSL") != "false",
            &var("S3_TEST_REGION"),
        )
        .await
        .expect("connect");
        for size in [1234u64, MEMORY_SPOOL_LIMIT + 3 * 1024 * 1024 + 7] {
            let key = format!("selftest-{}-{size}", std::process::id());
            let data: Vec<u8> = (0..size).map(|i| (i * 31 % 251) as u8).collect();
            store.put(&key, Box::pin(std::io::Cursor::new(data.clone())), size).await.expect("put");
            let (mut stream, got_size) = store.get(&key).await.expect("get");
            assert_eq!(got_size, size);
            let mut got = Vec::with_capacity(size as usize);
            while let Some(chunk) = stream.next().await {
                got.extend_from_slice(&chunk.expect("chunk"));
            }
            assert!(got == data, "the object read back differs ({size} bytes)");
            let (from, to) = (size / 3, size - 1);
            let mut part = store.get_range(&key, from, to);
            let mut got = Vec::new();
            while let Some(chunk) = part.next().await {
                got.extend_from_slice(&chunk.expect("chunk"));
            }
            assert!(got == data[from as usize..to as usize], "a range read back differs ({size} bytes)");
            store.delete(&key).await.expect("delete");
            assert!(matches!(store.get(&key).await, Err(StorageError::NotFound)), "still there after delete");
            store.delete(&key).await.expect("deleting a missing object is not an error");
        }
    }
}
