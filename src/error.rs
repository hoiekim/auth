//! How a request fails: a refusal a handler chose, in the one error shape of
//! docs/DESIGN.md §7.7, or anything else, which becomes a 500 and is logged
//! by a name only.

use crate::http::{error_response, Response};

/// A refusal a handler raises; the router turns it into the error response.
#[derive(Debug, Clone)]
pub struct HttpError {
    pub status: u16,
    pub code: &'static str,
    pub description: String,
    pub headers: Vec<(String, String)>,
}

impl HttpError {
    pub fn new(status: u16, code: &'static str, description: impl Into<String>) -> HttpError {
        HttpError { status, code, description: description.into(), headers: Vec::new() }
    }

    pub fn with(status: u16, code: &'static str, description: impl Into<String>, headers: Vec<(String, String)>) -> HttpError {
        HttpError { status, code, description: description.into(), headers }
    }

    pub fn response(&self) -> Response {
        error_response(self.status, self.code, &self.description, &self.headers)
    }
}

#[derive(Debug)]
pub enum Error {
    Http(HttpError),
    Db(hoie_database_client::DbError),
    /// A signing key whose stored public half can't be used, by its kid
    /// (which is public).
    UnreadableKey(String),
    /// Anything else, by the name it is logged under.
    Other(&'static str),
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    /// The name a log line carries. Never the message: it can quote a query,
    /// a token or a connection string (§9.3).
    pub fn name(&self) -> &'static str {
        match self {
            Error::Http(_) => "HttpError",
            Error::Db(_) => "DatabaseError",
            Error::UnreadableKey(_) => "UnreadableKeyError",
            Error::Other(name) => name,
        }
    }

    /// A unique-index violation, optionally of one index.
    pub fn is_unique_violation(&self, index: Option<&str>) -> bool {
        let Error::Db(e) = self else { return false };
        e.code == hoie_database_client::ErrorCode::UniqueViolation && index.is_none_or(|i| e.violates(i))
    }

    /// Whether the failure is a transient loss of reachability to the
    /// database (a dropped connection or a restarting server), as opposed to
    /// a query, schema, credential or storage error.
    pub fn is_transient_db(&self) -> bool {
        matches!(self, Error::Db(e) if matches!(e.code, hoie_database_client::ErrorCode::Connection | hoie_database_client::ErrorCode::Unavailable))
    }

    pub fn http_status(&self) -> Option<u16> {
        match self {
            Error::Http(e) => Some(e.status),
            _ => None,
        }
    }
}

impl From<HttpError> for Error {
    fn from(e: HttpError) -> Error {
        Error::Http(e)
    }
}

impl From<hoie_database_client::DbError> for Error {
    fn from(e: hoie_database_client::DbError) -> Error {
        Error::Db(e)
    }
}

/// `throw new HttpError(...)`.
macro_rules! bail {
    ($status:expr, $code:expr, $($arg:tt)*) => {
        return Err($crate::error::Error::Http($crate::error::HttpError::new($status, $code, format!($($arg)*))))
    };
}
pub(crate) use bail;

pub fn http(status: u16, code: &'static str, description: impl Into<String>) -> Error {
    Error::Http(HttpError::new(status, code, description))
}
