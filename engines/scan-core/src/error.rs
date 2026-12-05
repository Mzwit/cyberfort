use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("i/o error on {path}: {source}")]
    Io {
        path: String,
        source: std::io::Error,
    },
    #[error("signature verification failed: {0}")]
    BadSignature(String),
    #[error("package rejected: {0}")]
    Rejected(String),
    #[error("invalid content: {0}")]
    Invalid(String),
    #[error("yara: {0}")]
    Yara(String),
    #[error("crypto: {0}")]
    Crypto(String),
}

pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn io_err(path: &std::path::Path) -> impl FnOnce(std::io::Error) -> Error + '_ {
    move |source| Error::Io {
        path: path.display().to_string(),
        source,
    }
}
