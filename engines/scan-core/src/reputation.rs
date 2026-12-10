//! Web protection: a signed list of domains known to serve malware or phishing.
//!
//! Content of a `reputation` package (JSON):
//! `{"format": 1, "sources": [{"name": "...", "url": "...", "licence": "..."}], "domains": ["evil.example", ...],
//!   "trackers": ["tracker.example", ...]}`
//!
//! `trackers` (optional) are tracking/analytics servers for the anti-tracker; agents that predate it
//! ignore the field.
//!
//! The list is only accepted from a signed envelope. Every entry is re-validated here, so a feed
//! problem cannot turn into an injection into the Windows hosts file (no spaces, comments, IP
//! addresses or wildcards) or block a service Windows itself depends on.

use std::collections::BTreeSet;

use serde::Deserialize;

use crate::error::{Error, Result};

/// Upper bound on entries: the Windows DNS client reads the whole hosts file, and very large files
/// slow name resolution for every program.
pub const MAX_DOMAINS: usize = 150_000;

/// Upper bound on tracker entries (tracker lists are a few thousand host names).
pub const MAX_TRACKERS: usize = 60_000;

/// Domains (and their subdomains) that are never blocked: operating-system, update and certificate
/// services whose loss would break Windows, updates or HTTPS for everything.
const PROTECTED_SUFFIXES: &[&str] = &[
    "microsoft.com",
    "windows.com",
    "windows.net",
    "windowsupdate.com",
    "microsoftonline.com",
    "live.com",
    "office.com",
    "office.net",
    "office365.com",
    "msftconnecttest.com",
    "msftncsi.com",
    "msn.com",
    "bing.com",
    "azureedge.net",
    "digicert.com",
    "letsencrypt.org",
    "lencr.org",
    "globalsign.com",
    "sectigo.com",
    "verisign.com",
    "google.com",
    "googleapis.com",
    "gstatic.com",
    "apple.com",
    "icloud.com",
    "mozilla.org",
    "mozilla.net",
    "cloudflare.com",
    "nist.gov",
];

/// Shared hosting front doors: one tenant's malware must not block everyone's files.
/// (Individual tenant subdomains of these, such as `bad-bucket.s3.amazonaws.com`, can still be listed.)
const SHARED_EXACT: &[&str] = &[
    "github.com",
    "www.github.com",
    "raw.githubusercontent.com",
    "objects.githubusercontent.com",
    "gist.githubusercontent.com",
    "gitlab.com",
    "bitbucket.org",
    "amazonaws.com",
    "s3.amazonaws.com",
    "dropbox.com",
    "www.dropbox.com",
    "dl.dropboxusercontent.com",
    "discord.com",
    "discordapp.com",
    "cdn.discordapp.com",
    "media.discordapp.net",
    "drive.google.com",
    "docs.google.com",
    "1drv.ms",
    "onedrive.live.com",
    "sharepoint.com",
    "blob.core.windows.net",
    "web.core.windows.net",
    "pages.dev",
    "workers.dev",
    "netlify.app",
    "vercel.app",
    "herokuapp.com",
    "onrender.com",
    "firebaseapp.com",
    "web.app",
    "appspot.com",
    "facebook.com",
    "www.facebook.com",
    "youtube.com",
    "www.youtube.com",
    "twitter.com",
    "x.com",
    "t.me",
    "telegram.org",
    "whatsapp.com",
    "linkedin.com",
    "wikipedia.org",
    "amazon.com",
    "www.amazon.com",
    "yahoo.com",
    "mediafire.com",
    "www.mediafire.com",
    "mega.nz",
    "pastebin.com",
    "bit.ly",
    "tinyurl.com",
    "archive.org",
];

#[derive(Deserialize)]
struct Content {
    format: u32,
    domains: Vec<String>,
    #[serde(default)]
    trackers: Vec<String>,
}

/// A validated, de-duplicated, sorted domain blocklist.
#[derive(Debug, Clone)]
pub struct DomainBlocklist {
    version: u64,
    domains: Vec<String>,
    trackers: Vec<String>,
}

impl DomainBlocklist {
    /// Parses package content. Invalid or protected entries are dropped (and counted), not fatal:
    /// one bad line in a feed must not stop the rest of the protection from updating.
    pub fn from_content(version: u64, content: &str) -> Result<Self> {
        let c: Content = serde_json::from_str(content)
            .map_err(|e| Error::Invalid(format!("reputation: {e}")))?;
        if c.format != 1 {
            return Err(Error::Invalid(format!(
                "reputation: unsupported format {}",
                c.format
            )));
        }
        if c.domains.len() > MAX_DOMAINS {
            return Err(Error::Invalid(format!(
                "reputation: {} domains exceeds the limit of {MAX_DOMAINS}",
                c.domains.len()
            )));
        }
        if c.trackers.len() > MAX_TRACKERS {
            return Err(Error::Invalid(format!(
                "reputation: {} trackers exceeds the limit of {MAX_TRACKERS}",
                c.trackers.len()
            )));
        }
        let set: BTreeSet<String> = c
            .domains
            .iter()
            .filter_map(|d| normalise(d))
            .filter(|d| !is_protected(d))
            .collect();
        let trackers: BTreeSet<String> = c
            .trackers
            .iter()
            .filter_map(|d| normalise(d))
            .filter(|d| !is_protected(d) && !set.contains(d))
            .collect();
        if set.is_empty() {
            return Err(Error::Invalid(
                "reputation: no valid domains in package".into(),
            ));
        }
        Ok(Self {
            version,
            domains: set.into_iter().collect(),
            trackers: trackers.into_iter().collect(),
        })
    }

    pub fn version(&self) -> u64 {
        self.version
    }

    pub fn domains(&self) -> &[String] {
        &self.domains
    }

    /// Tracking servers for the anti-tracker (empty for packages without a `trackers` list).
    pub fn trackers(&self) -> &[String] {
        &self.trackers
    }

    /// True when `host` or one of its parent domains is listed.
    pub fn is_blocked(&self, host: &str) -> bool {
        let Some(h) = normalise(host) else {
            return false;
        };
        let mut rest = h.as_str();
        loop {
            if self
                .domains
                .binary_search_by(|d| d.as_str().cmp(rest))
                .is_ok()
            {
                return true;
            }
            match rest.find('.') {
                Some(i) if rest[i + 1..].contains('.') => rest = &rest[i + 1..],
                _ => return false,
            }
        }
    }
}

/// Lower-cases and validates a DNS name: letters, digits and hyphens in dot-separated labels, an
/// alphabetic top-level label (so IP addresses never pass), at most 253 characters.
pub fn normalise(raw: &str) -> Option<String> {
    let d = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if d.len() < 4 || d.len() > 253 || !d.contains('.') {
        return None;
    }
    let labels: Vec<&str> = d.split('.').collect();
    for l in &labels {
        if l.is_empty()
            || l.len() > 63
            || l.starts_with('-')
            || l.ends_with('-')
            || !l
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return None;
        }
    }
    let tld = labels.last()?;
    if tld.len() < 2 || !tld.bytes().all(|b| b.is_ascii_lowercase()) {
        return None;
    }
    if d == "localhost" || d.ends_with(".localhost") || d.ends_with(".local") {
        return None;
    }
    Some(d)
}

fn is_protected(d: &str) -> bool {
    SHARED_EXACT.contains(&d)
        || PROTECTED_SUFFIXES.iter().any(|p| {
            d == *p
                || (d.len() > p.len()
                    && d.ends_with(p)
                    && d.as_bytes()[d.len() - p.len() - 1] == b'.')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(domains: &[&str]) -> Result<DomainBlocklist> {
        DomainBlocklist::from_content(
            7,
            &serde_json::json!({"format": 1, "domains": domains}).to_string(),
        )
    }

    #[test]
    fn validates_and_deduplicates() {
        let l = list(&[
            "Evil.Example.com.",
            "evil.example.com",
            "1.2.3.4",
            "bad host.com",
            "x.com\n127.0.0.1 google.com",
            "-bad.com",
            "ok-site.net",
            "localhost",
            "a.b",
            "phish.xn--p1ai",
        ])
        .unwrap();
        assert_eq!(l.domains(), ["evil.example.com", "ok-site.net"]);
        assert_eq!(l.version(), 7);
    }

    #[test]
    fn never_blocks_protected_services() {
        let l = list(&[
            "microsoft.com",
            "download.windowsupdate.com",
            "raw.githubusercontent.com",
            "github.com",
            "evil-bucket.s3.amazonaws.com",
            "notmicrosoft.com",
            "malware.example",
        ])
        .unwrap();
        assert_eq!(
            l.domains(),
            [
                "evil-bucket.s3.amazonaws.com",
                "malware.example",
                "notmicrosoft.com"
            ]
        );
    }

    #[test]
    fn matches_subdomains_of_listed_domains_only() {
        let l = list(&["malware.example", "phish.co.uk"]).unwrap();
        assert!(l.is_blocked("malware.example"));
        assert!(l.is_blocked("cdn.MALWARE.example"));
        assert!(!l.is_blocked("example"));
        assert!(!l.is_blocked("notmalware.example"));
        assert!(l.is_blocked("login.phish.co.uk"));
        assert!(!l.is_blocked("co.uk"));
    }

    #[test]
    fn rejects_bad_packages() {
        assert!(list(&["1.2.3.4"]).is_err());
        assert!(
            DomainBlocklist::from_content(1, r#"{"format": 2, "domains": ["a.com"]}"#).is_err()
        );
        let too_many: Vec<String> = (0..=MAX_DOMAINS).map(|i| format!("d{i}.com")).collect();
        let refs: Vec<&str> = too_many.iter().map(String::as_str).collect();
        assert!(list(&refs).is_err());
    }

    #[test]
    fn trackers_are_optional_validated_and_separate() {
        let old =
            DomainBlocklist::from_content(1, r#"{"format":1,"domains":["evil.example"]}"#).unwrap();
        assert!(old.trackers().is_empty());
        let l = DomainBlocklist::from_content(
            2,
            r#"{"format":1,"domains":["evil.example"],"trackers":["metrics.tracker.example","evil.example","bad host","update.microsoft.com","1.2.3.4"]}"#,
        )
        .unwrap();
        assert_eq!(l.trackers(), ["metrics.tracker.example"]);
        assert_eq!(l.domains(), ["evil.example"]);
    }
}
