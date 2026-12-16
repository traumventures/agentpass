//! Which logins belong to a page: autofill offers and fills a login only on
//! the site its (signed) URL names, so a page cannot ask for the password of
//! another site.

/// Scheme and host of an address (lower case, without `www.`, user info and
/// port); `None` without a host.
pub fn origin(url: &str) -> Option<(String, String)> {
    let url = url.trim();
    let (scheme, rest) = match url.split_once("://") {
        Some((s, r)) => (s.to_ascii_lowercase(), r),
        None => (String::new(), url),
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = if authority.starts_with('[') {
        authority.split_inclusive(']').next().unwrap_or(authority)
    } else {
        authority.split(':').next().unwrap_or(authority)
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let host = host.strip_prefix("www.").unwrap_or(&host).to_owned();
    (!host.is_empty() && !host.contains(char::is_whitespace)).then_some((scheme, host))
}

/// Whether a login saved for `item_url` may be filled into `page_url`: the
/// same host or a subdomain of it (`github.com` covers `gist.github.com`,
/// not `github.com.evil.example`), and over https unless the item itself
/// names http. Pages without a host (files, data URLs) never match.
pub fn matches(item_url: &str, page_url: &str) -> bool {
    let (Some((item_scheme, item_host)), Some((page_scheme, page_host))) =
        (origin(item_url), origin(page_url))
    else {
        return false;
    };
    let scheme_ok = match page_scheme.as_str() {
        "https" => true,
        "http" => item_scheme == "http" || is_local(&page_host),
        _ => false,
    };
    scheme_ok
        && (page_host == item_host
            || page_host
                .strip_suffix(item_host.as_str())
                .is_some_and(|sub| sub.ends_with('.')))
}

fn is_local(host: &str) -> bool {
    host == "localhost" || host == "127.0.0.1" || host == "[::1]"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_site_and_subdomains_match() {
        assert!(matches(
            "https://github.com/login",
            "https://github.com/session"
        ));
        assert!(matches("github.com", "https://www.github.com/"));
        assert!(matches("https://github.com", "https://gist.github.com/x"));
        assert!(matches(
            "https://user@GitHub.com:443/",
            "https://github.com"
        ));
    }

    #[test]
    fn other_sites_and_weak_schemes_do_not() {
        assert!(!matches(
            "https://github.com",
            "https://github.com.evil.example/"
        ));
        assert!(!matches("https://github.com", "https://evilgithub.com/"));
        assert!(!matches("https://github.com", "http://github.com/"));
        assert!(!matches("https://github.com", "file:///github.com"));
        assert!(!matches("", "https://github.com"));
        assert!(!matches("https://gist.github.com", "https://github.com"));
        assert!(matches("http://router.lan", "http://router.lan/admin"));
        assert!(matches("https://localhost:8443", "http://localhost:5173"));
    }
}
