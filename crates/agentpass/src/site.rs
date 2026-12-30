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

/// Banks, brokers, payment services and card issuers: a whole label of the
/// host (`paypal.com`, `app.n26.com`) or a word of the item's name.
const FINANCE: &[&str] = &[
    "adyen",
    "alipay",
    "americanexpress",
    "amex",
    "barclaycard",
    "barclays",
    "binance",
    "bitpanda",
    "bunq",
    "capitalone",
    "cashapp",
    "chase",
    "citi",
    "coinbase",
    "comdirect",
    "degiro",
    "dkb",
    "etoro",
    "fidelity",
    "finanzen",
    "finom",
    "flatex",
    "fyrst",
    "giropay",
    "gocardless",
    "holvi",
    "hsbc",
    "ing",
    "interactivebrokers",
    "justtrade",
    "klarna",
    "kontist",
    "kraken",
    "ledger",
    "mastercard",
    "mollie",
    "monzo",
    "n26",
    "paydirekt",
    "payoneer",
    "paypal",
    "paysafecard",
    "pleo",
    "qonto",
    "revolut",
    "robinhood",
    "scalable",
    "schwab",
    "skrill",
    "smartbroker",
    "stripe",
    "sumup",
    "traderepublic",
    "transferwise",
    "venmo",
    "visa",
    "wero",
    "wise",
];

/// Parts that name a bank or a payment page inside a longer label
/// (`deutsche-bank`, `sparkasse-musterstadt`, `onlinebanking`).
const FINANCE_PARTS: &[&str] = &[
    "banking",
    "bausparkasse",
    "kreditkarte",
    "raiffeisen",
    "sparkasse",
    "volksbank",
];

/// Whether a login looks like a bank, broker or payment account. Those stay
/// closed to agents unless a person names them. Only a default: the words
/// cannot know every bank, so what gets opened is always listed.
pub fn is_finance(url: &str, name: &str) -> bool {
    let host = origin(url).map(|(_, h)| h).unwrap_or_default();
    // The country or company ending says nothing (`ing.de`, but not `x.ing`),
    // except the one only banks can register.
    let (labels, ending) = host.rsplit_once('.').unwrap_or((host.as_str(), ""));
    ending == "bank"
        || labels.split('.').any(finance_word)
        || name
            .split(|c: char| !c.is_alphanumeric() && c != '-')
            .any(finance_word)
}

fn finance_word(word: &str) -> bool {
    let word = word.to_lowercase();
    let bank = |w: &str| {
        w.starts_with("bank")
            || (w.ends_with("bank")
                && !["databank", "datenbank", "powerbank"]
                    .iter()
                    .any(|n| w.ends_with(n)))
    };
    FINANCE_PARTS.iter().any(|p| word.contains(p))
        || bank(&word)
        || word
            .split(['-', '_'])
            .any(|w| FINANCE.contains(&w) || bank(w))
        || FINANCE.contains(&word.replace(['-', '_'], "").as_str())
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

    #[test]
    fn banks_and_payment_services_are_finance() {
        for (url, name) in [
            ("https://www.paypal.com/signin", "PayPal"),
            ("https://app.n26.com", "x"),
            ("https://www.ing.de", "x"),
            ("https://meine.deutsche-bank.de/", "x"),
            ("https://www.sparkasse-musterstadt.de", "x"),
            ("https://banking.example.de", "x"),
            ("https://www.commerzbank.de", "x"),
            ("https://bankofexample.com", "x"),
            ("https://login.example.bank", "x"),
            ("https://dashboard.stripe.com", "x"),
            ("https://trade-republic.example", "x"),
            ("https://login.example.com", "Personal/Trade-Republic"),
            ("", "Example-Bank/login"),
        ] {
            assert!(is_finance(url, name), "{url} {name}");
        }
    }

    #[test]
    fn other_sites_are_not_finance() {
        for (url, name) in [
            ("https://github.com", "Personal/github.com"),
            ("https://www.amazon.de", "Personal/Amazon"),
            ("https://accounts.google.com", "Google"),
            ("https://hosting.example.com", "Hosting"),
            ("https://shop.example.ing", "Shopping"),
            ("https://datenbank.example.de", "Datenbank"),
            ("https://chat.example.com", "purchase"),
            ("", ""),
        ] {
            assert!(!is_finance(url, name), "{url} {name}");
        }
    }
}
