//! Fork customization: breach lookup through a chain of providers with automatic fallback.
//!
//! Providers:
//! - `hibp`: the official HaveIBeenPwned v3 API (needs `HIBP_API_KEY`).
//! - `hibp_unifiedsearch`: the endpoint the haveibeenpwned.com website uses (no key needed).
//! - `xposedornot`: the free XposedOrNot breach-analytics API (no key needed).

use reqwest::{Method, RequestBuilder, StatusCode};
use rocket::serde::json::Json;
use serde_json::{Value, json};

use crate::{CONFIG, api::JsonResult, error::Error, http_client::make_http_request};

/// Valid values for `BREACH_PROVIDER`, also the order in which fallbacks are tried.
pub const BREACH_PROVIDERS: [&str; 3] = ["hibp", "hibp_unifiedsearch", "xposedornot"];

/// Image hosts allowed by the `img-src` CSP in `util.rs`. Logos from other hosts would be blocked.
const ALLOWED_LOGO_PREFIXES: [&str; 3] =
    ["https://haveibeenpwned.com/", "https://logos.haveibeenpwned.com/", "https://xposedornot.com/"];

const DEFAULT_LOGO: &str = "vw_static/hibp.png";
const FALLBACK_LOGO: &str = "vw_static/fallback.jpg";

/// `Ok(None)` means the provider answered that the account is in no breach.
/// `Err` carries a short reason that is shown to the user; details go to the log.
type ProviderResult = Result<Option<Vec<Value>>, String>;

/// Returns true when this module should answer the breach request instead of the upstream HIBP-only code.
/// Upstream's code only stays in charge when the provider is `hibp` and fallback is disabled.
pub fn use_provider_chain() -> bool {
    primary_provider() != "hibp" || CONFIG.enable_hibp_fallback()
}

fn primary_provider() -> String {
    CONFIG.breach_provider().to_lowercase()
}

/// The primary provider first, then (if fallback is enabled) every other provider in `BREACH_PROVIDERS` order.
fn provider_chain() -> Vec<&'static str> {
    let primary = primary_provider();
    let mut chain: Vec<&'static str> = BREACH_PROVIDERS.iter().copied().filter(|p| *p == primary).collect();
    if CONFIG.enable_hibp_fallback() {
        chain.extend(BREACH_PROVIDERS.iter().copied().filter(|p| *p != primary));
    }
    chain
}

fn display_name(provider: &str) -> &'static str {
    match provider {
        "hibp" => "HIBP API",
        "hibp_unifiedsearch" => "HIBP UnifiedSearch",
        _ => "XposedOrNot",
    }
}

pub async fn breach(username: &str) -> JsonResult {
    let username: String = url::form_urlencoded::byte_serialize(username.as_bytes()).collect();
    let primary = primary_provider();
    let mut failures: Vec<String> = Vec::new();

    for provider in provider_chain() {
        let result = match provider {
            "hibp" => match CONFIG.hibp_api_key() {
                Some(api_key) => fetch_hibp_api(&username, &api_key).await,
                // Without a key the official API is only reported as a failure when it is the primary provider.
                None if provider == primary => Err("API key not set".to_owned()),
                None => continue,
            },
            "hibp_unifiedsearch" => fetch_unifiedsearch(&username).await,
            "xposedornot" => fetch_xposedornot(&username).await,
            _ => continue,
        };

        match result {
            Ok(breaches) => return respond(breaches, provider, &failures),
            Err(reason) => failures.push(format!("{} ({reason})", display_name(provider))),
        }
    }

    if failures.is_empty() {
        // Only reachable with an invalid provider and fallback disabled, which config validation prevents.
        err!("No breach provider is configured")
    }

    Ok(Json(json!([fallback_notice(&format!(
        "All breach providers failed: {}.<br/><br/><strong>The breach check could not be completed.</strong>",
        failures.join(" -> ")
    ))])))
}

fn respond(breaches: Option<Vec<Value>>, provider: &str, failures: &[String]) -> JsonResult {
    if failures.is_empty() {
        return match breaches {
            Some(data) => Ok(Json(Value::Array(data))),
            None => Err(Error::empty().with_code(404)),
        };
    }

    let previous = failures.join(" -> ");
    let name = display_name(provider);
    let mut data = breaches.unwrap_or_default();
    let message = if data.is_empty() {
        format!("Previous failures: {previous}.<br/><br/><strong>No breaches found via {name}.</strong>")
    } else {
        format!("Previous failures: {previous}. Results successfully obtained via {name}.")
    };
    data.insert(0, fallback_notice(&message));
    Ok(Json(Value::Array(data)))
}

fn fallback_notice(description: &str) -> Value {
    json!({
        "name": "Provider Fallback",
        "title": "Automatic Fallback Warning",
        "domain": "",
        "breachDate": "1970-01-01T00:00:00Z",
        "addedDate": "1970-01-01T00:00:00Z",
        "description": description,
        "logoPath": FALLBACK_LOGO,
        "pwnCount": 0,
        "dataClasses": ["System Alert"]
    })
}

/// Sends the request and returns the JSON body, `None` on a 404, or a short failure reason.
async fn get_json(provider: &str, request: Result<RequestBuilder, Error>) -> Result<Option<Value>, String> {
    let request = request.map_err(|e| {
        warn!("Breach provider `{provider}`: request blocked: {e}");
        "request blocked".to_owned()
    })?;

    // `without_url` keeps the e-mail address in the query string out of the logs.
    let res = request.send().await.map_err(|e| {
        warn!("Breach provider `{provider}`: request failed: {}", e.without_url());
        "request failed".to_owned()
    })?;

    match res.status() {
        StatusCode::NOT_FOUND => Ok(None),
        status if status.is_success() => res.json().await.map(Some).map_err(|e| {
            warn!("Breach provider `{provider}`: invalid response: {}", e.without_url());
            "invalid response".to_owned()
        }),
        status => {
            warn!("Breach provider `{provider}`: HTTP {}", status.as_u16());
            Err(format!("HTTP {}", status.as_u16()))
        }
    }
}

fn non_empty(breaches: Vec<Value>) -> Option<Vec<Value>> {
    (!breaches.is_empty()).then_some(breaches)
}

/// Official HIBP v3 API, same request as upstream's `hibp_breach`.
async fn fetch_hibp_api(username: &str, api_key: &str) -> ProviderResult {
    let url = format!(
        "https://haveibeenpwned.com/api/v3/breachedaccount/{username}?truncateResponse=false&includeUnverified=false"
    );
    let request = make_http_request(Method::GET, &url).map(|r| r.header("hibp-api-key", api_key));

    match get_json("hibp", request).await? {
        None => Ok(None),
        Some(Value::Array(breaches)) => Ok(non_empty(breaches)),
        Some(_) => Err("invalid response".to_owned()),
    }
}

/// HIBP's unifiedsearch endpoint (no API key required).
/// This is the endpoint the haveibeenpwned.com website uses, so the request mimics a browser.
/// HIBP may rate limit or change it at any time; the fallback chain covers that case.
async fn fetch_unifiedsearch(username: &str) -> ProviderResult {
    let url = format!("https://haveibeenpwned.com/unifiedsearch/{username}");
    let request = make_http_request(Method::GET, &url).map(|r| {
        r.header(
            "User-Agent",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 \
             (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
        )
        .header("Accept", "application/json")
        .header("Referer", "https://haveibeenpwned.com/")
        .header("Origin", "https://haveibeenpwned.com")
    });

    let Some(body) = get_json("hibp_unifiedsearch", request).await? else {
        return Ok(None);
    };
    match body.get("Breaches") {
        Some(Value::Array(breaches)) => Ok(non_empty(breaches.clone())),
        _ => Ok(None),
    }
}

/// XposedOrNot breach analytics (free, no API key required), mapped to the Bitwarden breach format.
async fn fetch_xposedornot(username: &str) -> ProviderResult {
    let url = format!("https://api.xposedornot.com/v1/breach-analytics?email={username}");

    let Some(body) = get_json("xposedornot", make_http_request(Method::GET, &url)).await? else {
        return Ok(None);
    };

    // Response structure: { "ExposedBreaches": { "breaches_details": [...] } }
    let Some(Value::Array(breaches)) = body.get("ExposedBreaches").and_then(|eb| eb.get("breaches_details")) else {
        return Ok(None);
    };

    Ok(non_empty(breaches.iter().map(map_xposedornot_breach).collect()))
}

fn map_xposedornot_breach(b: &Value) -> Value {
    let str_field = |key: &str| b.get(key).and_then(Value::as_str).unwrap_or_default();

    // xposed_date is a year string (e.g. "2016")
    let breach_date = match str_field("xposed_date") {
        "" => "1970-01-01T00:00:00Z".to_owned(),
        year => format!("{year}-01-01T00:00:00Z"),
    };
    let added_date = match str_field("added") {
        "" => "1970-01-01T00:00:00Z",
        added => added,
    };

    // xposed_data is a semicolon-separated list of data categories
    let data_classes: Vec<&str> =
        str_field("xposed_data").split(';').map(str::trim).filter(|s| !s.is_empty()).collect();

    let logo = str_field("logo");
    let logo = if ALLOWED_LOGO_PREFIXES.iter().any(|prefix| logo.starts_with(prefix)) {
        logo
    } else {
        DEFAULT_LOGO
    };

    let name = match str_field("breach") {
        "" => "Unknown",
        name => name,
    };

    json!({
        "name": name,
        "title": name,
        "domain": str_field("domain"),
        "breachDate": breach_date,
        "addedDate": added_date,
        "description": str_field("details"),
        "logoPath": logo,
        "pwnCount": b.get("xposed_records").and_then(Value::as_u64).unwrap_or(0),
        "dataClasses": data_classes
    })
}
