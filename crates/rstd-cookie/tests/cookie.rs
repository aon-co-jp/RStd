use cookie::{Cookie, CookieJar, Expiration, Key, SameSite};
use std::time::{Duration, UNIX_EPOCH};

#[test]
fn parse_set_cookie() {
    let c = Cookie::parse("id=a3fWa; Expires=Wed, 21 Oct 2015 07:28:00 GMT; Secure; HttpOnly; Path=/docs; Domain=.example.com; Max-Age=3600; SameSite=lax").unwrap();
    assert_eq!(c.name_value(), ("id", "a3fWa"));
    assert_eq!(c.secure(), Some(true));
    assert_eq!(c.http_only(), Some(true));
    assert_eq!(c.path(), Some("/docs"));
    assert_eq!(c.domain(), Some("example.com"));
    assert_eq!(c.max_age(), Some(Duration::from_secs(3600)));
    assert_eq!(c.same_site(), Some(SameSite::Lax));
    assert_eq!(c.expires_datetime(), Some(UNIX_EPOCH + Duration::from_secs(1_445_412_480)));
}

#[test]
fn parse_edge_cases() {
    assert!(Cookie::parse("novalue").is_err());
    assert!(Cookie::parse("=v").is_err());
    let c = Cookie::parse(" a = \"quoted\" ; max-age=-5; expires=garbage").unwrap();
    assert_eq!(c.value(), "quoted");
    assert_eq!(c.max_age(), Some(Duration::ZERO));
    assert_eq!(c.expires(), None);
    // RFC 850 and asctime dates
    let t = UNIX_EPOCH + Duration::from_secs(784_111_777);
    assert_eq!(Cookie::parse("a=b; Expires=Sunday, 06-Nov-94 08:49:37 GMT").unwrap().expires_datetime(), Some(t));
    assert_eq!(Cookie::parse("a=b; Expires=Sun Nov  6 08:49:37 1994").unwrap().expires_datetime(), Some(t));
    let enc = Cookie::parse_encoded("na%20me=v%3Bal").unwrap();
    assert_eq!(enc.name_value(), ("na me", "v;al"));
    let all: Vec<_> = Cookie::split_parse("a=1; b=2;c=3").map(|c| c.unwrap().name().to_string()).collect();
    assert_eq!(all, ["a", "b", "c"]);
}

#[test]
fn build_and_display() {
    let c = Cookie::build(("sid", "xyz"))
        .path("/")
        .domain("example.com")
        .secure(true)
        .http_only(true)
        .same_site(SameSite::Strict)
        .max_age(Duration::from_secs(60))
        .expires(UNIX_EPOCH + Duration::from_secs(784_111_777))
        .build();
    assert_eq!(
        c.to_string(),
        "sid=xyz; HttpOnly; SameSite=Strict; Secure; Path=/; Domain=example.com; Max-Age=60; Expires=Sun, 06 Nov 1994 08:49:37 GMT"
    );
    // round trip
    let back = Cookie::parse(c.to_string()).unwrap();
    assert_eq!(back, c);
    // SameSite=None implies Secure unless explicitly disabled
    assert_eq!(Cookie::build(("a", "b")).same_site(SameSite::None).to_string(), "a=b; SameSite=None; Secure");
    assert_eq!(Cookie::new("a", "b").stripped().to_string(), "a=b");
    assert_eq!(Cookie::new("a b", "c;d").encoded().to_string(), "a%20b=c%3Bd");
    let s: Cookie<'static> = Cookie::new("k", "v").into_owned();
    assert!(matches!(s.expires(), None | Some(Expiration::Session)));
}

#[test]
fn jar_add_get_remove_delta() {
    let mut jar = CookieJar::new();
    jar.add_original(Cookie::new("orig", "1"));
    jar.add(("new", "2"));
    assert_eq!(jar.get("orig").unwrap().value(), "1");
    assert_eq!(jar.get("new").unwrap().value(), "2");
    assert_eq!(jar.delta().count(), 1);
    assert_eq!(jar.iter().count(), 2);

    jar.remove("new"); // never sent by client -> just dropped
    assert!(jar.get("new").is_none());
    assert_eq!(jar.delta().count(), 0);

    jar.remove(Cookie::build("orig").path("/"));
    assert!(jar.get("orig").is_none());
    let d: Vec<_> = jar.delta().collect();
    assert_eq!(d.len(), 1);
    assert_eq!(d[0].value(), "");
    assert_eq!(d[0].max_age(), Some(Duration::ZERO));
    assert_eq!(d[0].path(), Some("/"));
    assert_eq!(jar.iter().count(), 0);
}

#[test]
fn signed_cookies() {
    let key = Key::generate();
    let mut jar = CookieJar::new();
    jar.signed_mut(&key).add(("user", "alice"));
    let raw = jar.get("user").unwrap().value().to_string();
    assert_eq!(raw.len(), 44 + 5);
    assert!(raw.ends_with("alice"));
    assert_eq!(jar.signed(&key).get("user").unwrap().value(), "alice");
    // tamper with value
    let mut forged = jar.get("user").unwrap().clone();
    forged.set_value(raw.replace("alice", "admin"));
    jar.add(forged);
    assert!(jar.signed(&key).get("user").is_none());
    // wrong key
    jar.signed_mut(&key).add(("user", "alice"));
    assert!(jar.signed(&Key::generate()).get("user").is_none());
    // MAC binds the name: moving the value to another cookie fails
    let v = jar.get("user").unwrap().value().to_string();
    jar.add(("other", v));
    assert!(jar.signed(&key).get("other").is_none());
}

#[test]
fn private_cookies() {
    let key = Key::from(&[7u8; 64]);
    let mut jar = CookieJar::new();
    jar.private_mut(&key).add(("secret", "日本語 value"));
    let raw = jar.get("secret").unwrap().value().to_string();
    assert!(!raw.contains("value"));
    assert_eq!(jar.private(&key).get("secret").unwrap().value(), "日本語 value");
    // fresh random nonce each time: same plaintext -> different ciphertext
    jar.private_mut(&key).add(("secret", "日本語 value"));
    assert_ne!(jar.get("secret").unwrap().value(), raw);
    // tamper / rename / wrong key
    let mut t = jar.get("secret").unwrap().clone();
    let mut bytes = t.value().as_bytes().to_vec();
    bytes[20] = if bytes[20] == b'A' { b'B' } else { b'A' };
    t.set_value(String::from_utf8(bytes).unwrap());
    jar.add(t);
    assert!(jar.private(&key).get("secret").is_none());
    jar.private_mut(&key).add(("secret", "x"));
    let v = jar.get("secret").unwrap().value().to_string();
    jar.add(("renamed", v));
    assert!(jar.private(&key).get("renamed").is_none());
    assert!(jar.private(&Key::from(&[8u8; 64])).get("secret").is_none());
}

#[test]
fn key_handling() {
    assert!(Key::try_from(&[0u8; 63]).is_err());
    let k = Key::derive_from(&[1u8; 32]);
    assert_eq!(k, Key::derive_from(&[1u8; 32]));
    assert_ne!(k.signing(), k.encryption());
    assert_eq!(format!("{k:?}"), "Key(..)");
}
