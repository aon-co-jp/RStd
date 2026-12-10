//! Compares rstd-url against the `url` crate (dev-dependency, comparison only)
//! and checks representative WHATWG cases.

use url::Url;

const ABSOLUTE: &[&str] = &[
    "http://example.com",
    "https://Example.COM:443/a/b?c=d#e",
    "http://example.com:8080/",
    "http://user:pass@host.com:81/p?q#f",
    "http://user@host/",
    "http://:pass@host/",
    "http://host/a/./b/../c",
    "http://host/a/%2e/b/%2E%2e/c",
    "http://host/..",
    "http://host/a/..",
    "http://host/a/.",
    "http://host/a b/<c>?d e#f g",
    "http://host/{x}?'y'#`z`",
    "ws://h/'q?'a'",
    "foo://h/'q?'a'",
    "http:\\\\host\\a\\b",
    "http:/host/x",
    "http:host/x",
    "HTTP://HOST/",
    "  http://h/  ",
    "http://h/a\tb\nc",
    "http://192.168.0.1/",
    "http://0x7f.1/",
    "http://0300.0250.0.1/",
    "http://3232235521/",
    "http://1.2.3.4./",
    "http://[::1]/",
    "http://[2001:db8::ff00:42:8329]:8080/",
    "http://[2001:0db8:0000:0000:0000:ff00:0042:8329]/",
    "http://[::ffff:192.168.1.1]/",
    "http://[1:0:0:2:0:0:0:3]/",
    "http://[0:0:0:0:0:0:0:0]/",
    "http://%41.com/",
    "http://例え.テスト/",
    "http://bücher.de/",
    "http://ＥＸＡＭＰＬＥ.com/",
    "http://xn--bcher-kva.de/",
    "http://münchen.de:8080/straße?ä=ö#ü",
    "https://h/?a=1&b=2&a=3",
    "https://h/?a+b=c%20d&&e&=f",
    "file:///C:/x/y",
    "file:///tmp/a/../b",
    "file://localhost/etc/hosts",
    "file://server/share/x",
    "file:c:\\foo\\bar",
    "file:/C|/x",
    "file:///C:/../..",
    "file:",
    "file:///",
    "mailto:someone@example.com",
    "data:text/plain,hello world",
    "javascript:alert(1)",
    "urn:isbn:0451450523",
    "foo://host/path?q#f",
    "foo://host",
    "foo:/a/b",
    "foo:/.//a",
    "foo:////a",
    "git+ssh://git@github.com/a/b.git",
    "postgres://u:p@[::1]:5432/db",
    "blob:https://example.com/uuid",
    "blob:ws://example.com/x",
    "blob:blob:https://example.com/x",
    "blob:file:///tmp/x",
    "blob:ftp://h/x",
    "http://h:65535/",
    "about:blank",
    "http://h/%zz/%41",
    "http://h?q",
    "http://h#f",
    "http://h/?",
    "http://h/#",
    "sc://ñ/x",
    "sc://%/x",
    "non-spec:/.//p",
];

const INVALID: &[&str] = &[
    "",
    "foo",
    "/relative",
    "http://",
    "http://h:65536/",
    "http://h:8a/",
    "http://[::1/",
    "http://[1:2:3]/",
    "http://[::1::]/",
    "http://a b/",
    "http://a<b/",
    "http://1.2.3.4.5/",
    "http://256.0.0.1/",
    "http://0x100000000/",
    "http://user@/",
    "http://h%00/",
    "sc://a b/",
    "https://xn--/",
];

const RELATIVE: &[(&str, &str)] = &[
    ("http://a/b/c/d;p?q", "g"),
    ("http://a/b/c/d;p?q", "./g"),
    ("http://a/b/c/d;p?q", "g/"),
    ("http://a/b/c/d;p?q", "/g"),
    ("http://a/b/c/d;p?q", "//g"),
    ("http://a/b/c/d;p?q", "?y"),
    ("http://a/b/c/d;p?q", "g?y"),
    ("http://a/b/c/d;p?q", "#s"),
    ("http://a/b/c/d;p?q", "g#s"),
    ("http://a/b/c/d;p?q", ";x"),
    ("http://a/b/c/d;p?q", ""),
    ("http://a/b/c/d;p?q", "."),
    ("http://a/b/c/d;p?q", "./"),
    ("http://a/b/c/d;p?q", ".."),
    ("http://a/b/c/d;p?q", "../"),
    ("http://a/b/c/d;p?q", "../g"),
    ("http://a/b/c/d;p?q", "../.."),
    ("http://a/b/c/d;p?q", "../../../g"),
    ("http://a/b/c/d;p?q", "/./g"),
    ("http://a/b/c/d;p?q", "g;x=1/../y"),
    ("http://a/b/c/d;p?q", "http:g"),
    ("http://a/b/c/d;p?q", "https:g"),
    ("http://a/b/c/d;p?q", "\\\\x\\y"),
    ("http://u:p@a:8/b", "/c"),
    ("http://u:p@a:8/b", "?x"),
    ("http://a/b", "https://other/"),
    ("foo://h/a/b", "c"),
    ("foo://h/a/b", "../c"),
    ("foo://h/a/b", "//x/y"),
    ("file:///C:/a/b", "c"),
    ("file:///C:/a/b", "/d"),
    ("file:///C:/a/b", "../../.."),
    ("file:///tmp/x", "?q"),
    ("file:///tmp/x", "#f"),
    ("file:///tmp/x", ""),
    ("file:///tmp/x", "D:/y"),
    ("file://h/a", "file:b"),
    ("mailto:x@y", "#frag"),
];

fn assert_same(ours: &Url, theirs: &url_ref::Url, ctx: &str) {
    assert_eq!(ours.as_str(), theirs.as_str(), "as_str: {ctx}");
    assert_eq!(ours.to_string(), theirs.to_string(), "Display: {ctx}");
    assert_eq!(ours.scheme(), theirs.scheme(), "scheme: {ctx}");
    assert_eq!(ours.username(), theirs.username(), "username: {ctx}");
    assert_eq!(ours.password(), theirs.password(), "password: {ctx}");
    assert_eq!(ours.host_str(), theirs.host_str(), "host_str: {ctx}");
    assert_eq!(ours.domain(), theirs.domain(), "domain: {ctx}");
    assert_eq!(
        ours.host().map(|h| h.to_string()),
        theirs.host().map(|h| h.to_string()),
        "host: {ctx}"
    );
    assert_eq!(ours.port(), theirs.port(), "port: {ctx}");
    assert_eq!(ours.port_or_known_default(), theirs.port_or_known_default(), "port_or_known_default: {ctx}");
    assert_eq!(ours.path(), theirs.path(), "path: {ctx}");
    assert_eq!(ours.query(), theirs.query(), "query: {ctx}");
    assert_eq!(ours.fragment(), theirs.fragment(), "fragment: {ctx}");
    assert_eq!(ours.cannot_be_a_base(), theirs.cannot_be_a_base(), "cannot_be_a_base: {ctx}");
    assert_eq!(ours.has_host(), theirs.has_host(), "has_host: {ctx}");
    assert_eq!(
        ours.path_segments().map(|s| s.collect::<Vec<_>>()),
        theirs.path_segments().map(|s| s.collect::<Vec<_>>()),
        "path_segments: {ctx}"
    );
    let qp: Vec<(String, String)> = ours.query_pairs().into_owned().collect();
    let qp2: Vec<(String, String)> = theirs.query_pairs().into_owned().collect();
    assert_eq!(qp, qp2, "query_pairs: {ctx}");
    assert_eq!(
        ours.origin().ascii_serialization(),
        theirs.origin().ascii_serialization(),
        "origin: {ctx}"
    );
}

#[test]
fn absolute_matches_url_crate() {
    for &input in ABSOLUTE {
        let theirs = url_ref::Url::parse(input).unwrap_or_else(|e| panic!("ref failed {input:?}: {e}"));
        let ours = Url::parse(input).unwrap_or_else(|e| panic!("ours failed {input:?}: {e}"));
        assert_same(&ours, &theirs, input);
    }
}

#[test]
fn invalid_matches_url_crate() {
    for &input in INVALID {
        let theirs = url_ref::Url::parse(input).map(|u| u.to_string()).map_err(|e| e.to_string());
        let ours = Url::parse(input).map(|u| u.to_string()).map_err(|e| e.to_string());
        assert_eq!(ours, theirs, "{input:?}");
    }
}

#[test]
fn join_matches_url_crate() {
    for &(base, input) in RELATIVE {
        let ctx = format!("{base} + {input}");
        let tb = url_ref::Url::parse(base).unwrap();
        let ob = Url::parse(base).unwrap();
        match (ob.join(input), tb.join(input)) {
            (Ok(o), Ok(t)) => assert_same(&o, &t, &ctx),
            (Err(o), Err(t)) => assert_eq!(o.to_string(), t.to_string(), "{ctx}"),
            (o, t) => panic!("{ctx}: ours={o:?} theirs={t:?}"),
        }
    }
}

#[test]
fn setters_match_url_crate() {
    let bases = ["http://u:p@h:81/a/b?q#f", "foo://h/x", "file:///tmp/x", "mailto:a@b", "https://h/"];
    for base in bases {
        let mut o = Url::parse(base).unwrap();
        let mut t = url_ref::Url::parse(base).unwrap();
        macro_rules! both {
            ($($call:tt)*) => {{
                let a = format!("{:?}", o.$($call)*);
                let b = format!("{:?}", t.$($call)*);
                assert_eq!(a, b, "{} {}", base, stringify!($($call)*));
                assert_eq!(o.as_str(), t.as_str(), "{} {}", base, stringify!($($call)*));
            }};
        }
        both!(set_fragment(Some("new frag")));
        both!(set_fragment(None));
        both!(set_query(Some("a=1 2&b='")));
        both!(set_query(None));
        both!(set_path("/x y/../z"));
        both!(set_path("rel/./p"));
        both!(set_port(Some(8080)));
        both!(set_port(Some(80)));
        both!(set_port(None));
        both!(set_username("me@x"));
        both!(set_password(Some("s:ecret")));
        both!(set_password(None));
        both!(set_host(Some("Example.ORG")));
        both!(set_host(Some("[::2]")));
        both!(set_host(Some("")));
        both!(set_scheme("https"));
        both!(set_scheme("ws"));
        both!(set_scheme("bar"));
        both!(set_scheme("1bad"));
        both!(set_host(None));
    }
}

#[test]
fn query_pairs_mut_matches() {
    let mut o = Url::parse("https://h/p?x=1").unwrap();
    let mut t = url_ref::Url::parse("https://h/p?x=1").unwrap();
    o.query_pairs_mut().append_pair("a b", "c&d=é").append_key_only("k");
    t.query_pairs_mut().append_pair("a b", "c&d=é").append_key_only("k");
    assert_eq!(o.as_str(), t.as_str());
    o.query_pairs_mut().clear().extend_pairs([("z", "1")]);
    t.query_pairs_mut().clear().extend_pairs([("z", "1")]);
    assert_eq!(o.as_str(), t.as_str());
    let o = Url::parse_with_params("http://h/", &[("q", "rust url")]).unwrap();
    let t = url_ref::Url::parse_with_params("http://h/", &[("q", "rust url")]).unwrap();
    assert_eq!(o.as_str(), t.as_str());
}

#[test]
fn whatwg_representative_cases() {
    let cases: &[(&str, &str)] = &[
        ("https://EXAMPLE.com/../x", "https://example.com/x"),
        ("http://example.com/foo/%2e%2/bar", "http://example.com/foo/%2e%2/bar"),
        ("http://[0:0::0:0:8]/", "http://[::8]/"),
        ("http://0x.0x.0/", "http://0.0.0.0/"),
        ("http://example.com/\u{1F600}", "http://example.com/%F0%9F%98%80"),
        ("http://☃.net/", "http://xn--n3h.net/"),
        ("file:///C|/foo", "file:///C:/foo"),
        ("non-special://test:@test/x", "non-special://test@test/x"),
        ("http://f:00000000000000/c", "http://f:0/c"),
        ("http://f:21/ b ? d # e ", "http://f:21/%20b%20?%20d%20#%20e"),
    ];
    for &(input, expected) in cases {
        assert_eq!(Url::parse(input).unwrap().as_str(), expected, "{input}");
    }
    for bad in ["http://1.2.3.4.5", "http://[1::2::3]/", "http://f:999999/c", "http://1.2.3.09/", "http://a:b@/www.example.com"] {
        assert!(Url::parse(bad).is_err(), "{bad}");
    }
}

#[test]
fn nested_blob_origin_does_not_overflow() {
    // RUSTSEC-2026-0592: deeply nested blob: overflowed the stack in origin().
    let mut s = String::from("https://example.com/");
    for _ in 0..5_000 {
        s.insert_str(0, "blob:");
    }
    let u = Url::parse(&s).unwrap();
    let origin = std::thread::Builder::new()
        .stack_size(256 * 1024)
        .spawn(move || u.origin().ascii_serialization())
        .unwrap()
        .join()
        .unwrap();
    assert_eq!(origin, "null"); // nested blob: is opaque per the URL Standard and url 2.5.9
}

#[test]
fn origin_and_traits() {
    let a = Url::parse("https://h:443/x").unwrap();
    let b: Url = "https://h/x".parse().unwrap();
    assert_eq!(a, b);
    assert!(a.origin().is_tuple());
    assert_eq!(a.origin(), b.origin());
    let o1 = Url::parse("data:x").unwrap().origin();
    let o2 = Url::parse("data:x").unwrap().origin();
    assert_ne!(o1, o2);
    assert_eq!(o1.ascii_serialization(), "null");
    let u = Url::parse("http://xn--n3h.net:8/").unwrap();
    assert_eq!(u.origin().unicode_serialization(), "http://☃.net:8");
    assert_eq!(String::from(u), "http://xn--n3h.net:8/");
}
