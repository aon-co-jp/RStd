use rstd_crypto::{RsaHash, RsaPrivateKey};
#[test]
fn rsa_matches_openssl() {
    let d = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data");
    let Ok(der) = std::fs::read(d.join("k.der")) else { eprintln!("skip"); return };
    let k = RsaPrivateKey::from_pkcs1_der(&der).expect("parse");
    let m = std::fs::read(d.join("m")).unwrap();
    for (h, f) in [(RsaHash::Sha256, "s256"), (RsaHash::Sha512, "s512")] {
        let want = std::fs::read(d.join(f)).unwrap();
        assert!(k.public_key().verify(h, &m, &want));
        assert_eq!(k.sign(h, &m).unwrap(), want);
        assert!(!k.public_key().verify(h, b"other", &want));
    }
}
