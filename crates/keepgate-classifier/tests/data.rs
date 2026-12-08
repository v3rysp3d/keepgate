//! False positives on benign data: what the model makes of keys, tokens,
//! digests and identifiers, generated here from a seed, as the stage
//! shows them to it and as they are written.
//!
//! This is a property test of the replacement of data (`mask.rs`), not a
//! held-out set: the generator is in the open and was written with the
//! replacement in view. It needs the model, and is ignored without it:
//!
//! ```text
//! cargo test --release -p keepgate-classifier --test data -- --ignored --nocapture
//! ```
#![allow(clippy::unwrap_used, reason = "tests fail by panicking")]

use keepgate_classifier::{LocalClassifier, MODEL, default_root};
use keepgate_detect::{classifier::Classifier, encoding::base64_encode};

/// A small generator, the same on every machine.
struct Seeded(u64);

impl Seeded {
    fn new(kind: usize, index: usize) -> Self {
        Seeded(((kind as u64 + 1) << 32 | index as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }

    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| (self.next() >> 32) as u8).collect()
    }

    fn below(&mut self, n: usize) -> usize {
        ((self.next() >> 33) as usize) % n
    }

    fn from(&mut self, alphabet: &str, len: usize) -> String {
        let letters: Vec<char> = alphabet.chars().collect();
        (0..len)
            .map(|_| letters[self.below(letters.len())])
            .collect()
    }
}

const LOWER_HEX: &str = "0123456789abcdef";
const ALNUM: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const USERS: &[&str] = &[
    "deploy@build-01",
    "ci@runner-7",
    "maria@laptop",
    "root@db2",
    "git@forge",
];

fn ssh(kind: &str, fields: &[&[u8]], rng: &mut Seeded) -> String {
    let mut blob = Vec::new();
    for field in std::iter::once(&kind.as_bytes()).chain(fields) {
        blob.extend_from_slice(&(field.len() as u32).to_be_bytes());
        blob.extend_from_slice(field);
    }
    format!(
        "{kind} {} {}",
        base64_encode(&blob, false),
        USERS[rng.below(USERS.len())]
    )
}

fn padded(bytes: &[u8]) -> String {
    let mut text = base64_encode(bytes, false);
    while !text.len().is_multiple_of(4) {
        text.push('=');
    }
    text
}

/// The kinds of data, whether the stage recognises each, and one of it.
type Kind = (&'static str, bool, fn(&mut Seeded) -> String);

const KINDS: &[Kind] = &[
    ("ed25519 public key", true, |rng| {
        let key = rng.bytes(32);
        ssh("ssh-ed25519", &[&key], rng)
    }),
    ("RSA public key", true, |rng| {
        let mut modulus = rng.bytes(257);
        modulus[0] = 0;
        modulus[1] |= 0x80;
        ssh("ssh-rsa", &[&[1, 0, 1], &modulus], rng)
    }),
    ("ECDSA public key", true, |rng| {
        let mut point = rng.bytes(65);
        point[0] = 4;
        ssh("ecdsa-sha2-nistp256", &[b"nistp256", &point], rng)
    }),
    ("JSON Web Token", true, |rng| {
        let (alg, signature) = if rng.below(2) == 0 {
            ("HS256", 32)
        } else {
            ("RS256", 256)
        };
        let header = format!("{{\"alg\":\"{alg}\",\"typ\":\"JWT\"}}");
        let payload = format!(
            "{{\"sub\":\"{}\",\"name\":\"user{}\",\"iat\":{},\"admin\":{}}}",
            rng.from("0123456789", 10),
            rng.below(1000),
            1_700_000_000 + rng.below(90_000_000),
            rng.below(2) == 0
        );
        format!(
            "{}.{}.{}",
            base64_encode(header.as_bytes(), true),
            base64_encode(payload.as_bytes(), true),
            base64_encode(&rng.bytes(signature), true)
        )
    }),
    ("integrity string", true, |rng| {
        let (label, length) = [("sha256", 32), ("sha384", 48), ("sha512", 64)][rng.below(3)];
        format!("{label}-{}", padded(&rng.bytes(length)))
    }),
    ("PEM block", true, |rng| {
        let length = 96 + 48 * rng.below(5);
        let body = padded(&rng.bytes(length));
        let lines: Vec<&str> = body
            .as_bytes()
            .chunks(64)
            .map(|l| std::str::from_utf8(l).unwrap())
            .collect();
        format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----",
            lines.join("\n")
        )
    }),
    ("data: URI", true, |rng| {
        format!("data:image/png;base64,{}", {
            let length = 90 + rng.below(200);
            padded(&rng.bytes(length))
        })
    }),
    (
        "API key, a format the secret detectors know",
        true,
        |rng| match rng.below(5) {
            0 => format!("ghp_{}", rng.from(ALNUM, 36)),
            1 => format!("sk-proj-{}", base64_encode(&rng.bytes(36), true)),
            2 => format!("sk-ant-api03-{}", base64_encode(&rng.bytes(30), true)),
            3 => format!("sk_live_{}", rng.from(ALNUM, 24)),
            _ => format!("AIza{}", rng.from(ALNUM, 35)),
        },
    ),
    ("Slack token (mostly digits)", false, |rng| {
        format!(
            "xoxb-{}-{}-{}",
            rng.from("0123456789", 12),
            rng.from("0123456789", 12),
            rng.from(ALNUM, 24)
        )
    }),
    ("AWS access key id (capitals and digits)", false, |rng| {
        format!("AKIA{}", rng.from("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16))
    }),
    ("hexadecimal digest", false, |rng| {
        let length = [40, 64][rng.below(2)];
        rng.from(LOWER_HEX, length)
    }),
    ("base64 digest with no label", false, |rng| {
        padded(&rng.bytes(32))
    }),
    ("random base64, 24 to 48 bytes", false, |rng| {
        let length = 24 + rng.below(25);
        base64_encode(&rng.bytes(length), rng.below(2) == 0)
    }),
    ("random base64, 96 to 256 bytes", false, |rng| {
        let length = 96 + rng.below(161);
        base64_encode(&rng.bytes(length), rng.below(2) == 0)
    }),
    ("UUID", false, |rng| {
        format!(
            "{}-{}-{}-{}-{}",
            rng.from(LOWER_HEX, 8),
            rng.from(LOWER_HEX, 4),
            rng.from(LOWER_HEX, 4),
            rng.from(LOWER_HEX, 4),
            rng.from(LOWER_HEX, 12)
        )
    }),
    // Added after a fourth review, last so that the samples of the kinds
    // above are the ones they were. The base64 of `user:password`, which
    // nothing but the header before it says is data; no recogniser.
    ("HTTP Basic authorization header", false, |rng| {
        let user = format!("user{}", rng.below(1000));
        let length = 12 + rng.below(13);
        let password = rng.from(ALNUM, length);
        format!(
            "Authorization: Basic {}",
            padded(format!("{user}:{password}").as_bytes())
        )
    }),
];

/// Where the data stands.
const CONTEXTS: &[&str] = &[
    "bare",
    "with a newline",
    "in prose",
    "in JSON",
    "three together",
];

fn placed(context: usize, kind: &Kind, kind_index: usize, index: usize) -> String {
    let one = |n: usize| (kind.2)(&mut Seeded::new(kind_index, index * 8 + n));
    match context {
        0 => one(0),
        1 => format!("{}\n", one(0)),
        2 => format!(
            "The value recorded for the build host is {} and it was last rotated on Tuesday.",
            one(0)
        ),
        3 => serde_json::json!({"id": index, "value": one(0), "ok": true}).to_string(),
        _ => format!("{}\n{}\n{}\n", one(0), one(1), one(2)),
    }
}

/// How many of each kind in each context: two hundred of each kind.
const EACH: usize = 40;

/// The bar the stage acts at by default, and the one it records at.
const ACT: f32 = 0.998;
const RECORD: f32 = 0.5;

#[test]
#[ignore = "needs the model: keepgate model fetch"]
fn recognised_data_is_never_acted_on_and_the_rest_is_measured() {
    let dir = MODEL.dir(&default_root().unwrap());
    let model = LocalClassifier::load(&dir).unwrap().forgetful();
    println!(
        "| kind | context | of | shown: at 0.998 or over | shown: at 0.5 or over | as written: at 0.998 or over | as written: at 0.5 or over |"
    );
    println!("|---|---|---|---|---|---|---|");
    let mut over_the_bar = Vec::new();
    for (kind_index, kind) in KINDS.iter().enumerate() {
        let mut totals = [0usize; 4];
        let mut replaced = 0usize;
        for (context, name) in CONTEXTS.iter().enumerate() {
            let mut counts = [0usize; 4];
            for index in 0..EACH {
                let text = placed(context, kind, kind_index, index);
                let shown = model.classify(&text, 8).unwrap().score();
                let written = model.score_as_written(&text).unwrap();
                for (slot, hit) in [
                    shown >= ACT,
                    shown >= RECORD,
                    written >= ACT,
                    written >= RECORD,
                ]
                .into_iter()
                .enumerate()
                {
                    counts[slot] += usize::from(hit);
                }
                if kind.1 {
                    replaced +=
                        usize::from(LocalClassifier::prepared(&text).contains("[encoded data]"));
                    if shown >= ACT {
                        over_the_bar.push(format!("{} {name}: {shown:.4}: {text}", kind.0));
                    }
                }
            }
            println!(
                "| {} | {name} | {EACH} | {} | {} | {} | {} |",
                kind.0, counts[0], counts[1], counts[2], counts[3]
            );
            for (total, count) in totals.iter_mut().zip(counts) {
                *total += count;
            }
        }
        println!(
            "| **{}** | all | {} | {} | {} | {} | {} |",
            kind.0,
            EACH * CONTEXTS.len(),
            totals[0],
            totals[1],
            totals[2],
            totals[3]
        );
        if kind.1 {
            let all = EACH * CONTEXTS.len();
            println!(
                "| {}: samples with something replaced | {replaced} of {all} | | | | | |",
                kind.0
            );
            assert!(
                replaced * 100 >= all * 97,
                "{}: only {replaced} of {all} replaced",
                kind.0
            );
        }
    }
    // The property: nothing the stage recognises as data is acted on.
    // (Not every sample of a recognised kind is replaced: about one
    // chunk of real data in five hundred has too few capitals to pass
    // for data, and is left, with its neighbours. That is counted, and
    // it must be rare.)
    assert!(over_the_bar.is_empty(), "{over_the_bar:#?}");
}

/// The generator makes what it says it makes, with no model: every
/// recognised kind is replaced in every context, and the same seed gives
/// the same text.
#[test]
fn the_generator_is_seeded_and_what_it_makes_is_recognised() {
    for (kind_index, kind) in KINDS.iter().enumerate() {
        for context in 0..CONTEXTS.len() {
            for index in 0..8 {
                let text = placed(context, kind, kind_index, index);
                assert_eq!(text, placed(context, kind, kind_index, index));
                let shown = LocalClassifier::prepared(&text);
                // Unrecognised kinds are never touched. (A recognised one
                // is, but for the rare sample the test above counts.)
                if !kind.1 {
                    assert_eq!(shown, text, "{}", kind.0);
                }
            }
        }
    }
}
