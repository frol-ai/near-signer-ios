//! Signs with NEAR Signer through the phone's camera, from a terminal: the request is shown as a
//! loop of QR codes, the phone answers with one QR code whose text is typed (or pasted) back
//! here. The same commands and options as host/optical/near-signer-qr.mjs, so either drives the
//! repository's end-to-end test. The phone's key is ed25519 or ML-DSA-65; the answer's length
//! says which, and keys print as `ed25519:…` or `ml-dsa-65:…` with the account they control
//! (`accountId`: the hex implicit account, or the universal account of an ML-DSA-65 key).
//!
//!   near-signer-qr pubkey [--path m/44'/397'/0'/0'/1'] [--key-type ed25519|ml-dsa-65]
//!   near-signer-qr sign-tx --tx BASE64 [--path …] [--key-type …] [--public-key ed25519:…|ml-dsa-65:…]
//!   near-signer-qr sign-message --payload BASE64 [--path …] [--key-type …] [--public-key …]
//!   near-signer-qr sign-delegate --delegate BASE64 [--path …] [--key-type …] [--public-key …]
//!   near-signer-qr verify --response TEXT --session-id HEX [--tx|--payload|--delegate BASE64] [--public-key …]
//!   near-signer-qr receive            reads frame texts from standard input, prints the request
//!                                     (`NS1:` frames) or the answer (`NSR1:` frames)
//!
//! --key-type picks the phrase's tree at the path: ed25519, or ML-DSA-65 (NEP-649, the same
//! paths). sign-tx and sign-delegate default to the type of the key the transaction or delegate
//! action names; pubkey and sign-message to the type of --public-key, else ed25519.
//!
//! Display options: --fragment-size N (default: the largest code that fits the terminal), --fps N
//! (default 20), --codes N (codes side by side; default: what fits), --no-compress (send the
//! payload as is; by default a payload that shrinks under DEFLATE is sent compressed), --invert
//! (dark text on a light terminal), --session-id HEX. --tx-file, --payload-file and
//! --delegate-file PATH read the base64 from a file (a deployment is too long for an argument).
//! Test options (no animation): --frames-out N prints N frame texts, one per line, from
//! --start S (default 0), dropping each with probability --loss P (--seed N) and, with --shuffle,
//! permuting them within windows of 8. Pipe them into `near-signer-sim optical`.

use near_signer_qr::{
    base58, base64, terminal, KeyType, Kind, Outcome, Receiver, Request, Response, ResultKind,
    Sender, RESPONSE_FRAME_PREFIX,
};
use std::collections::HashMap;
use std::io::{BufRead, Write};
use std::process::ExitCode;

const DEFAULT_PATH: &str = "m/44'/397'/0'/0'/1'";

struct Options {
    command: Option<String>,
    values: HashMap<String, String>,
    flags: Vec<String>,
}

impl Options {
    fn parse(args: impl Iterator<Item = String>) -> Result<Self, String> {
        let mut options = Options {
            command: None,
            values: HashMap::new(),
            flags: Vec::new(),
        };
        let mut args = args.peekable();
        while let Some(arg) = args.next() {
            if let Some(name) = arg.strip_prefix("--") {
                if name == "invert" || name == "shuffle" || name == "no-compress" {
                    options.flags.push(name.to_string());
                } else {
                    let value = args.next().ok_or_else(|| format!("{arg} needs a value"))?;
                    options.values.insert(name.to_string(), value);
                }
            } else if options.command.is_none() {
                options.command = Some(arg);
            } else {
                return Err(format!("unexpected argument: {arg}"));
            }
        }
        Ok(options)
    }

    fn value(&self, name: &str) -> Option<&str> {
        self.values.get(name).map(String::as_str)
    }

    fn flag(&self, name: &str) -> bool {
        self.flags.iter().any(|flag| flag == name)
    }

    fn number<T: std::str::FromStr>(&self, name: &str) -> Result<Option<T>, String> {
        self.value(name)
            .map(|value| {
                value
                    .parse::<T>()
                    .map_err(|_| format!("--{name} needs a number, not {value}"))
            })
            .transpose()
    }
}

fn usage(message: &str) -> ExitCode {
    if !message.is_empty() {
        eprintln!("{message}");
    }
    eprintln!("usage: near-signer-qr pubkey|sign-tx|sign-message|sign-delegate|verify|receive [options]; see the source header");
    ExitCode::from(2)
}

/// What to send, and how to check the answer.
struct Job {
    request: Request,
    /// The key the answer is checked against, when given with `--public-key`: 32 bytes
    /// (ed25519) or 1952 (ML-DSA-65). Otherwise it is read from the transaction or delegate
    /// action once the answer says which key type to look for.
    public_key: Option<Vec<u8>>,
}

/// `ed25519:…`, `ml-dsa-65:…` or bare base58; the length tells the type.
fn public_key_bytes(text: &str) -> Result<Vec<u8>, String> {
    let encoded = text
        .strip_prefix("ed25519:")
        .or_else(|| text.strip_prefix("ml-dsa-65:"))
        .unwrap_or(text);
    base58::decode(encoded)
        .filter(|bytes| KeyType::from_public_key_length(bytes.len()).is_some())
        .ok_or_else(|| format!("not an ed25519 or ML-DSA-65 public key: {text}"))
}

/// `--NAME BASE64`, or `--NAME-file PATH` for a file holding the base64 (a contract deployment is
/// too long for a command-line argument).
fn base64_option(options: &Options, name: &str) -> Result<Vec<u8>, String> {
    let file_option = format!("{name}-file");
    let text = match (options.value(name), options.value(&file_option)) {
        (Some(text), _) => text.to_string(),
        (None, Some(path)) => std::fs::read_to_string(path)
            .map_err(|error| format!("--{file_option} {path}: {error}"))?,
        (None, None) => return Err(format!("--{name} BASE64 or --{file_option} PATH is needed")),
    };
    base64::decode(text.trim()).ok_or_else(|| format!("--{name} is not base64"))
}

/// The key a borsh Transaction names (after the signer id), with its type, or None for a key
/// type NEAR Signer doesn't hold (secp256k1).
fn transaction_public_key(tx: &[u8]) -> Option<(KeyType, Vec<u8>)> {
    let id_len = u32::from_le_bytes(tx.get(0..4)?.try_into().ok()?) as usize;
    let offset = 4 + id_len;
    let key_type = KeyType::from_tag(*tx.get(offset)?)?;
    let key = tx.get(offset + 1..offset + 1 + key_type.public_key_length())?;
    Some((key_type, key.to_vec()))
}

/// The key of `key_type` a borsh DelegateAction names (its last field), or None if its tag isn't
/// there. The type comes from the answer: a delegate action is not parsed further, so the key
/// is found by its length from the end.
fn delegate_public_key(delegate: &[u8], key_type: KeyType) -> Option<Vec<u8>> {
    let tagged = 1 + key_type.public_key_length();
    let start = delegate.len().checked_sub(tagged)?;
    (delegate[start] == key_type.tag()).then(|| delegate[start + 1..].to_vec())
}

/// The type of the key a borsh DelegateAction names. The action is not parsed further, so the key
/// is found by its tag and length from the end: when both an ed25519 and an ML-DSA-65 key would
/// fit (1 action in 256 for an ML-DSA-65 key), the type must be given.
fn delegate_key_type(delegate: &[u8]) -> Result<Option<KeyType>, String> {
    let fits: Vec<KeyType> = [KeyType::Ed25519, KeyType::MlDsa65]
        .into_iter()
        .filter(|&key_type| delegate_public_key(delegate, key_type).is_some())
        .collect();
    match fits.as_slice() {
        [] => Ok(None),
        [key_type] => Ok(Some(*key_type)),
        _ => Err(
            "the delegate action's key reads as both ed25519 and ML-DSA-65; pass --key-type".into(),
        ),
    }
}

/// The type of the key the payload names (a transaction or a delegate action), which is the
/// tree the phone must sign with. None for a message, or when no key of a held type is found.
fn payload_key_type(kind: Kind, payload: &[u8]) -> Result<Option<KeyType>, String> {
    match kind {
        Kind::Transaction => Ok(transaction_public_key(payload).map(|(key_type, _)| key_type)),
        Kind::Nep366 => delegate_key_type(payload),
        Kind::Nep413 | Kind::PublicKey => Ok(None),
    }
}

/// The key of `key_type` the payload names, for checking the signature when none was given.
fn payload_public_key(kind: Kind, payload: &[u8], key_type: KeyType) -> Option<Vec<u8>> {
    match kind {
        Kind::Transaction => {
            let (named, key) = transaction_public_key(payload)?;
            (named == key_type).then_some(key)
        }
        Kind::Nep366 => delegate_public_key(payload, key_type),
        Kind::Nep413 | Kind::PublicKey => None,
    }
}

fn build_job(command: &str, options: &Options) -> Result<Job, String> {
    let path = options.value("path").unwrap_or(DEFAULT_PATH);
    let public_key = options
        .value("public-key")
        .map(public_key_bytes)
        .transpose()?;
    let (kind, payload) = match command {
        "pubkey" => (Kind::PublicKey, Vec::new()),
        "sign-tx" => (Kind::Transaction, base64_option(options, "tx")?),
        "sign-message" => (Kind::Nep413, base64_option(options, "payload")?),
        "sign-delegate" => (Kind::Nep366, base64_option(options, "delegate")?),
        other => return Err(format!("unknown command: {other}")),
    };
    // The tree to ask: --key-type, else the type of the key the payload names, else that of
    // --public-key, else ed25519.
    let key_type = match options.value("key-type") {
        Some(name) => KeyType::from_name(name)
            .ok_or_else(|| format!("--key-type is ed25519 or ml-dsa-65, not {name}"))?,
        None => payload_key_type(kind, &payload)?
            .or_else(|| {
                public_key
                    .as_deref()
                    .and_then(|key| KeyType::from_public_key_length(key.len()))
            })
            .unwrap_or(KeyType::Ed25519),
    };
    let request = Request::new(kind, path, payload)
        .map_err(|error| error.to_string())?
        .with_key_type(key_type);
    Ok(Job {
        request,
        public_key,
    })
}

fn json_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn print_json(fields: &[(&str, String)]) {
    println!("{{");
    for (index, (name, value)) in fields.iter().enumerate() {
        println!(
            "  {}: {}{}",
            json_string(name),
            value,
            if index + 1 < fields.len() { "," } else { "" }
        );
    }
    println!("}}");
}

/// Checks a response against the job and prints the result as JSON. The exit code says whether
/// the answer is usable.
fn report(response: &Response, job: &Job, session_id: u32) -> Result<ExitCode, String> {
    if response.session_id != session_id {
        return Err(format!(
            "the response is for another request (session {:08x}, this one is {session_id:08x})",
            response.session_id
        ));
    }
    let mut fields = vec![
        ("status", json_string(&format!("{:04X}", response.status))),
        ("statusMessage", json_string(response.status_message())),
        ("sessionId", json_string(&format!("{session_id:08x}"))),
    ];
    if response.status != 0x9000 {
        fields.push(("error", json_string(response.status_message())));
        print_json(&fields);
        return Ok(ExitCode::from(1));
    }
    if job.request.kind == Kind::PublicKey {
        let key = match response.result_kind() {
            Some(ResultKind::PublicKey(_)) => response.public_key_bytes().expect("a key"),
            _ => return Err("the response does not hold a public key (32 or 1952 bytes)".into()),
        };
        let key_type = KeyType::from_public_key_length(key.len()).expect("a key length");
        if key_type != job.request.key_type {
            return Err(format!(
                "the phone shared an {} key, but an {} key was asked for",
                key_type.name(),
                job.request.key_type.name()
            ));
        }
        fields.push(("keyType", json_string(key_type.name())));
        fields.push((
            "publicKey",
            json_string(&near_signer_qr::public_key_text(key).expect("a key length")),
        ));
        // The account the key controls: the hex implicit account of an ed25519 key, the
        // universal account (NEP-655) of an ML-DSA-65 key.
        let account = near_signer_qr::account_id(key).expect("a key length");
        if key_type == KeyType::Ed25519 {
            fields.push(("implicitAccountId", json_string(&account)));
        }
        fields.push(("accountId", json_string(&account)));
        print_json(&fields);
        return Ok(ExitCode::SUCCESS);
    }
    let (key_type, signature) = match response.result_kind() {
        Some(ResultKind::Signature(key_type)) => {
            (key_type, response.signature_bytes().expect("a signature"))
        }
        _ => return Err("the response does not hold a signature (64 or 3309 bytes)".into()),
    };
    if key_type != job.request.key_type {
        return Err(format!(
            "the phone signed with an {} key, but its {} key was asked for",
            key_type.name(),
            job.request.key_type.name()
        ));
    }
    fields.push(("keyType", json_string(key_type.name())));
    fields.push(("signature", json_string(&base64::encode(signature))));
    if job.request.kind == Kind::Transaction {
        // borsh(SignedTransaction): the transaction, then the signature behind its key type's
        // tag (0 ed25519, 2 ML-DSA-65).
        let mut signed = job.request.payload.clone();
        signed.push(key_type.tag());
        signed.extend_from_slice(signature);
        fields.push(("signedTransaction", json_string(&base64::encode(&signed))));
    }
    let sent = job.request.message_for_transfer().len();
    fields.push(("payloadBytes", job.request.payload.len().to_string()));
    if sent < job.request.message().len() {
        fields.push(("sentBytesCompressed", sent.to_string()));
    }
    let public_key = job
        .public_key
        .clone()
        .or_else(|| payload_public_key(job.request.kind, &job.request.payload, key_type));
    let verified = match (public_key, job.request.digest()) {
        (Some(key), Some(digest)) => {
            fields.push((
                "publicKey",
                json_string(&near_signer_qr::public_key_text(&key).expect("a key length")),
            ));
            if KeyType::from_public_key_length(key.len()) != Some(key_type) {
                return Err(format!(
                    "the signature is {} but the key is {}",
                    key_type.name(),
                    near_signer_qr::public_key_text(&key).expect("a key length")
                ));
            }
            if !near_signer_qr::verify_signature(&key, &digest, signature) {
                return Err("the signature does not verify against the key".to_string());
            }
            true
        }
        _ => false,
    };
    fields.push(("verified", verified.to_string()));
    print_json(&fields);
    Ok(ExitCode::SUCCESS)
}

/// mulberry32, seeded like the JavaScript CLI, so `--seed` gives comparable losses.
fn mulberry32(seed: u32) -> impl FnMut() -> f64 {
    let mut state = seed;
    move || {
        state = state.wrapping_add(0x6D2B_79F5);
        let mut t = state;
        t = (t ^ (t >> 15)).wrapping_mul(t | 1);
        t ^= t.wrapping_add((t ^ (t >> 7)).wrapping_mul(t | 61));
        f64::from(t ^ (t >> 14)) / 4_294_967_296.0
    }
}

/// Frame texts with the losses and reordering of a real camera, for tests.
fn frames_out(sender: &Sender, count: u32, options: &Options) -> Result<(), String> {
    let start: u32 = options.number("start")?.unwrap_or(0);
    let loss: f64 = options.number("loss")?.unwrap_or(0.0);
    let mut random = mulberry32(options.number("seed")?.unwrap_or(1));
    let mut frames: Vec<String> = (start..start.saturating_add(count))
        .filter(|_| random() >= loss)
        .map(|s| sender.frame(s))
        .collect();
    if options.flag("shuffle") {
        for window in frames.chunks_mut(8) {
            for i in (1..window.len()).rev() {
                let j = (random() * (i + 1) as f64) as usize;
                window.swap(i, j);
            }
        }
    }
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    for frame in frames {
        match writeln!(out, "{frame}") {
            Ok(()) => {}
            // The reader (near-signer-sim) has what it needs and closed the pipe.
            Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => return Ok(()),
            Err(error) => return Err(error.to_string()),
        }
    }
    Ok(())
}

/// Reads frame texts from standard input and prints what they carry: a request (`NS1:` frames)
/// or a phone's multi-code answer (`NSR1:` frames), whichever completes first.
fn receive() -> Result<ExitCode, String> {
    let mut requests = Receiver::new();
    let mut answers = Receiver::with_prefix(RESPONSE_FRAME_PREFIX);
    let stdin = std::io::stdin();
    for line in stdin.lock().lines() {
        let line = line.map_err(|error| error.to_string())?;
        let text = line.trim();
        match requests.receive(text) {
            Outcome::Complete(message) => {
                let request =
                    Request::parse(&message).ok_or("the message is not a NEAR Signer request")?;
                print_json(&[
                    ("kind", json_string(request.kind.name())),
                    ("path", json_string(&request.path_string())),
                    ("keyType", json_string(request.key_type.name())),
                    ("payload", json_string(&base64::encode(&request.payload))),
                    (
                        "sessionId",
                        json_string(&format!("{:08x}", requests.session_id().unwrap_or(0))),
                    ),
                ]);
                return Ok(ExitCode::SUCCESS);
            }
            Outcome::Invalid(reason) => eprintln!("{reason}"),
            _ => {}
        }
        // Each receiver ignores the other's frames, so every line goes to both.
        match answers.receive(text) {
            Outcome::Complete(message) => {
                let response = Response::from_bytes(&message)
                    .ok_or("the message is not a NEAR Signer response")?;
                let kind = match response.result_kind() {
                    Some(ResultKind::PublicKey(key_type)) => format!("{} key", key_type.name()),
                    Some(ResultKind::Signature(key_type)) => {
                        format!("{} signature", key_type.name())
                    }
                    None => "none".to_string(),
                };
                print_json(&[
                    ("kind", json_string("response")),
                    (
                        "sessionId",
                        json_string(&format!("{:08x}", response.session_id)),
                    ),
                    ("status", json_string(&format!("{:04X}", response.status))),
                    ("statusMessage", json_string(response.status_message())),
                    ("result", json_string(&kind)),
                    ("response", json_string(&response.text())),
                ]);
                return Ok(ExitCode::SUCCESS);
            }
            Outcome::Invalid(reason) => eprintln!("{reason}"),
            _ => {}
        }
    }
    Err("the input ended before the request or answer was complete".to_string())
}

fn run() -> Result<ExitCode, String> {
    let options = Options::parse(std::env::args().skip(1))?;
    let Some(command) = options.command.as_deref() else {
        return Ok(usage(""));
    };
    if command == "--help" || command == "help" {
        return Ok(usage(""));
    }
    if command == "receive" {
        return receive();
    }
    let session_id = options
        .value("session-id")
        .map(|text| {
            u32::from_str_radix(text, 16).map_err(|_| format!("--session-id needs hex, not {text}"))
        })
        .transpose()?;
    if command == "verify" {
        let response_text = options
            .value("response")
            .ok_or("verify needs --response TEXT")?;
        let session_id = session_id.ok_or("verify needs --session-id HEX")?;
        let has = |name: &str| {
            options.value(name).is_some() || options.value(&format!("{name}-file")).is_some()
        };
        let base = if has("tx") {
            "sign-tx"
        } else if has("payload") {
            "sign-message"
        } else if has("delegate") {
            "sign-delegate"
        } else {
            "pubkey"
        };
        let job = build_job(base, &options)?;
        let response = Response::parse(response_text)
            .ok_or("not a NEAR Signer response code (check for typos)")?;
        return report(&response, &job, session_id);
    }
    let job = build_job(command, &options)?;
    let fragment_size: Option<usize> = options.number("fragment-size")?;
    if let Some(count) = options.number::<u32>("frames-out")? {
        let session_id = session_id.unwrap_or_else(terminal::random_session_id);
        let message = if options.flag("no-compress") {
            job.request.message()
        } else {
            job.request.message_for_transfer()
        };
        let sender = Sender::new(message, session_id, fragment_size.unwrap_or(220))
            .map_err(|error| error.to_string())?;
        frames_out(&sender, count, &options)?;
        return Ok(ExitCode::SUCCESS);
    }
    let terminal_options = terminal::Options {
        caption: None,
        fragment_size,
        fps: options.number("fps")?.unwrap_or(20),
        codes_per_frame: options.number("codes")?,
        invert: options.flag("invert"),
        session_id,
        compress: !options.flag("no-compress"),
    };
    let session_id = terminal_options
        .session_id
        .unwrap_or_else(terminal::random_session_id);
    let terminal_options = terminal::Options {
        caption: None,
        session_id: Some(session_id),
        ..terminal_options
    };
    let response =
        terminal::run(&job.request, &terminal_options).map_err(|error| error.to_string())?;
    report(&response, &job, session_id)
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TRANSFER: &str = "DQAAAGFsaWNlLnRlc3RuZXQAxXHjPi42wsco1hfqd6iOIyDIaX6si0Y638ASi5aCXL8HAAAAAAAAAAsAAABib2IudGVzdG5ldDlKvrNecHYJ3o9ztj1DvRo3b/5nk1yqaJN90pvATmc8AQAAAAMAAIBxZDO2KaM9AQAAAAAA";

    fn options(args: &[&str]) -> Options {
        Options::parse(args.iter().map(|arg| arg.to_string())).unwrap()
    }

    fn key_type_of(args: &[&str]) -> Result<KeyType, String> {
        let options = options(args);
        build_job(options.command.as_deref().unwrap(), &options).map(|job| job.request.key_type)
    }

    /// The ML-DSA-65 transaction of tests/ml-dsa-65-vector.json, in base64.
    fn ml_dsa_transaction() -> String {
        let text = include_str!("../tests/ml-dsa-65-vector.json");
        let start = text.find("\"transaction\": \"").unwrap() + "\"transaction\": \"".len();
        text[start..start + text[start..].find('"').unwrap()].to_string()
    }

    #[test]
    fn key_type_comes_from_the_option_the_payload_or_the_public_key() {
        let pq_tx = ml_dsa_transaction();
        assert_eq!(key_type_of(&["pubkey"]), Ok(KeyType::Ed25519));
        assert_eq!(
            key_type_of(&["pubkey", "--key-type", "ml-dsa-65"]),
            Ok(KeyType::MlDsa65)
        );
        assert_eq!(
            key_type_of(&["sign-tx", "--tx", TRANSFER]),
            Ok(KeyType::Ed25519)
        );
        assert_eq!(
            key_type_of(&["sign-tx", "--tx", &pq_tx]),
            Ok(KeyType::MlDsa65)
        );
        assert_eq!(
            key_type_of(&["sign-tx", "--tx", &pq_tx, "--key-type", "ed25519"]),
            Ok(KeyType::Ed25519),
            "--key-type wins"
        );
        let pq_key = vector_key();
        assert_eq!(
            key_type_of(&["sign-message", "--payload", "AQID", "--public-key", &pq_key]),
            Ok(KeyType::MlDsa65)
        );
        assert_eq!(
            key_type_of(&["sign-message", "--payload", "AQID"]),
            Ok(KeyType::Ed25519)
        );
        assert!(key_type_of(&["pubkey", "--key-type", "secp256k1"])
            .unwrap_err()
            .contains("ed25519 or ml-dsa-65"));
        // The message carries the bit: 0x42 for the ML-DSA-65 transfer.
        let options = options(&["sign-tx", "--tx", &pq_tx]);
        let job = build_job("sign-tx", &options).unwrap();
        assert_eq!(job.request.message()[0], 0x42);
    }

    fn vector_key() -> String {
        let text = include_str!("../tests/ml-dsa-65-vector.json");
        let start = text.find("\"publicKey\": \"").unwrap() + "\"publicKey\": \"".len();
        text[start..start + text[start..].find('"').unwrap()].to_string()
    }

    #[test]
    fn delegate_actions_name_their_key_type_from_the_end() {
        let head: Vec<u8> = (0..3000u32).map(|i| (i % 251 + 3) as u8).collect();
        let ed25519_key = [7u8; 32];
        let pq_key: Vec<u8> = (0..1952u32).map(|i| (i % 253 + 1) as u8).collect();
        let classic = [&head[..], &[0], &ed25519_key].concat();
        let quantum = [&head[..], &[2], &pq_key].concat();
        assert_eq!(delegate_key_type(&classic), Ok(Some(KeyType::Ed25519)));
        assert_eq!(delegate_key_type(&quantum), Ok(Some(KeyType::MlDsa65)));
        assert_eq!(delegate_key_type(&[9; 40]), Ok(None));
        // An ML-DSA-65 key with a zero 33 bytes from its end also reads as an ed25519 key.
        let mut zero = pq_key.clone();
        zero[1952 - 33] = 0;
        let ambiguous = [&head[..], &[2], &zero].concat();
        assert!(delegate_key_type(&ambiguous)
            .unwrap_err()
            .contains("--key-type"));
        assert_eq!(
            payload_key_type(Kind::Nep366, &quantum),
            Ok(Some(KeyType::MlDsa65))
        );
        assert_eq!(payload_key_type(Kind::Nep413, &quantum), Ok(None));
    }
}
