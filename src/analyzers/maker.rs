//! Who signed an Android app, by APK Signature Scheme v2 and v3. Changed copies of an app keep its
//! key. The whole signature is checked, or a bank's pasted into a virus would accuse the bank.

use ring::digest::{self, Context, SHA256, SHA512};
use ring::signature::{self, UnparsedPublicKey, VerificationAlgorithm};

const MAX_KEY_BYTES: usize = 4 * 1024;
const MAX_CERTIFICATE_BYTES: usize = 64 * 1024;
const MAGIC: &[u8] = b"APK Sig Block 42";
/// v3.1, v3 and v2, which begin alike.
const SCHEMES: [u32; 3] = [0x1b93_ad61, 0xf053_68c0, 0x7109_871a];
const CHUNK_BYTES: usize = 1 << 20;
const END_BYTES: usize = 22;
/// More than any real app has.
const MAX_SIGNERS: usize = 4;
/// Keys anyone can sign with, which come with Android's own tools.
const PUBLIC_KEYS: [&[u8]; 2] = [b"Android Debug", b"android@android.com"];

/// The fingerprints of the keys that really signed this app. Empty when it isn't a signed app, or
/// only has the oldest kind of signature.
pub fn makers(app: &[u8]) -> Vec<String> {
    let Some(parts) = Parts::of(app) else {
        return Vec::new();
    };
    let mut digests = Digests::default();
    let mut makers = Vec::new();
    for scheme in SCHEMES {
        let Some(mut signers) = parts.block(scheme).and_then(|mut block| block.part()) else {
            continue;
        };
        for _ in 0..MAX_SIGNERS {
            let Some(signer) = signers.part() else { break };
            if let Some(maker) = verified(signer, scheme, &parts, &mut digests)
                && !makers.contains(&maker)
            {
                makers.push(maker);
            }
        }
    }
    makers
}

fn verified(
    mut signer: Reader,
    scheme: u32,
    parts: &Parts,
    digests: &mut Digests,
) -> Option<String> {
    let signed = signer.part()?;
    if scheme != SCHEMES[2] {
        // The Android versions it is for.
        signer.take(8)?;
    }
    let mut signatures = signer.part()?;
    let key = signer.part()?.0;
    let mut parts_signed = signed;
    let mut listed = parts_signed.part()?;
    let certificate = parts_signed.part()?.part()?.0;
    // Looking for a huge key in a huge certificate would take hours.
    if key.len() > MAX_KEY_BYTES || certificate.len() > MAX_CERTIFICATE_BYTES {
        return None;
    }
    let holds = |words: &[u8]| certificate.windows(words.len()).any(|part| part == words);
    if key.is_empty() || !holds(key) || PUBLIC_KEYS.iter().any(|words| holds(words)) {
        return None;
    }
    let point = public_key(key)?;
    let (id, signature, algorithm) =
        std::iter::from_fn(|| signatures.part()).find_map(|mut one| {
            let id = one.number()?;
            Some((id, one.part()?.0, algorithm(id, point)?))
        })?;
    UnparsedPublicKey::new(algorithm, point)
        .verify(signed.0, signature)
        .ok()?;
    let promised = std::iter::from_fn(|| listed.part())
        .find_map(|mut one| (one.number()? == id).then(|| one.part())?)?;
    (promised.0 == digests.of(parts, id)).then(|| hex::encode(digest::digest(&SHA256, key)))
}

fn algorithm(id: u32, key: &[u8]) -> Option<&'static dyn VerificationAlgorithm> {
    Some(match (id, key.len()) {
        (0x0101, _) => &signature::RSA_PSS_2048_8192_SHA256,
        (0x0102, _) => &signature::RSA_PSS_2048_8192_SHA512,
        (0x0103, _) => &signature::RSA_PKCS1_2048_8192_SHA256,
        (0x0104, _) => &signature::RSA_PKCS1_2048_8192_SHA512,
        (0x0201, 65) => &signature::ECDSA_P256_SHA256_ASN1,
        (0x0201, 97) => &signature::ECDSA_P384_SHA256_ASN1,
        _ => return None,
    })
}

/// The key itself, out of the wrapping that says what kind it is.
fn public_key(info: &[u8]) -> Option<&[u8]> {
    let (info, _) = der(info, 0x30)?;
    let (_, rest) = der(info, 0x30)?;
    der(rest, 0x03)?.0.strip_prefix(&[0])
}

/// What the first element holds, and what follows it.
fn der(bytes: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let rest = bytes.strip_prefix(&[tag])?;
    let (&first, rest) = rest.split_first()?;
    let (length, rest) = match first {
        0..=0x7f => (usize::from(first), rest),
        0x81..=0x83 => {
            let (length, rest) = rest.split_at_checked(usize::from(first - 0x80))?;
            let length = length
                .iter()
                .fold(0, |sum, byte| (sum << 8) | usize::from(*byte));
            (length, rest)
        }
        _ => return None,
    };
    rest.split_at_checked(length)
}

/// Reads the block's little-endian numbers and parts, each after its length.
#[derive(Clone, Copy)]
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, length: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(length)?;
        self.0 = rest;
        Some(taken)
    }

    fn number(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    fn long(&mut self) -> Option<usize> {
        usize::try_from(u64::from_le_bytes(self.take(8)?.try_into().ok()?)).ok()
    }

    fn part(&mut self) -> Option<Self> {
        let length = usize::try_from(self.number()?).ok()?;
        self.take(length).map(Self)
    }
}

/// A signed app is a zip with a block of signatures before its list of files.
struct Parts<'a> {
    contents: &'a [u8],
    signatures: &'a [u8],
    list: &'a [u8],
    end: Vec<u8>,
}

impl<'a> Parts<'a> {
    fn of(app: &'a [u8]) -> Option<Self> {
        let earliest = app.len().checked_sub(END_BYTES + usize::from(u16::MAX));
        let last = app.len().checked_sub(END_BYTES)?;
        let end_at = (earliest.unwrap_or(0)..=last).rev().find(|&at| {
            let comment = app.len() - at - END_BYTES;
            app[at..].starts_with(b"PK\x05\x06")
                && usize::from(u16::from_le_bytes([app[at + 20], app[at + 21]])) == comment
        })?;
        let mut end = app[end_at..].to_vec();
        let mut numbers = Reader(&app[end_at + 12..]);
        let list_bytes = usize::try_from(numbers.number()?).ok()?;
        let list_at = usize::try_from(numbers.number()?).ok()?;
        if list_at.checked_add(list_bytes)? != end_at {
            return None;
        }
        let before = app[..list_at].strip_suffix(MAGIC)?;
        let (_, mut size) = before
            .split_at_checked(before.len().checked_sub(8)?)
            .map(|(before, size)| (before, Reader(size)))?;
        let size = size.long()?;
        let block_at = list_at.checked_sub(size)?.checked_sub(8)?;
        let mut block = Reader(&app[block_at..list_at]);
        if block.long()? != size {
            return None;
        }
        // Signed as if the block weren't there.
        end[16..20].copy_from_slice(&u32::try_from(block_at).ok()?.to_le_bytes());
        Some(Self {
            contents: &app[..block_at],
            signatures: block.take(size.checked_sub(MAGIC.len() + 8)?)?,
            list: &app[list_at..end_at],
            end,
        })
    }

    fn block(&self, wanted: u32) -> Option<Reader<'a>> {
        let mut blocks = Reader(self.signatures);
        loop {
            let length = blocks.long()?;
            let mut block = Reader(blocks.take(length)?);
            if block.number()? == wanted {
                return Some(block);
            }
        }
    }

    fn digest(&self, algorithm: &'static digest::Algorithm) -> Vec<u8> {
        let sections = [self.contents, self.list, &self.end];
        let chunks = || sections.iter().flat_map(|part| part.chunks(CHUNK_BYTES));
        let mut whole = Context::new(algorithm);
        whole.update(&[0x5a]);
        whole.update(&(chunks().count() as u32).to_le_bytes());
        for chunk in chunks() {
            let mut one = Context::new(algorithm);
            one.update(&[0xa5]);
            one.update(&(chunk.len() as u32).to_le_bytes());
            one.update(chunk);
            whole.update(one.finish().as_ref());
        }
        whole.finish().as_ref().to_vec()
    }
}

/// Reading the whole app takes a moment, so it's done once for each kind of digest.
#[derive(Default)]
struct Digests {
    sha256: Option<Vec<u8>>,
    sha512: Option<Vec<u8>>,
}

impl Digests {
    fn of(&mut self, parts: &Parts, id: u32) -> &[u8] {
        match id {
            0x0102 | 0x0104 => self.sha512.get_or_insert_with(|| parts.digest(&SHA512)),
            _ => self.sha256.get_or_insert_with(|| parts.digest(&SHA256)),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::io::Write;

    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};

    use super::*;

    pub struct Key(EcdsaKeyPair);

    impl Key {
        pub fn new() -> Self {
            let (kind, random) = (&ECDSA_P256_SHA256_ASN1_SIGNING, SystemRandom::new());
            let key = EcdsaKeyPair::generate_pkcs8(kind, &random).unwrap();
            Self(EcdsaKeyPair::from_pkcs8(kind, key.as_ref(), &random).unwrap())
        }

        fn info(&self) -> Vec<u8> {
            let mut info =
                hex::decode("3059301306072a8648ce3d020106082a8648ce3d030107034200").unwrap();
            info.extend(self.0.public_key().as_ref());
            info
        }

        pub fn fingerprint(&self) -> String {
            hex::encode(digest::digest(&SHA256, &self.info()))
        }
    }

    fn part(bytes: &[u8]) -> Vec<u8> {
        [&(bytes.len() as u32).to_le_bytes(), bytes].concat()
    }

    pub fn unsigned(content: &[u8]) -> Vec<u8> {
        let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        for (name, bytes) in [("AndroidManifest.xml", &b"x"[..]), ("classes.dex", content)] {
            zip.start_file(name, options).unwrap();
            zip.write_all(bytes).unwrap();
        }
        zip.finish().unwrap().into_inner()
    }

    /// Puts a block of signatures into an app that has none.
    fn with_block(app: &[u8], scheme: u32, signers: &[u8]) -> Vec<u8> {
        let end = app.len() - END_BYTES;
        let at = u32::from_le_bytes(app[end + 16..end + 20].try_into().unwrap()) as usize;
        let value = part(signers);
        let mut pairs = ((value.len() + 4) as u64).to_le_bytes().to_vec();
        pairs.extend(scheme.to_le_bytes());
        pairs.extend(value);
        let size = ((pairs.len() + 24) as u64).to_le_bytes();
        let block = [&size[..], &pairs, &size, MAGIC].concat();
        let mut signed = [&app[..at], &block, &app[at..]].concat();
        let end = signed.len() - END_BYTES;
        signed[end + 16..end + 20].copy_from_slice(&((at + block.len()) as u32).to_le_bytes());
        signed
    }

    fn signer(app: &[u8], scheme: u32, key: &Key, name: &[u8], shown: &Key) -> Vec<u8> {
        let empty = with_block(app, scheme, &[]);
        let digest = Parts::of(&empty).unwrap().digest(&SHA256);
        let id = 0x0201_u32.to_le_bytes();
        let digests = part(&[&id[..], &part(&digest)].concat());
        let certificate = [name, &shown.info()].concat();
        let versions = if scheme == SCHEMES[2] {
            &[][..]
        } else {
            &[1; 8]
        };
        let data = [
            part(&digests),
            part(&part(&certificate)),
            versions.to_vec(),
            part(&[]),
        ];
        let data = data.concat();
        let signature = key.0.sign(&SystemRandom::new(), &data).unwrap();
        let signatures = part(&[&id[..], &part(signature.as_ref())].concat());
        let signer = [
            &part(&data)[..],
            versions,
            &part(&signatures),
            &part(&shown.info()),
        ];
        part(&signer.concat())
    }

    pub fn signed(content: &[u8], key: &Key) -> Vec<u8> {
        let app = unsigned(content);
        let signer = signer(&app, SCHEMES[2], key, b"CN=Someone", key);
        with_block(&app, SCHEMES[2], &signer)
    }

    #[test]
    fn changed_copies_have_the_same_maker() {
        let key = Key::new();
        let big = vec![7; 2 * CHUNK_BYTES + 5];
        for content in [b"one".as_slice(), b"another", &big] {
            assert_eq!(makers(&signed(content, &key)), [key.fingerprint()]);
        }
        assert_ne!(makers(&signed(b"one", &Key::new())), [key.fingerprint()]);
        let app = unsigned(b"newer kind");
        for scheme in SCHEMES {
            let signer = signer(&app, scheme, &key, b"CN=Someone", &key);
            let app = with_block(&app, scheme, &signer);
            assert_eq!(makers(&app), [key.fingerprint()], "{scheme:x}");
        }
    }

    #[test]
    fn a_signature_pasted_into_a_virus_accuses_nobody() {
        let bank = Key::new();
        let real = unsigned(b"the bank's app");
        let theirs = signer(&real, SCHEMES[2], &bank, b"CN=Bank", &bank);
        assert_eq!(makers(&with_block(&real, SCHEMES[2], &theirs)).len(), 1);
        let virus = unsigned(b"a virus");
        assert!(makers(&with_block(&virus, SCHEMES[2], &theirs)).is_empty());
        // Signed by the scammer, with the bank's key shown.
        let scammer = Key::new();
        let mixed = signer(&virus, SCHEMES[2], &scammer, b"CN=Bank", &bank);
        assert!(makers(&with_block(&virus, SCHEMES[2], &mixed)).is_empty());
        // The scammer's own signature beside the bank's counts only for the scammer.
        let own = signer(&virus, SCHEMES[2], &scammer, b"CN=Bank", &scammer);
        let both = with_block(&virus, SCHEMES[2], &[theirs, own].concat());
        assert_eq!(makers(&both), [scammer.fingerprint()]);
    }

    #[test]
    fn a_changed_byte_anywhere_leaves_no_maker() {
        let key = Key::new();
        let app = signed(b"content", &key);
        let parts = Parts::of(&app).unwrap();
        let covered = parts.contents.len();
        let after = app.len() - parts.list.len() - parts.end.len();
        for at in (0..covered).chain(after..app.len()) {
            let mut changed = app.clone();
            changed[at] ^= 1;
            assert!(makers(&changed).is_empty(), "{at}");
        }
    }

    #[test]
    fn keys_everyone_has_and_unsigned_apps_have_no_maker() {
        let key = Key::new();
        let app = unsigned(b"content");
        assert!(makers(&app).is_empty());
        for name in PUBLIC_KEYS {
            let signer = signer(&app, SCHEMES[2], &key, name, &key);
            assert!(makers(&with_block(&app, SCHEMES[2], &signer)).is_empty());
        }
        assert!(makers(b"").is_empty() && makers(b"PK\x05\x06").is_empty());
    }

    #[test]
    fn a_huge_made_up_key_takes_no_time() {
        let (certificate, mut key) = (vec![0; 3 << 20], vec![0; 1 << 20]);
        *key.last_mut().unwrap() = 1;
        let data = [part(&[]), part(&part(&certificate))].concat();
        let signer = part(&[part(&data), part(&[]), part(&key)].concat());
        let app = with_block(&unsigned(b"content"), SCHEMES[2], &signer);
        let start = std::time::Instant::now();
        assert!(makers(&app).is_empty());
        assert!(start.elapsed().as_secs() < 5, "{:?}", start.elapsed());
    }

    #[test]
    fn broken_apps_never_panic() {
        let app = signed(b"content", &Key::new());
        for length in 0..app.len() {
            assert!(makers(&app[..length]).is_empty());
            makers(&app[length..]);
        }
        for at in 0..app.len() {
            for byte in [0, 0x7f, 0xff] {
                let mut changed = app.clone();
                changed[at] = byte;
                makers(&changed);
            }
        }
    }

    #[test]
    #[ignore = "needs REAL_APK, the path of a signed app"]
    fn a_real_app_has_a_maker() {
        let app = std::fs::read(std::env::var("REAL_APK").unwrap()).unwrap();
        let started = std::time::Instant::now();
        let makers = makers(&app);
        eprintln!("{} bytes, {:?}: {makers:?}", app.len(), started.elapsed());
        assert!(!makers.is_empty());
    }
}
