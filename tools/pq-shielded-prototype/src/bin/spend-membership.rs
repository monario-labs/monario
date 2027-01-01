use std::{
    error::Error,
    io::{Read, Write},
    time::Instant,
};

use binius_circuits::sha256::sha256_fixed;
use binius_core::word::Word;
use binius_frontend::{CircuitBuilder, Wire};
use binius_hash::sha256::Sha256HashSuite;
use binius_prover::{OptimalPackedB128, zk_config::ZKProver};
use binius_transcript::ProverTranscript;
use binius_verifier::{
    config::StdChallenger, transcript::VerifierTranscript, zk_config::ZKVerifier,
};
use sha2::{Digest, Sha256};

#[path = "../note_encryption.rs"]
mod note_encryption;
#[path = "../pq_address.rs"]
mod pq_address;

const TREE_DEPTH: usize = 32;
const KEY_DOMAIN: [u8; 4] = *b"MNK1";
const NOTE_DOMAIN: [u8; 4] = *b"MNN1";
const BUNDLE_BIND_DOMAIN: [u8; 4] = *b"MPB1";
#[path = "../../../../crates/wallet/src/pq_shielded/nullifier.rs"]
mod nullifier;
const TREE_DOMAIN: [u8; 4] = *b"MNT1";

#[derive(Clone)]
struct SpendWitness {
    amount: u64,
    secret: [u8; 32],
    rho: [u8; 32],
    output_amounts: [u64; 2],
    output_spend_key_commitments: [[u8; 32]; 2],
    output_rhos: [[u8; 32]; 2],
    siblings: [[u8; 32]; TREE_DEPTH],
    directions: [u8; TREE_DEPTH],
}

struct NoteWires {
    amount: Wire,
    secret: Option<[Wire; 8]>,
    spend_key_commitment: [Wire; 8],
    rho: [Wire; 8],
    commitment: [Wire; 8],
}

fn bytes_to_words(bytes: &[u8]) -> Vec<u32> {
    bytes
        .chunks_exact(4)
        .map(|chunk| u32::from_be_bytes(chunk.try_into().expect("four-byte chunk")))
        .collect()
}

fn hash(domain: [u8; 4], parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

fn encrypted_bundle_digest(outputs: &[note_encryption::EncryptedOutput]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"Monario/testnet/pq-encrypted-output-bundle/v1\0");
    for (index, output) in outputs.iter().enumerate() {
        hasher.update((index as u32).to_be_bytes());
        let encoded = output.encode();
        hasher.update((encoded.len() as u32).to_be_bytes());
        hasher.update(encoded);
    }
    hasher.finalize().into()
}

fn bundle_statement_digest(bundle: &[u8; 32]) -> [u8; 32] {
    hash(BUNDLE_BIND_DOMAIN, &[bundle])
}

fn hash_wires(
    builder: &CircuitBuilder,
    domain: [u8; 4],
    parts: &[Wire],
    len_bytes: usize,
) -> [Wire; 8] {
    let mut preimage = Vec::with_capacity(1 + parts.len());
    preimage.push(builder.add_constant_64(u32::from_be_bytes(domain) as u64));
    // The SHA-256 gadget takes 32-bit chunks on 64-bit wires.
    for &part in parts {
        builder.assert_zero("canonical_sha256_word", builder.shr(part, 32));
    }
    preimage.extend_from_slice(parts);
    sha256_fixed(builder, &preimage, len_bytes)
}

fn public_digest(builder: &CircuitBuilder) -> [Wire; 8] {
    std::array::from_fn(|_| builder.add_inout())
}

fn assert_digest(builder: &CircuitBuilder, name: &str, expected: [Wire; 8], public: [Wire; 8]) {
    for (index, (computed, supplied)) in expected.into_iter().zip(public).enumerate() {
        builder.assert_eq(format!("{name}_{index}"), computed, supplied);
    }
}

fn add_membership(builder: &CircuitBuilder, leaf: [Wire; 8]) -> ([Wire; 8], Vec<Wire>, Vec<Wire>) {
    let mut current = leaf;
    let mut siblings = Vec::with_capacity(TREE_DEPTH * 8);
    let mut directions = Vec::with_capacity(TREE_DEPTH);
    for level in 0..TREE_DEPTH {
        let direction = builder.add_witness();
        builder.assert_eq(
            format!("direction_{level}_is_boolean_msb"),
            direction,
            builder.band(direction, builder.add_constant_64(1_u64 << 63)),
        );
        let sibling: [Wire; 8] = std::array::from_fn(|_| builder.add_witness());
        let left: [Wire; 8] =
            std::array::from_fn(|index| builder.select(direction, sibling[index], current[index]));
        let right: [Wire; 8] =
            std::array::from_fn(|index| builder.select(direction, current[index], sibling[index]));
        let mut pair = Vec::with_capacity(16);
        pair.extend(left);
        pair.extend(right);
        current = hash_wires(builder, TREE_DOMAIN, &pair, 68);
        siblings.extend(sibling);
        directions.push(direction);
    }
    (current, siblings, directions)
}

fn add_note(
    builder: &CircuitBuilder,
    profile: [Wire; 8],
    input: bool,
    public_commitment: bool,
) -> NoteWires {
    let amount = builder.add_witness();
    builder.assert_non_zero("nonzero_note_amount", amount);
    let secret = input.then(|| std::array::from_fn(|_| builder.add_witness()));
    let rho: [Wire; 8] = std::array::from_fn(|_| builder.add_witness());
    let spend_key_commitment = secret
        .as_ref()
        .map(|secret| hash_wires(builder, KEY_DOMAIN, secret, 36))
        .unwrap_or_else(|| std::array::from_fn(|_| builder.add_witness()));
    let amount_hi = builder.shr(amount, 32);
    let amount_lo = builder.band(amount, builder.add_constant_64(u32::MAX as u64));
    let mut note_parts = Vec::with_capacity(26);
    note_parts.extend(profile);
    note_parts.extend([amount_hi, amount_lo]);
    note_parts.extend(spend_key_commitment);
    note_parts.extend(rho);
    let computed_commitment = hash_wires(builder, NOTE_DOMAIN, &note_parts, 108);
    let commitment = if public_commitment {
        let public = public_digest(builder);
        assert_digest(builder, "output_commitment", computed_commitment, public);
        public
    } else {
        computed_commitment
    };
    NoteWires {
        amount,
        secret,
        spend_key_commitment,
        rho,
        commitment,
    }
}

fn note_commitment(
    profile: &[u8; 32],
    amount: u64,
    spend_key_commitment: &[u8; 32],
    rho: &[u8; 32],
) -> [u8; 32] {
    hash(
        NOTE_DOMAIN,
        &[profile, &amount.to_be_bytes(), spend_key_commitment, rho],
    )
}

fn fill_input_note(
    wires: &NoteWires,
    amount: u64,
    secret: &[u8; 32],
    rho: &[u8; 32],
    witness: &mut binius_frontend::WitnessFiller<'_>,
) {
    witness[wires.amount] = Word(amount);
    fill_words(
        wires.secret.as_ref().expect("input note secret"),
        secret,
        witness,
    );
    fill_words(&wires.rho, rho, witness);
}

fn fill_output_note(
    wires: &NoteWires,
    profile: &[u8; 32],
    amount: u64,
    spend_key_commitment: [u8; 32],
    rho: &[u8; 32],
    witness: &mut binius_frontend::WitnessFiller<'_>,
) {
    witness[wires.amount] = Word(amount);
    fill_words(&wires.rho, rho, witness);
    fill_digest(wires.spend_key_commitment, spend_key_commitment, witness);
    fill_digest(
        wires.commitment,
        note_commitment(profile, amount, &spend_key_commitment, rho),
        witness,
    );
}

fn assert_no_u64_overflow(builder: &CircuitBuilder, name: &str, carry_mask: Wire) {
    builder.assert_zero(name, builder.shr(carry_mask, 63));
}

fn fill_digest(
    wires: [Wire; 8],
    digest: [u8; 32],
    witness: &mut binius_frontend::WitnessFiller<'_>,
) {
    for (wire, word) in wires.into_iter().zip(bytes_to_words(&digest)) {
        witness[wire] = Word(word as u64);
    }
}

fn fill_words(wires: &[Wire], bytes: &[u8], witness: &mut binius_frontend::WitnessFiller<'_>) {
    for (wire, word) in wires.iter().zip(bytes_to_words(bytes)) {
        witness[*wire] = Word(word as u64);
    }
}

// In-memory test fixture. Keep the canonical root independent of the prover's path.
#[derive(Clone, PartialEq, Eq)]
struct Pool {
    leaves: Vec<[u8; 32]>,
    spent: std::collections::BTreeSet<[u8; 32]>,
}

impl Pool {
    fn tree(&self, mut index: usize) -> ([u8; 32], [[u8; 32]; TREE_DEPTH]) {
        assert!(index < self.leaves.len());
        let mut layer = self.leaves.clone();
        let mut empty = [0; 32];
        let mut siblings = [[0; 32]; TREE_DEPTH];
        for sibling in &mut siblings {
            *sibling = layer.get(index ^ 1).copied().unwrap_or(empty);
            layer = layer
                .chunks(2)
                .map(|pair| hash(TREE_DOMAIN, &[&pair[0], pair.get(1).unwrap_or(&empty)]))
                .collect();
            empty = hash(TREE_DOMAIN, &[&empty, &empty]);
            index >>= 1;
        }
        (layer[0], siblings)
    }

    fn apply(&mut self, spend: &VerifiedSpend) -> Result<(), &'static str> {
        if self.spent.contains(&spend.nullifier) {
            return Err("already spent");
        }
        if self.tree(0).0 != spend.anchor {
            return Err("stale anchor");
        }
        if self.leaves.len() as u64 + 2 > 1u64 << TREE_DEPTH {
            return Err("tree full");
        }
        self.spent.insert(spend.nullifier);
        self.leaves.extend(spend.outputs);
        Ok(())
    }
}

struct VerifiedSpend {
    anchor: [u8; 32],
    nullifier: [u8; 32],
    outputs: [[u8; 32]; 2],
}

// Test-only binary protocol. A public debit is fee + transparent withdrawal.
#[derive(Clone, Copy)]
struct Bridge {
    profile: [u8; 32],
    pool_id: [u8; 32],
    payout: [u8; 48],
}

fn bridge_digest(pool_id: &[u8; 32], payout: &[u8; 48], bundle: &[u8; 32]) -> [u8; 32] {
    hash(*b"MBR3", &[pool_id, payout, bundle])
}

fn exit_digest(parent: &[u8; 32], destination: &[u8; 48]) -> [u8; 32] {
    hash(*b"MEX5", &[parent, destination])
}

#[allow(clippy::too_many_arguments)]
fn verify_exit(
    verifier: &ZKVerifier<Sha256HashSuite>,
    profile: &[u8; 32],
    amount: u64,
    nf: &[u8; 32],
    anchor: &[u8; 32],
    parent: &[u8; 32],
    destination: &[u8; 48],
    proof: Vec<u8>,
) -> Result<(), Box<dyn Error>> {
    let words = |d: &[u8; 32]| bytes_to_words(d).into_iter().map(|v| Word(u64::from(v)));
    let mut public: Vec<_> = words(profile).collect();
    public.push(Word(amount));
    public.extend(words(nf));
    public.extend(words(anchor));
    let bundle = exit_digest(parent, destination);
    public.extend(words(&bundle));
    public.extend(words(&bundle_statement_digest(&bundle)));
    let mut transcript = VerifierTranscript::new(StdChallenger::default(), proof);
    verifier.verify(&public, &mut transcript)?;
    transcript.finalize()?;
    Ok(())
}

fn verify_bridge(verifier: &ZKVerifier<Sha256HashSuite>) -> Result<(), Box<dyn Error>> {
    let mut data = Vec::new();
    std::io::stdin().take(400_001).read_to_end(&mut data)?;
    let proof_offset = 96 + 88 + 2 * 2353;
    if data.len() <= proof_offset || data.len() > proof_offset + 390_000 {
        return Err("invalid bridge framing".into());
    }
    let outputs = [
        note_encryption::EncryptedOutput::decode(&data[184..2537])?,
        note_encryption::EncryptedOutput::decode(&data[2537..4890])?,
    ];
    let digest = bridge_digest(
        data[64..96].try_into()?,
        data[104..152].try_into()?,
        &encrypted_bundle_digest(&outputs),
    );
    let words = |bytes: &[u8]| {
        bytes_to_words(bytes)
            .into_iter()
            .map(|v| Word(u64::from(v)))
    };
    let mut public: Vec<_> = words(&data[..32]).collect();
    for output in &outputs {
        public.extend(words(&output.commitment));
    }
    public.push(Word(u64::from_be_bytes(data[96..104].try_into()?)));
    public.extend(words(&data[152..184]));
    public.extend(words(&data[32..64]));
    public.extend(words(&digest));
    public.extend(words(&bundle_statement_digest(&digest)));
    let mut transcript =
        VerifierTranscript::new(StdChallenger::default(), data[proof_offset..].to_vec());
    verifier.verify(&public, &mut transcript)?;
    transcript.finalize()?;
    println!("verified");
    Ok(())
}

fn read<const N: usize>(input: &mut impl Read) -> std::io::Result<[u8; N]> {
    let mut field = [0; N];
    input.read_exact(&mut field)?;
    Ok(field)
}

// Bind the transparent value to a hidden receiver and rho. The ML-DSA
// authorization covers the encrypted record and the exact proof bytes.
fn deposit(proving: bool) -> Result<(), Box<dyn Error>> {
    let mut stdin = std::io::stdin().lock();
    let profile_id = read::<32>(&mut stdin)?;
    let amount = u64::from_be_bytes(read(&mut stdin)?);
    let commitment = read::<32>(&mut stdin)?;
    let builder = CircuitBuilder::new();
    let profile = public_digest(&builder);
    let output = add_note(&builder, profile, false, true);
    let value = builder.add_inout();
    builder.assert_eq("deposit_amount", output.amount, value);
    let circuit = builder.build();
    let verifier = ZKVerifier::<Sha256HashSuite>::setup(circuit.constraint_system().clone(), 1)?;
    let words = |digest: &[u8]| {
        bytes_to_words(digest)
            .into_iter()
            .map(|v| Word(u64::from(v)))
    };
    let public: Vec<_> = words(&profile_id)
        .chain(words(&commitment))
        .chain([Word(amount)])
        .collect();
    let proof = if proving {
        let mut witness = circuit.new_witness_filler();
        fill_digest(profile, profile_id, &mut witness);
        fill_output_note(
            &output,
            &profile_id,
            amount,
            read(&mut stdin)?,
            &read::<32>(&mut stdin)?,
            &mut witness,
        );
        witness[value] = Word(amount);
        circuit.populate_wire_witness(&mut witness)?;
        let witness = witness.into_value_vec();
        circuit.constraint_system().verify(&witness)?;
        let prover = ZKProver::<OptimalPackedB128, Sha256HashSuite>::setup(&verifier)?;
        let mut transcript = ProverTranscript::new(StdChallenger::default());
        prover.prove(&witness, rand::rng(), &mut transcript)?;
        transcript.finalize()
    } else {
        let mut proof = Vec::new();
        stdin.take(380_001).read_to_end(&mut proof)?;
        if proof.len() > 380_000 {
            return Err("oversized deposit proof".into());
        }
        proof
    };
    let mut transcript = VerifierTranscript::new(StdChallenger::default(), proof.clone());
    verifier.verify(&public, &mut transcript)?;
    transcript.finalize()?;
    if proving {
        std::io::stdout().write_all(&proof)?;
    } else {
        println!("verified");
    }
    Ok(())
}

// One proof binds every hidden amount to the same root and a single public payout.
fn batch(proving: bool) -> Result<(), Box<dyn Error>> {
    let mut reader = std::io::stdin().lock();
    let profile_id = read::<32>(&mut reader)?;
    let anchor = read::<32>(&mut reader)?;
    let parent = read::<32>(&mut reader)?;
    let debit = u64::from_be_bytes(read(&mut reader)?);
    let payout = read::<48>(&mut reader)?;
    let count = read::<1>(&mut reader)?[0] as usize;
    if !(2..=4).contains(&count) {
        return Err("invalid batch size".into());
    }
    let nfs = (0..count)
        .map(|_| read::<32>(&mut reader))
        .collect::<Result<Vec<_>, _>>()?;
    if nfs.windows(2).any(|w| w[0] >= w[1]) {
        return Err("noncanonical nullifiers".into());
    }
    let builder = CircuitBuilder::new();
    let profile = public_digest(&builder);
    let root = public_digest(&builder);
    let total = builder.add_inout();
    let destination = public_digest(&builder);
    let binding = hash(*b"MEB5", &[&parent, &payout, &[count as u8]]);
    let mut sum = builder.add_constant_64(0);
    let mut notes = Vec::new();
    for _ in 0..count {
        let input = add_note(&builder, profile, true, false);
        let nf = public_digest(&builder);
        let (computed, siblings, directions) = add_membership(&builder, input.commitment);
        assert_digest(&builder, "membership", computed, root);
        let mut position = builder.add_constant_64(0);
        for (level, &direction) in directions.iter().enumerate() {
            position = builder.bxor(position, builder.shr(direction, 63 - level as u32));
        }
        let mut parts = profile.to_vec();
        parts.extend(input.secret.expect("input"));
        parts.extend(input.commitment);
        parts.push(position);
        assert_digest(
            &builder,
            "nullifier",
            hash_wires(&builder, nullifier::DOMAIN, &parts, 104),
            nf,
        );
        let (next, carry) = builder.iadd(sum, input.amount);
        assert_no_u64_overflow(&builder, "batch_sum", carry);
        sum = next;
        notes.push((input, nf, siblings, directions));
    }
    builder.assert_eq("exact_debit", sum, total);
    let circuit = builder.build();
    let verifier = ZKVerifier::<Sha256HashSuite>::setup(circuit.constraint_system().clone(), 1)?;
    let proof = if proving {
        let mut witness = circuit.new_witness_filler();
        fill_digest(profile, profile_id, &mut witness);
        fill_digest(root, anchor, &mut witness);
        witness[total] = Word(debit);
        fill_digest(destination, binding, &mut witness);
        for ((input, nf, siblings, directions), value) in notes.into_iter().zip(&nfs) {
            fill_digest(nf, *value, &mut witness);
            let position = u32::from_be_bytes(read(&mut reader)?);
            let amount = u64::from_be_bytes(read(&mut reader)?);
            fill_input_note(
                &input,
                amount,
                &read(&mut reader)?,
                &read(&mut reader)?,
                &mut witness,
            );
            fill_words(&siblings, &read::<1024>(&mut reader)?, &mut witness);
            for (level, wire) in directions.into_iter().enumerate() {
                witness[wire] = Word(u64::from((position >> level) & 1) << 63);
            }
        }
        circuit.populate_wire_witness(&mut witness)?;
        let witness = witness.into_value_vec();
        circuit.constraint_system().verify(&witness)?;
        let prover = ZKProver::<OptimalPackedB128, Sha256HashSuite>::setup(&verifier)?;
        let mut transcript = ProverTranscript::new(StdChallenger::default());
        prover.prove(&witness, rand::rng(), &mut transcript)?;
        transcript.finalize()
    } else {
        let mut proof = Vec::new();
        reader.take(850001).read_to_end(&mut proof)?;
        proof
    };
    if proof.len() > 850000 {
        return Err("batch proof too large".into());
    }
    let words = |d: &[u8; 32]| bytes_to_words(d).into_iter().map(|v| Word(u64::from(v)));
    let mut public: Vec<_> = words(&profile_id)
        .chain(words(&anchor))
        .chain([Word(debit)])
        .chain(words(&binding))
        .collect();
    for nf in &nfs {
        public.extend(words(nf));
    }
    let mut transcript = VerifierTranscript::new(StdChallenger::default(), proof.clone());
    verifier.verify(&public, &mut transcript)?;
    transcript.finalize()?;
    if proving {
        std::io::stdout().write_all(&proof)?;
    } else {
        println!("verified");
    }
    Ok(())
}

// Apply limits before reading any witness or constructing a circuit.
#[cfg(windows)]
fn restrict_worker() -> std::io::Result<()> {
    use windows_sys::Win32::{
        Foundation::CloseHandle,
        System::{JobObjects::*, Threading::GetCurrentProcess},
    };
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        | JOB_OBJECT_LIMIT_PROCESS_MEMORY
        | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    limits.BasicLimitInformation.ActiveProcessLimit = 1;
    limits.ProcessMemoryLimit = 2 * 1024 * 1024 * 1024;
    // SAFETY: the job is unnamed and owned here. Both calls borrow live handles
    // and the typed structure for the duration of the call. Closing the last
    // handle preserves limits on the assigned process until it exits.
    unsafe {
        let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        if job.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        let ok = SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            std::mem::size_of_val(&limits) as u32,
        ) != 0
            && AssignProcessToJobObject(job, GetCurrentProcess()) != 0;
        let result = if ok {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        };
        CloseHandle(job);
        result
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn restrict_worker() -> std::io::Result<()> {
    // SAFETY: all limits are initialized, the references are live for each
    // syscall and prctl uses only integer arguments on the current process.
    unsafe {
        for (resource, cap) in [
            (libc::RLIMIT_CORE, 0),
            (libc::RLIMIT_FSIZE, 0),
            (libc::RLIMIT_CPU, 120),
            (libc::RLIMIT_NOFILE, 64),
        ] {
            let mut limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::getrlimit(resource, &mut limit) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            limit.rlim_cur = limit.rlim_cur.min(cap);
            limit.rlim_max = limit.rlim_cur;
            if libc::setrlimit(resource, &limit) != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        #[cfg(target_os = "linux")]
        {
            let memory = libc::rlimit {
                rlim_cur: 3 << 30,
                rlim_max: 3 << 30,
            };
            if libc::setrlimit(libc::RLIMIT_AS, &memory) != 0
                || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                || libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
        }
    }
    isolate_io()
}

#[cfg(target_os = "macos")]
fn isolate_io() -> std::io::Result<()> {
    #[link(name = "sandbox")]
    unsafe extern "C" {
        fn sandbox_init(
            profile: *const libc::c_char,
            flags: u64,
            error: *mut *mut libc::c_char,
        ) -> i32;
    }
    // Keep existing anonymous pipes usable. No path opens or network operations.
    let profile = c"(version 1)(deny default)(allow sysctl-read)(allow mach-lookup (global-name \"com.apple.system.logger\"))";
    // SAFETY: static NUL-terminated profile, no error buffer requested.
    if unsafe { sandbox_init(profile.as_ptr(), 0, std::ptr::null_mut()) } != 0 {
        return Err(std::io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn isolate_io() -> std::io::Result<()> {
    use libc::*;
    // Only anonymous computation and inherited descriptors. Install across
    // every thread, including the prestarted Rayon pool. No clone or exec.
    #[cfg(target_arch = "x86_64")]
    const ARCH: u32 = 0xc000003e;
    #[cfg(target_arch = "aarch64")]
    const ARCH: u32 = 0xc00000b7;
    let ins = |code, jt, jf, k| sock_filter { code, jt, jf, k };
    let mut filter = vec![
        ins(0x20, 0, 0, 4), // seccomp_data.arch
        ins(0x15, 1, 0, ARCH),
        ins(0x06, 0, 0, SECCOMP_RET_KILL_PROCESS),
        ins(0x20, 0, 0, 0), // seccomp_data.nr
    ];
    for syscall in [
        SYS_read,
        SYS_write,
        SYS_writev,
        SYS_close,
        SYS_fstat,
        SYS_futex,
        SYS_clock_gettime,
        SYS_sched_yield,
        SYS_sched_getaffinity,
        SYS_getrandom,
        SYS_mmap,
        SYS_mprotect,
        SYS_munmap,
        SYS_mremap,
        SYS_madvise,
        SYS_brk,
        SYS_rt_sigaction,
        SYS_rt_sigprocmask,
        SYS_rt_sigreturn,
        SYS_sigaltstack,
        SYS_getpid,
        SYS_gettid,
        SYS_exit,
        SYS_exit_group,
    ] {
        filter.push(ins(0x15, 0, 1, syscall as u32));
        filter.push(ins(0x06, 0, 0, SECCOMP_RET_ALLOW));
    }
    filter.push(ins(0x06, 0, 0, SECCOMP_RET_ERRNO | EPERM as u32));
    let program = sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_mut_ptr(),
    };
    // SAFETY: program and its instruction buffer live through the kernel copy.
    if unsafe {
        syscall(
            SYS_seccomp,
            SECCOMP_SET_MODE_FILTER,
            SECCOMP_FILTER_FLAG_TSYNC,
            &program,
        )
    } != 0
    {
        return Err(std::io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn worker_limits_initialize_in_child() {
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "worker_limit_child", "--ignored"])
        .status()
        .unwrap();
    assert!(status.success());
}

#[cfg(test)]
#[test]
#[ignore = "runs only in a disposable process"]
fn worker_limit_child() {
    #[cfg(unix)]
    let executable = std::env::current_exe().unwrap();
    #[cfg(target_os = "linux")]
    rayon::ThreadPoolBuilder::new()
        .num_threads(2)
        .build_global()
        .unwrap();
    restrict_worker().unwrap();
    #[cfg(unix)]
    {
        assert!(std::fs::File::open(executable).is_err());
        assert!(std::net::TcpListener::bind("127.0.0.1:0").is_err());
        assert!(std::net::UdpSocket::bind("127.0.0.1:0").is_err());
    }
    #[cfg(windows)]
    assert!(
        std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--list")
            .status()
            .is_err()
    );
    #[cfg(target_os = "linux")]
    // SAFETY: prctl itself is denied after the filter is installed.
    unsafe {
        assert_eq!(libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0), -1);
        assert_eq!(libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0), -1);
    }
}

#[cfg(windows)]
#[path = "../windows_worker.rs"]
mod windows_worker;

fn main() -> Result<(), Box<dyn Error>> {
    #[cfg(windows)]
    if let Some(mode) = std::env::args().nth(1)
        && matches!(
            mode.as_str(),
            "--export-exit"
                | "--verify-exit"
                | "--export-bridge"
                | "--verify-bridge"
                | "--prove-deposit"
                | "--verify-deposit"
                | "--prove-batch"
                | "--verify-batch"
                | "--isolation-probe"
        )
        && !windows_worker::contained()?
    {
        return windows_worker::launch(&mode).map_err(Into::into);
    }
    #[cfg(target_os = "linux")]
    rayon::ThreadPoolBuilder::new()
        .num_threads(2)
        .build_global()?;
    restrict_worker()?;
    #[cfg(windows)]
    if std::env::args().nth(1).as_deref() == Some("--isolation-probe") {
        let mut path = String::new();
        std::io::stdin().read_line(&mut path)?;
        std::fs::File::open(path.trim()).expect_err("worker read a host file");
        let mut port = String::new();
        std::io::stdin().read_line(&mut port)?;
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port.trim().parse::<u16>()?));
        std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_secs(2))
            .expect_err("worker reached a loopback listener");
        println!("restricted");
        return Ok(());
    }
    match std::env::args().nth(1).as_deref() {
        Some("--prove-batch") => return batch(true),
        Some("--verify-batch") => return batch(false),
        Some("--prove-deposit") => return deposit(true),
        Some("--verify-deposit") => return deposit(false),
        _ => {}
    }
    let bridge = Bridge {
        profile: [0x54; 32],
        pool_id: [0; 32],
        payout: [0; 48],
    };
    let receivers = [
        note_encryption::ReceiverKey::generate()?,
        note_encryption::ReceiverKey::generate()?,
    ];
    let initial = note_encryption::NoteOpening {
        amount: 42,
        rho: {
            let mut rho = [0; 32];
            getrandom::fill(&mut rho)?;
            rho
        },
    };
    let mut pool = Pool {
        leaves: vec![note_encryption::note_commitment(
            &bridge.profile,
            &receivers[0].spend_key_commitment(),
            &initial,
        )],
        spent: Default::default(),
    };
    let Some(received) = spend(&bridge, &mut pool, &receivers, 0, 0, initial)? else {
        assert_eq!(pool.leaves.len(), 1);
        assert!(pool.spent.is_empty());
        return Ok(());
    };
    assert_eq!(received.amount, 21);
    // The second receiver spends the decrypted output at position 2.
    assert!(spend(&bridge, &mut pool, &receivers, 1, 2, received)?.is_some());
    assert_eq!(pool.spent.len(), 2);
    assert_eq!(pool.leaves.len(), 5);
    println!("Chained recipient spend, replay rejection and snapshot rollback passed");
    Ok(())
}

fn spend(
    bridge: &Bridge,
    pool: &mut Pool,
    receivers: &[note_encryption::ReceiverKey; 2],
    owner: usize,
    leaf: u32,
    opening: note_encryption::NoteOpening,
) -> Result<Option<note_encryption::NoteOpening>, Box<dyn Error>> {
    let args: Vec<_> = std::env::args().collect();
    let builder = CircuitBuilder::new();
    let profile = public_digest(&builder);
    let input = add_note(&builder, profile, true, false);
    let exit = args
        .iter()
        .any(|arg| matches!(arg.as_str(), "--export-exit" | "--verify-exit"));
    let outputs: Vec<_> = (0..if exit { 0 } else { 2 })
        .map(|_| add_note(&builder, profile, false, true))
        .collect();
    let fee = builder.add_inout();
    if exit {
        builder.assert_eq("withdraw_entire_note", input.amount, fee);
    } else {
        let (outputs_sum, output_carry) = builder.iadd(outputs[0].amount, outputs[1].amount);
        assert_no_u64_overflow(&builder, "outputs_sum_no_overflow", output_carry);
        let (outputs_and_fee, fee_carry) = builder.iadd(outputs_sum, fee);
        assert_no_u64_overflow(&builder, "outputs_fee_sum_no_overflow", fee_carry);
        builder.assert_eq(
            "input_equals_outputs_and_fee",
            input.amount,
            outputs_and_fee,
        );
    }
    let nullifier = public_digest(&builder);
    let (computed_root, sibling_wires, directions) = add_membership(&builder, input.commitment);
    // The low bit is the leaf-level branch. No separate position witness.
    let mut position = builder.add_constant_64(0);
    for (level, &direction) in directions.iter().enumerate() {
        position = builder.bxor(position, builder.shr(direction, 63 - level as u32));
    }
    let mut nullifier_parts = Vec::with_capacity(25);
    nullifier_parts.extend(profile);
    nullifier_parts.extend(input.secret.expect("input spend secret"));
    nullifier_parts.extend(input.commitment);
    nullifier_parts.push(position);
    assert_digest(
        &builder,
        "nullifier",
        hash_wires(&builder, nullifier::DOMAIN, &nullifier_parts, 104),
        nullifier,
    );

    let root = public_digest(&builder);
    assert_digest(&builder, "membership_root", computed_root, root);
    let encrypted_bundle = public_digest(&builder);
    let encrypted_bundle_binding = public_digest(&builder);
    assert_digest(
        &builder,
        "encrypted_bundle_statement_binding",
        hash_wires(&builder, BUNDLE_BIND_DOMAIN, &encrypted_bundle, 36),
        encrypted_bundle_binding,
    );

    let circuit = builder.build();
    if args.iter().any(|arg| arg == "--verify-exit") {
        let mut stdin = std::io::stdin().lock();
        let profile = read::<32>(&mut stdin)?;
        let anchor = read::<32>(&mut stdin)?;
        let parent = read::<32>(&mut stdin)?;
        let amount = u64::from_be_bytes(read(&mut stdin)?);
        let destination = read::<48>(&mut stdin)?;
        let nf = read::<32>(&mut stdin)?;
        let mut proof = Vec::new();
        stdin.take(390_001).read_to_end(&mut proof)?;
        if proof.len() > 390_000 {
            return Err("oversized exit proof".into());
        }
        let verifier =
            ZKVerifier::<Sha256HashSuite>::setup(circuit.constraint_system().clone(), 1)?;
        verify_exit(
            &verifier,
            &profile,
            amount,
            &nf,
            &anchor,
            &parent,
            &destination,
            proof,
        )?;
        println!("verified");
        return Ok(None);
    }
    if args.iter().any(|arg| arg == "--verify-bridge") {
        let verifier =
            ZKVerifier::<Sha256HashSuite>::setup(circuit.constraint_system().clone(), 1)?;
        verify_bridge(&verifier)?;
        return Ok(None);
    }
    let exporting = exit || args.iter().any(|arg| arg == "--export-bridge");
    let mut stdin = std::io::stdin().lock();
    let context = if exporting {
        Bridge {
            profile: read(&mut stdin)?,
            pool_id: read(&mut stdin)?,
            payout: read(&mut stdin)?,
        }
    } else {
        *bridge
    };
    let debit = if exporting {
        u64::from_be_bytes(read(&mut stdin)?)
    } else {
        1
    };
    let payout = context.payout;
    let leaf = if exporting {
        u32::from_be_bytes(read(&mut stdin)?)
    } else {
        leaf
    };
    let invalid_membership = args.iter().any(|arg| arg == "--invalid-membership");
    let wrong_secret = args.iter().any(|arg| arg == "--wrong-secret");
    let invalid_balance = args.iter().any(|arg| arg == "--invalid-balance");
    let mutate_public_nullifier = args.iter().any(|arg| arg == "--mutate-public-nullifier");
    let mutate_public_profile = args.iter().any(|arg| arg == "--mutate-public-profile");
    let mutate_output_ciphertext = args.iter().any(|arg| arg == "--mutate-output-ciphertext");
    let mutate_output_commitment = args.iter().any(|arg| arg == "--mutate-output-commitment");
    let profile_id = context.profile;
    let (mut root_value, siblings) = pool.tree(if exporting { 0 } else { leaf as usize });
    let part = if args.iter().any(|arg| arg == "--zero-output") {
        0
    } else {
        (opening.amount - 1) / 2
    };
    let outgoing_view_key = note_encryption::OutgoingViewKey::generate();
    let mut path = SpendWitness {
        amount: opening.amount,
        secret: *receivers[owner].spend_secret_for_prototype_witness(),
        rho: opening.rho,
        output_amounts: [part, opening.amount - part - 1 - u64::from(invalid_balance)],
        output_spend_key_commitments: std::array::from_fn(|index| {
            receivers[index].spend_key_commitment()
        }),
        output_rhos: [[0; 32]; 2],
        siblings,
        directions: std::array::from_fn(|level| ((leaf >> level) & 1) as u8),
    };
    for rho in &mut path.output_rhos {
        getrandom::fill(rho)?;
    }
    let mut supplied = Vec::new();
    if exporting {
        path.amount = u64::from_be_bytes(read(&mut stdin)?);
        path.secret = read(&mut stdin)?;
        path.rho = read(&mut stdin)?;
        root_value = read(&mut stdin)?;
        for sibling in &mut path.siblings {
            *sibling = read(&mut stdin)?;
        }
        for index in 0..outputs.len() {
            path.output_amounts[index] = u64::from_be_bytes(read(&mut stdin)?);
            path.output_spend_key_commitments[index] = read(&mut stdin)?;
            path.output_rhos[index] = read(&mut stdin)?;
            supplied.push(note_encryption::EncryptedOutput::decode(&read::<2353>(
                &mut stdin,
            )?)?);
        }
    }
    let output_notes = [
        note_encryption::NoteOpening {
            amount: path.output_amounts[0],
            rho: path.output_rhos[0],
        },
        note_encryption::NoteOpening {
            amount: path.output_amounts[1],
            rho: path.output_rhos[1],
        },
    ];
    let mut encrypted_outputs = if exporting {
        supplied
    } else {
        let generated_outputs = [
            note_encryption::encrypt_output(
                &receivers[0].public_bytes(),
                &outgoing_view_key.public_bytes(),
                &profile_id,
                0,
                &path.output_spend_key_commitments[0],
                &output_notes[0],
            )?,
            note_encryption::encrypt_output(
                &receivers[1].public_bytes(),
                &outgoing_view_key.public_bytes(),
                &profile_id,
                1,
                &path.output_spend_key_commitments[1],
                &output_notes[1],
            )?,
        ];
        vec![
            note_encryption::EncryptedOutput::decode(&generated_outputs[0].encode())?,
            note_encryption::EncryptedOutput::decode(&generated_outputs[1].encode())?,
        ]
    };
    let prove_mismatched_recipient_ciphertext = args
        .iter()
        .any(|arg| arg == "--prove-mismatched-recipient-ciphertext");
    if prove_mismatched_recipient_ciphertext {
        if exporting {
            return Err("mismatched-recipient-ciphertext mode cannot export a spend".into());
        }
        encrypted_outputs[0].recipient_ciphertext.ciphertext[0] ^= 1;
    }
    let bind = |digest: [u8; 32]| {
        if exporting {
            bridge_digest(&context.pool_id, &payout, &digest)
        } else {
            digest
        }
    };
    let bundle_digest_value = if exit {
        exit_digest(&context.pool_id, &payout)
    } else {
        bind(encrypted_bundle_digest(&encrypted_outputs))
    };
    let bundle_binding_value = bundle_statement_digest(&bundle_digest_value);
    let nk = hash(KEY_DOMAIN, &[&path.secret]);
    let commitment_value = note_commitment(&profile_id, path.amount, &nk, &path.rho);
    let claimed_position = leaf ^ u32::from(args.iter().any(|arg| arg == "--wrong-position"));
    let nullifier_value = nullifier::derive(
        &profile_id,
        &path.secret,
        &commitment_value,
        claimed_position,
    );
    let mut secret_witness = path.secret;
    if wrong_secret {
        secret_witness[0] ^= 1;
    }
    let mut siblings_witness = path.siblings;
    if invalid_membership {
        siblings_witness[0][0] ^= 1;
    }

    let mut witness = circuit.new_witness_filler();
    fill_digest(profile, profile_id, &mut witness);
    fill_input_note(
        &input,
        path.amount,
        &secret_witness,
        &path.rho,
        &mut witness,
    );
    for index in 0..outputs.len() {
        fill_output_note(
            &outputs[index],
            &profile_id,
            path.output_amounts[index],
            path.output_spend_key_commitments[index],
            &path.output_rhos[index],
            &mut witness,
        );
    }
    if args.iter().any(|arg| arg == "--wide-secret") {
        witness[input.secret.unwrap()[0]].0 |= 1 << 32;
    }
    witness[fee] = Word(debit);
    fill_digest(encrypted_bundle, bundle_digest_value, &mut witness);
    fill_digest(encrypted_bundle_binding, bundle_binding_value, &mut witness);
    fill_digest(nullifier, nullifier_value, &mut witness);
    fill_digest(root, root_value, &mut witness);
    fill_words(&sibling_wires, &siblings_witness.concat(), &mut witness);
    for (wire, direction) in directions.into_iter().zip(path.directions) {
        witness[wire] = Word(u64::from(direction) << 63);
    }

    circuit.populate_wire_witness(&mut witness)?;
    let witness = witness.into_value_vec();
    let constraint_system = circuit.constraint_system();
    constraint_system.verify(&witness)?;

    let setup_started = Instant::now();
    let verifier = ZKVerifier::<Sha256HashSuite>::setup(constraint_system.clone(), 1)?;
    let prover = ZKProver::<OptimalPackedB128, Sha256HashSuite>::setup(&verifier)?;
    let setup_time = setup_started.elapsed();
    let prove_started = Instant::now();
    let mut prover_transcript = ProverTranscript::new(StdChallenger::default());
    prover.prove(&witness, rand::rng(), &mut prover_transcript)?;
    let proof = prover_transcript.finalize();
    if exit {
        verify_exit(
            &verifier,
            &profile_id,
            debit,
            &nullifier_value,
            &root_value,
            &context.pool_id,
            &payout,
            proof.clone(),
        )?;
        let mut stdout = std::io::stdout().lock();
        stdout.write_all(&debit.to_be_bytes())?;
        stdout.write_all(&payout)?;
        stdout.write_all(&nullifier_value)?;
        stdout.write_all(&(proof.len() as u32).to_be_bytes())?;
        stdout.write_all(&proof)?;
        return Ok(None);
    }
    let prove_time = prove_started.elapsed();
    let verify_started = Instant::now();
    let mut verifier_transcript = VerifierTranscript::new(StdChallenger::default(), proof.clone());
    // Reconstruct public inputs from the transaction and chain context.
    let mut encoded = encrypted_outputs[0].encode();
    if mutate_output_commitment {
        encoded[1] ^= 1;
    }
    if mutate_output_ciphertext {
        encoded[1 + 32 + 1088] ^= 1;
    }
    let transaction_outputs = [
        note_encryption::EncryptedOutput::decode(&encoded)?,
        note_encryption::EncryptedOutput::decode(&encrypted_outputs[1].encode())?,
    ];
    let words = |digest: &[u8; 32]| {
        bytes_to_words(digest)
            .into_iter()
            .map(|v| Word(u64::from(v)))
    };
    let mut public: Vec<_> = words(&profile_id).collect();
    for output in &transaction_outputs {
        public.extend(words(&output.commitment));
    }
    public.push(Word(debit));
    public.extend(words(&nullifier_value));
    public.extend(words(&root_value));
    let bundle_digest = bind(encrypted_bundle_digest(&transaction_outputs));
    public.extend(words(&bundle_digest));
    public.extend(words(&bundle_statement_digest(&bundle_digest)));
    if mutate_public_nullifier {
        public[25].0 ^= 1;
    }
    if mutate_public_profile {
        public[0].0 ^= 1;
    }
    let verification = verifier.verify(&public, &mut verifier_transcript);
    if mutate_public_nullifier
        || mutate_public_profile
        || mutate_output_ciphertext
        || mutate_output_commitment
    {
        assert!(
            verification.is_err(),
            "verifier accepted a mutated public input"
        );
        println!("Mutated public input rejected by the verifier");
        return Ok(None);
    }
    verification?;
    verifier_transcript.finalize()?;
    let verify_time = verify_started.elapsed();

    if prove_mismatched_recipient_ciphertext {
        let output = &encrypted_outputs[0];
        if note_encryption::decrypt_note(
            &receivers[0],
            &profile_id,
            0,
            &path.output_spend_key_commitments[0],
            &output.commitment,
            &output.recipient_ciphertext,
        )
        .is_ok()
        {
            return Err("receiver unexpectedly decrypted the mutated ciphertext".into());
        }
        println!(
            "Counterexample confirmed: the proof verified, but the receiver rejected its encrypted output"
        );
        return Ok(None);
    }

    if exporting {
        let mut stdout = std::io::stdout().lock();
        stdout.write_all(&debit.to_be_bytes())?;
        stdout.write_all(&payout)?;
        stdout.write_all(&nullifier_value)?;
        for output in &transaction_outputs {
            stdout.write_all(&output.encode())?;
        }
        stdout.write_all(&proof)?;
        return Ok(None);
    }
    let verified = VerifiedSpend {
        anchor: root_value,
        nullifier: nullifier_value,
        outputs: transaction_outputs
            .each_ref()
            .map(|output| output.commitment),
    };
    let before = pool.clone();
    pool.apply(&verified)?;
    let after = pool.clone();
    assert_eq!(pool.apply(&verified), Err("already spent"));
    assert!(*pool == after);
    *pool = before;
    pool.apply(&verified)?;
    assert!(*pool == after);

    let recipients: [_; 2] = std::array::from_fn(|index| {
        pq_address::PqShieldedAddress::new(
            pq_address::Network::Test,
            profile_id,
            receivers[index].spend_key_commitment(),
            &receivers[index].public_bytes(),
        )
        .expect("valid experimental receiver keys")
    });
    for (index, recipient) in recipients.iter().enumerate() {
        assert_eq!(recipient.network(), pq_address::Network::Test);
        assert_eq!(recipient.profile(), profile_id);
        assert_eq!(
            recipient.public_key(),
            receivers[index].public_bytes().as_slice()
        );
        assert_eq!(
            recipient.spend_key_commitment(),
            path.output_spend_key_commitments[index]
        );
        let recipient_text = recipient.encode();
        assert_eq!(recipient_text.len(), 1681);
        pq_address::PqShieldedAddress::decode(
            &recipient_text,
            pq_address::Network::Test,
            profile_id,
        )
        .expect("valid experimental recipient address");
    }
    let mut recovered = None;
    for index in 0..2 {
        let output_note = &output_notes[index];
        let encrypted_output = &encrypted_outputs[index];
        assert_eq!(
            encrypted_output.commitment,
            note_commitment(
                &profile_id,
                output_note.amount,
                &path.output_spend_key_commitments[index],
                &output_note.rho,
            )
        );
        let decrypted = note_encryption::decrypt_note(
            &receivers[index],
            &profile_id,
            index as u32,
            &path.output_spend_key_commitments[index],
            &encrypted_output.commitment,
            &encrypted_output.recipient_ciphertext,
        )
        .expect("valid experimental output ciphertext and commitment");
        assert_eq!(&decrypted, output_note);
        if index == 1 {
            recovered = Some(decrypted);
        }
        assert_eq!(
            note_encryption::decrypt_outgoing_note(
                &outgoing_view_key,
                &profile_id,
                index as u32,
                &encrypted_output.commitment,
                &encrypted_output.outgoing_ciphertext,
            )
            .expect("valid experimental outgoing ciphertext and commitment"),
            (
                output_note.clone(),
                path.output_spend_key_commitments[index]
            )
        );
    }

    println!("Binius64 pinned revision: 487127b4af96f5d0c0bf2c960fcd0c706ef13b11");
    println!(
        "Proof accepted: spend-secret, nullifier, and depth-{TREE_DEPTH} membership are linked"
    );
    println!("Encrypted output recovery: both output openings match their commitments");
    println!("Outgoing recovery: sender view key recovers both notes and receiver commitments");
    println!("Setup: {setup_time:?}");
    println!("Prove: {prove_time:?}");
    println!("Verify: {verify_time:?}");
    println!("Proof bytes: {}", proof.len());
    println!("Public words: {}", witness.inout().len());
    println!("AND constraints: {}", constraint_system.n_and_constraints());
    Ok(recovered)
}
