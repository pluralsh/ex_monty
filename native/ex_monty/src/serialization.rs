use monty::MontyRun;
use rustler::{Binary, Env, NifResult, OwnedBinary, ResourceArc};

use crate::resources::{
    FutureSnapshotResource, FutureSnapshotState, RunnerResource, SnapshotResource, SnapshotState,
};

// Version 3: monty v1.7.0 restructured the serialized form of MontyRun and
// the resumable snapshot types (graph-based values, file imports), so v2
// payloads are wire-incompatible. Bumping the header makes old dumps fail with
// a clean "unsupported format" error instead of a garbled decode. Payloads are
// CBOR (v2 was postcard, which can't decode monty's untagged enums).
const SNAPSHOT_HEADER: &[u8] = b"EXMS\x03";
const FUTURE_SNAPSHOT_HEADER: &[u8] = b"EXMF\x03";

#[derive(serde::Serialize, serde::Deserialize)]
struct RunnerDump {
    runner: MontyRun,
    input_names: Vec<String>,
}

#[rustler::nif(schedule = "DirtyCpu")]
fn dump_runner(env: Env, runner: ResourceArc<RunnerResource>) -> NifResult<Binary> {
    let dump = RunnerDump {
        runner: runner.clone_runner(),
        input_names: runner.input_names().to_vec(),
    };

    let bytes = encode(&dump)?;
    let mut binary = OwnedBinary::new(bytes.len())
        .ok_or_else(|| rustler::Error::RaiseTerm(Box::new("failed to allocate binary")))?;
    binary.as_mut_slice().copy_from_slice(&bytes);
    Ok(binary.release(env))
}

#[rustler::nif(schedule = "DirtyCpu")]
fn load_runner(binary: Binary) -> NifResult<ResourceArc<RunnerResource>> {
    let dump: RunnerDump = decode_exact(binary.as_slice(), "runner")?;
    Ok(ResourceArc::new(RunnerResource::new(
        dump.runner,
        dump.input_names,
    )))
}

#[rustler::nif(schedule = "DirtyCpu")]
fn dump_snapshot(env: Env, snapshot: ResourceArc<SnapshotResource>) -> NifResult<Binary> {
    let snap = snapshot
        .take()
        .ok_or_else(|| rustler::Error::RaiseTerm(Box::new("snapshot already consumed")))?;

    let bytes = encode(&snap)?;

    encode_versioned(env, SNAPSHOT_HEADER, &bytes)
}

fn encode_versioned<'a>(env: Env<'a>, header: &[u8], bytes: &[u8]) -> NifResult<Binary<'a>> {
    let total_len = header
        .len()
        .checked_add(bytes.len())
        .ok_or_else(|| rustler::Error::RaiseTerm(Box::new("serialized snapshot is too large")))?;
    let mut binary = OwnedBinary::new(total_len)
        .ok_or_else(|| rustler::Error::RaiseTerm(Box::new("failed to allocate binary")))?;
    let (header_out, bytes_out) = binary.as_mut_slice().split_at_mut(header.len());
    header_out.copy_from_slice(header);
    bytes_out.copy_from_slice(bytes);
    Ok(binary.release(env))
}

#[rustler::nif(schedule = "DirtyCpu")]
fn load_snapshot(binary: Binary) -> NifResult<ResourceArc<SnapshotResource>> {
    let bytes = strip_header(binary.as_slice(), SNAPSHOT_HEADER, "snapshot")?;
    let snap: SnapshotState = decode_exact(bytes, "snapshot")?;
    Ok(ResourceArc::new(SnapshotResource::new(
        snap.snapshot,
        snap.output_budget,
    )))
}

#[rustler::nif(schedule = "DirtyCpu")]
fn dump_future_snapshot(
    env: Env,
    futures: ResourceArc<FutureSnapshotResource>,
) -> NifResult<Binary> {
    let snap = futures
        .take()
        .ok_or_else(|| rustler::Error::RaiseTerm(Box::new("future snapshot already consumed")))?;

    let bytes = encode(&snap)?;

    encode_versioned(env, FUTURE_SNAPSHOT_HEADER, &bytes)
}

#[rustler::nif(schedule = "DirtyCpu")]
fn load_future_snapshot(binary: Binary) -> NifResult<ResourceArc<FutureSnapshotResource>> {
    let bytes = strip_header(binary.as_slice(), FUTURE_SNAPSHOT_HEADER, "future snapshot")?;
    let snap: FutureSnapshotState = decode_exact(bytes, "future snapshot")?;
    Ok(ResourceArc::new(FutureSnapshotResource::new(
        snap.snapshot,
        snap.output_budget,
    )))
}

fn encode<T: serde::Serialize>(value: &T) -> NifResult<Vec<u8>> {
    minicbor_serde::to_vec(value)
        .map_err(|e| rustler::Error::RaiseTerm(Box::new(format!("serialization error: {e}"))))
}

/// Deserialize a CBOR payload and reject any trailing bytes, so a valid dump
/// with appended garbage doesn't load as if it were intact.
fn decode_exact<T: serde::de::DeserializeOwned>(bytes: &[u8], kind: &str) -> NifResult<T> {
    let mut deserializer = minicbor_serde::Deserializer::new(bytes);
    let value = T::deserialize(&mut deserializer)
        .map_err(|e| rustler::Error::RaiseTerm(Box::new(format!("deserialization error: {e}"))))?;
    if deserializer.decoder().position() != bytes.len() {
        return Err(rustler::Error::RaiseTerm(Box::new(format!(
            "unsupported or corrupt {kind} serialization format"
        ))));
    }
    Ok(value)
}

fn strip_header<'a>(bytes: &'a [u8], header: &[u8], kind: &str) -> NifResult<&'a [u8]> {
    bytes.strip_prefix(header).ok_or_else(|| {
        rustler::Error::RaiseTerm(Box::new(format!(
            "unsupported or corrupt {kind} serialization format"
        )))
    })
}
