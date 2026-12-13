//! Versioned Hub SSH push frames. The Hub remains the sole write authority.
use crate::protocol::{self, Operation, Request, UploadBinding};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};

pub(crate) const MAX_BUNDLE: u64 = 256 * 1024 * 1024;
const FRAME_LIMIT: usize = protocol::TRANSFER_CHUNK + 65_556;

fn uuid(value: &str, v4: bool) -> Result<(), String> {
    let bytes = value.as_bytes();
    if bytes.len() != 36
        || ![8, 13, 18, 23].iter().all(|&i| bytes[i] == b'-')
        || bytes.iter().enumerate().any(|(i, b)| {
            ![8, 13, 18, 23].contains(&i) && !b.is_ascii_digit() && !(b'a'..=b'f').contains(b)
        })
        || (v4 && (bytes[14] != b'4' || !matches!(bytes[19], b'8' | b'9' | b'a' | b'b')))
    {
        return Err("invalid canonical UUID".into());
    }
    Ok(())
}

pub(crate) fn repository_uuid(value: &str) -> bool {
    uuid(value, false).is_ok()
}

pub(crate) fn validate_binding(binding: &UploadBinding) -> Result<(), String> {
    binding.validate()?;
    if binding.total > MAX_BUNDLE
        || binding.targets.len() != 1
        || !matches!(binding.operation.as_ref(), Operation::Push { .. })
    {
        return Err("Hub SSH push permits one nonempty branch bundle up to 256 MiB".into());
    }
    if let Operation::Push {
        expected: Some(expected),
        ..
    } = binding.operation.as_ref()
    {
        crate::binary::oid(expected)?;
    }
    Ok(())
}

pub(crate) fn identify<'a>(
    request: &'a Request,
    payload: &[u8],
) -> Result<(&'a str, &'static str), String> {
    if request.version != 1 {
        return Err("unsupported Hub SSH push version".into());
    }
    uuid(&request.repository, false)?;
    let (operation_id, kind) = match &request.operation {
        Operation::HubPushBegin {
            operation_id,
            binding,
        } => {
            validate_binding(binding)?;
            if !payload.is_empty() {
                return Err("begin must have an empty payload".into());
            }
            (operation_id, "begin")
        }
        Operation::HubPushChunk {
            operation_id,
            offset,
        } => {
            if !offset.is_multiple_of(protocol::TRANSFER_CHUNK as u64)
                || *offset >= MAX_BUNDLE
                || payload.is_empty()
                || payload.len() > protocol::TRANSFER_CHUNK
                || offset.saturating_add(payload.len() as u64) > MAX_BUNDLE
            {
                return Err("invalid Hub SSH push chunk".into());
            }
            (operation_id, "chunk")
        }
        Operation::HubPushApply { operation_id } => (operation_id, "apply"),
        Operation::HubPushInspect { operation_id } => (operation_id, "inspect"),
        Operation::HubPushClose { operation_id } => (operation_id, "close"),
        _ => return Err("unsupported Hub SSH push operation".into()),
    };
    uuid(operation_id, true)?;
    if kind != "chunk" && !payload.is_empty() {
        return Err("unexpected Hub SSH push payload".into());
    }
    Ok((operation_id, kind))
}

pub(crate) fn parse(frame: &[u8]) -> Result<(Request, Vec<u8>), String> {
    bounded_frame(frame, protocol::TRANSFER_CHUNK)?;
    let (request, payload): (Request, Vec<u8>) = protocol::read_complete_packet(frame)?;
    identify(&request, &payload)?;
    Ok((request, payload))
}

pub(crate) fn bounded_frame(frame: &[u8], payload_limit: usize) -> Result<(), String> {
    if frame.len() < 20 || frame.len() > FRAME_LIMIT {
        return Err("invalid Hub SSH push frame length".into());
    }
    let metadata = u32::from_be_bytes(
        frame[8..12]
            .try_into()
            .map_err(|_| "invalid metadata length")?,
    ) as usize;
    let payload = u64::from_be_bytes(
        frame[12..20]
            .try_into()
            .map_err(|_| "invalid payload length")?,
    );
    if metadata == 0
        || metadata > 65_536
        || payload > payload_limit as u64
        || 20u64 + metadata as u64 + payload != frame.len() as u64
    {
        return Err("invalid Hub SSH push frame extent".into());
    }
    Ok(())
}

pub(crate) fn inspect(frame: &[u8]) -> Result<String, String> {
    let (request, payload) = parse(frame)?;
    let (operation_id, kind) = identify(&request, &payload)?;
    let mut value = serde_json::json!({ "version": 1, "repositoryId": request.repository.as_str(),
        "operationId": operation_id, "kind": kind, "frameSha256": format!("{:x}", Sha256::digest(frame)) });
    match &request.operation {
        Operation::HubPushBegin { binding, .. } => {
            value["binding"] = serde_json::to_value(binding).map_err(|e| e.to_string())?
        }
        Operation::HubPushChunk { offset, .. } => {
            value["offset"] = (*offset).into();
            value["payloadSha256"] = format!("{:x}", Sha256::digest(&payload)).into();
            value["payloadBase64"] = STANDARD.encode(&payload).into();
        }
        _ => (),
    }
    serde_json::to_string(&value).map_err(|e| e.to_string())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum PushState {
    Missing,
    Ready,
    Applied,
    Rejected,
    Closed,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct PushReply {
    pub version: u32,
    pub repository_id: String,
    pub operation_id: String,
    pub kind: String,
    pub frame_sha256: String,
    pub state: PushState,
    #[serde(deserialize_with = "present_option")]
    pub tip: Option<String>,
    #[serde(deserialize_with = "present_option")]
    pub error: Option<String>,
}

fn present_option<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

impl PushReply {
    fn validate(&self) -> Result<(), String> {
        if self.version != 1
            || !matches!(
                self.kind.as_str(),
                "begin" | "chunk" | "apply" | "inspect" | "close"
            )
        {
            return Err("invalid Hub SSH push reply version or kind".into());
        }
        uuid(&self.repository_id, false)?;
        uuid(&self.operation_id, true)?;
        crate::binary::oid(&self.frame_sha256)?;
        if self
            .error
            .as_ref()
            .is_some_and(|error| error.is_empty() || error.len() > 4096 || error.contains('\0'))
        {
            return Err("invalid Hub SSH push error".into());
        }
        match self.state {
            PushState::Missing
                if self.kind == "inspect" && self.tip.is_none() && self.error.is_none() => {}
            PushState::Ready | PushState::Closed if self.tip.is_none() && self.error.is_none() => {}
            PushState::Applied if self.error.is_none() => {
                crate::binary::oid(self.tip.as_deref().ok_or("missing committed tip")?)
                    .map(|_| ())?
            }
            PushState::Rejected if self.tip.is_none() && self.error.is_some() => (),
            PushState::Unknown if self.tip.is_none() => (),
            _ => return Err("invalid Hub SSH push reply state".into()),
        }
        Ok(())
    }
    pub(crate) fn validate_for(
        &self,
        request: &Request,
        payload: &[u8],
        frame: &[u8],
    ) -> Result<(), String> {
        self.validate()?;
        let (id, kind) = identify(request, payload)?;
        if self.repository_id != request.repository
            || self.operation_id != id
            || self.kind != kind
            || self.frame_sha256 != format!("{:x}", Sha256::digest(frame))
        {
            return Err("Hub SSH push reply does not match its request".into());
        }
        Ok(())
    }
}

pub(crate) fn inspect_cli(args: &[String]) -> Result<String, String> {
    if !args.is_empty() {
        return Err("usage: wasm-git --format json ssh-push-inspect < REQUEST".into());
    }
    inspect(&read_input(FRAME_LIMIT)?)
}

fn read_input(limit: usize) -> Result<Vec<u8>, String> {
    let mut input = Vec::new();
    std::io::stdin()
        .lock()
        .take(limit as u64 + 1)
        .read_to_end(&mut input)
        .map_err(|e| e.to_string())?;
    if input.len() > limit {
        return Err("Hub SSH push input exceeds its limit".into());
    }
    Ok(input)
}

pub(crate) fn write_reply_cli(args: &[String]) -> Result<(), String> {
    if !args.is_empty() {
        return Err("usage: wasm-git --format native ssh-push-reply < REPLY.json".into());
    }
    let input = read_input(65_536)?;
    let reply: PushReply =
        serde_json::from_slice(&input).map_err(|e| format!("invalid Hub SSH push reply: {e}"))?;
    reply.validate()?;
    let mut stdout = std::io::stdout().lock();
    protocol::write_packet(&mut stdout, &reply, &[])?;
    stdout.flush().map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    const REPO: &str = "00000000-0000-4000-8000-000000000001";
    const OP: &str = "00000000-0000-4000-8000-000000000002";
    fn packet(operation: Operation, payload: &[u8]) -> Vec<u8> {
        let mut frame = Vec::new();
        protocol::write_packet(
            &mut frame,
            &Request {
                version: 1,
                repository: REPO.into(),
                operation,
            },
            payload,
        )
        .unwrap();
        frame
    }
    #[test]
    fn bounded_frames_bind_payload_and_refuse_non_push_operations() {
        let binding = UploadBinding::for_payload(
            Operation::Push {
                branch: "main".into(),
                expected: None,
                force: false,
            },
            b"bundle",
        )
        .unwrap();
        let begin = packet(
            Operation::HubPushBegin {
                operation_id: OP.into(),
                binding,
            },
            &[],
        );
        let decoded: serde_json::Value = serde_json::from_str(&inspect(&begin).unwrap()).unwrap();
        assert_eq!(decoded["kind"], "begin");
        assert_eq!(decoded["binding"]["total"], 6);
        let chunk = packet(
            Operation::HubPushChunk {
                operation_id: OP.into(),
                offset: 0,
            },
            b"bundle",
        );
        let decoded: serde_json::Value = serde_json::from_str(&inspect(&chunk).unwrap()).unwrap();
        assert_eq!(decoded["payloadBase64"], STANDARD.encode(b"bundle"));
        assert!(parse(&packet(
            Operation::HubPushChunk {
                operation_id: OP.into(),
                offset: 1
            },
            b"x"
        ))
        .is_err());
        assert!(parse(&packet(
            Operation::HubPushInspect {
                operation_id: OP.into()
            },
            b"x"
        ))
        .is_err());
        assert!(parse(&packet(Operation::Advertise {}, &[])).is_err());
        let mut trailing = begin;
        trailing.push(0);
        assert!(parse(&trailing).is_err());
        let mut forged = chunk;
        forged[12..20].copy_from_slice(&(64u64 * 1024 * 1024).to_be_bytes());
        assert!(parse(&forged).is_err());
    }
    #[test]
    fn reply_is_bound_to_the_exact_request() {
        let frame = packet(
            Operation::HubPushInspect {
                operation_id: OP.into(),
            },
            &[],
        );
        let (request, payload) = parse(&frame).unwrap();
        let mut reply = PushReply {
            version: 1,
            repository_id: REPO.into(),
            operation_id: OP.into(),
            kind: "inspect".into(),
            frame_sha256: format!("{:x}", Sha256::digest(&frame)),
            state: PushState::Missing,
            tip: None,
            error: None,
        };
        reply.validate_for(&request, &payload, &frame).unwrap();
        reply.kind = "begin".into();
        assert!(reply.validate_for(&request, &payload, &frame).is_err());
        reply.kind = "inspect".into();
        reply.repository_id = "00000000-0000-4000-8000-000000000003".into();
        assert!(reply.validate_for(&request, &payload, &frame).is_err());
        reply.repository_id = REPO.into();
        reply.operation_id = "00000000-0000-4000-8000-000000000003".into();
        assert!(reply.validate_for(&request, &payload, &frame).is_err());
        reply.operation_id = OP.into();
        reply.frame_sha256 = "a".repeat(64);
        assert!(reply.validate_for(&request, &payload, &frame).is_err());
        reply.frame_sha256 = format!("{:x}", Sha256::digest(&frame));
        reply.state = PushState::Applied;
        assert!(reply.validate_for(&request, &payload, &frame).is_err());
    }
}
