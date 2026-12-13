//! Strict decoding and request-bound response checks for the Hub SSH gateway.
use crate::protocol::{self, Operation, Request, Response};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};

const REQUEST_LIMIT: usize = 16 * 1024 * 1024;

pub(crate) fn read_frame() -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    std::io::stdin()
        .lock()
        .take((REQUEST_LIMIT + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() > REQUEST_LIMIT {
        return Err("SSH read frame exceeds 16 MiB".into());
    }
    Ok(bytes)
}

pub(crate) fn parse(frame: &[u8]) -> Result<(Request, Vec<u8>, &'static str), String> {
    if frame.len() > REQUEST_LIMIT {
        return Err("SSH read frame exceeds 16 MiB".into());
    }
    let (request, payload): (Request, Vec<u8>) = protocol::read_complete_packet(frame)?;
    if request.version != 1 {
        return Err("unsupported SSH request version".into());
    }
    protocol::repository_name(&request.repository)?;
    let kind = match &request.operation {
        Operation::Advertise {} => "advertise",
        Operation::RefsPage { after, expected } => {
            if after.is_some() != expected.is_some() {
                return Err("reference cursor requires a generation".into());
            }
            if let Some(value) = after {
                let name = value
                    .strip_prefix("refs/heads/")
                    .or_else(|| value.strip_prefix("refs/tags/"))
                    .ok_or("invalid reference cursor")?;
                crate::repository::validate_ref_name(name)?;
            }
            if let Some(value) = expected {
                crate::binary::oid(value)?;
            }
            "refs_page"
        }
        Operation::Fetch {} => "fetch",
        Operation::FetchSlice { offset, expected } => {
            if *offset > protocol::MAX_BUNDLE_BYTES || (*offset != 0 && expected.is_none()) {
                return Err("invalid fetch cursor".into());
            }
            if let Some(value) = expected {
                crate::binary::oid(value)?;
            }
            "fetch_slice"
        }
        Operation::ObjectSlice { id, offset } => {
            crate::binary::oid(id)?;
            if *offset > protocol::MAX_BUNDLE_BYTES {
                return Err("invalid object cursor".into());
            }
            "object_slice"
        }
        _ => return Err("SSH gateway permits only repository reads".into()),
    };
    match &request.operation {
        Operation::Fetch {} | Operation::FetchSlice { .. } if !payload.is_empty() => {
            let options: crate::repository::FetchOptions = crate::binary::decode(&payload)?;
            if options.have.len() > 65_536 {
                return Err("too many negotiation roots".into());
            }
            for value in &options.have {
                crate::binary::oid(value)?;
            }
            if let Some(selection) = &options.selection {
                selection.validate()?;
            }
        }
        Operation::Fetch {} | Operation::FetchSlice { .. } => (),
        _ if !payload.is_empty() => return Err("SSH read operation requires empty payload".into()),
        _ => (),
    }
    Ok((request, payload, kind))
}

pub(crate) fn inspect(frame: &[u8]) -> Result<String, String> {
    let (request, payload, kind) = parse(frame)?;
    serde_json::to_string(
        &serde_json::json!({ "version":1, "repositoryId":request.repository.clone(),
        "frameSha256":format!("{:x}", Sha256::digest(frame)), "kind":kind, "request":request,
        "payloadSha256":format!("{:x}", Sha256::digest(&payload)), "payloadBytes":payload.len() }),
    )
    .map_err(|e| e.to_string())
}

fn state(value: &crate::repository::RepositoryState) -> Result<(), String> {
    if value.format != 1
        || (crate::repository::validate_ref_name(&value.head).is_err()
            && crate::binary::oid(&value.head).is_err())
    {
        return Err("invalid repository advertisement".into());
    }
    for (name, id) in value.branches.iter().chain(value.tags.iter()) {
        crate::repository::validate_ref_name(name)?;
        crate::binary::oid(id)?;
    }
    Ok(())
}

fn slice(payload: &[u8], offset: u64, expected: Option<&str>) -> Result<(), String> {
    if payload.len() < 40 {
        return Err("truncated read slice".into());
    }
    let total = u64::from_be_bytes(payload[..8].try_into().map_err(|_| "invalid read slice")?);
    let digest = crate::binary::hex(&payload[8..40]);
    if total == 0
        || total > protocol::MAX_BUNDLE_BYTES
        || offset >= total
        || expected.is_some_and(|value| value != digest)
        || payload.len() - 40 != (total - offset).min(protocol::TRANSFER_CHUNK as u64) as usize
    {
        return Err("invalid read slice identity or extent".into());
    }
    Ok(())
}

pub(crate) fn response(
    request: &Request,
    original_payload: &[u8],
    header: &Response,
    payload: &[u8],
) -> Result<(), String> {
    if header.version != 1 || header.publication_unknown || header.tip.is_some() {
        return Err("invalid SSH read response header".into());
    }
    if !header.ok {
        return if header
            .error
            .as_ref()
            .is_some_and(|value| !value.is_empty() && value.len() <= 4096 && !value.contains('\0'))
            && header.state.is_none()
            && payload.is_empty()
        {
            Ok(())
        } else {
            Err("invalid SSH read rejection".into())
        };
    }
    if header.error.is_some() {
        return Err("successful SSH read contains an error".into());
    }
    match &request.operation {
        Operation::Advertise {} => {
            if !payload.is_empty() {
                return Err("invalid advertisement payload".into());
            }
            state(header.state.as_ref().ok_or("missing advertisement")?)?;
        }
        Operation::RefsPage { after, expected } => {
            if header.state.is_some() {
                return Err("invalid reference response".into());
            }
            let page: protocol::RefPage = crate::binary::decode(payload)?;
            state(&page.state)?;
            crate::binary::oid(&page.generation)?;
            if expected.as_ref().is_some_and(|id| id != &page.generation) {
                return Err("reference generation changed".into());
            }
            let mut names: Vec<_> = page
                .state
                .branches
                .keys()
                .map(|name| format!("refs/heads/{name}"))
                .chain(
                    page.state
                        .tags
                        .keys()
                        .map(|name| format!("refs/tags/{name}")),
                )
                .collect();
            names.sort();
            if names.len() > 256
                || names
                    .iter()
                    .any(|name| after.as_ref().is_some_and(|cursor| name <= cursor))
                || page
                    .next
                    .as_ref()
                    .is_some_and(|next| names.len() != 256 || names.last() != Some(next))
            {
                return Err("invalid reference page".into());
            }
        }
        Operation::Fetch {} => {
            if payload.is_empty() || (original_payload.is_empty() != header.state.is_some()) {
                return Err("invalid fetch response".into());
            }
            if let Some(value) = &header.state {
                state(value)?;
            }
        }
        Operation::FetchSlice { offset, expected } => {
            if expected.is_none() != header.state.is_some() {
                return Err("invalid fetch slice advertisement".into());
            }
            if let Some(value) = &header.state {
                state(value)?;
            }
            slice(payload, *offset, expected.as_deref())?;
        }
        Operation::ObjectSlice { offset, id } => {
            if header.state.is_some() {
                return Err("invalid object slice advertisement".into());
            }
            slice(payload, *offset, Some(id))?;
        }
        _ => return Err("invalid SSH read response operation".into()),
    }
    Ok(())
}

pub(crate) fn write_response(
    request: &Request,
    original_payload: &[u8],
    header: &Response,
    payload: &[u8],
) -> Result<(), String> {
    response(request, original_payload, header, payload)?;
    protocol::write_packet(&mut std::io::stdout().lock(), header, payload)?;
    std::io::stdout().lock().flush().map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn frame(operation: Operation, payload: &[u8]) -> Vec<u8> {
        let request = Request {
            version: 1,
            repository: "00000000-0000-4000-8000-000000000001".into(),
            operation,
        };
        let mut bytes = Vec::new();
        protocol::write_packet(&mut bytes, &request, payload).unwrap();
        bytes
    }
    fn success() -> Response {
        Response {
            version: 1,
            ok: true,
            publication_unknown: false,
            error: None,
            state: None,
            tip: None,
        }
    }

    #[test]
    fn canonical_ssh_frame_allows_fetch_options_and_rejects_writes_or_trailing_data() {
        let payload = crate::binary::encode(&crate::repository::FetchOptions {
            selection: None,
            have: vec!["a".repeat(64)],
        })
        .unwrap();
        let input = frame(Operation::Fetch {}, &payload);
        let (request, parsed, kind) = parse(&input).unwrap();
        assert_eq!(kind, "fetch");
        assert_eq!(parsed, payload);
        let value: serde_json::Value = serde_json::from_str(&inspect(&input).unwrap()).unwrap();
        assert_eq!(value["repositoryId"], request.repository);
        assert_eq!(
            value["frameSha256"],
            format!("{:x}", Sha256::digest(&input))
        );
        assert_eq!(
            value["payloadSha256"],
            format!("{:x}", Sha256::digest(&payload))
        );
        let bad = crate::binary::encode(&crate::repository::FetchOptions {
            selection: None,
            have: vec!["bad".into()],
        })
        .unwrap();
        assert!(parse(&frame(Operation::Fetch {}, &bad)).is_err());
        let write = Operation::Push {
            branch: "main".into(),
            expected: None,
            force: false,
        };
        assert!(parse(&frame(write, &[])).is_err());
        assert!(parse(&frame(Operation::Advertise {}, b"extra")).is_err());
        let mut trailing = input;
        trailing.push(0);
        assert!(parse(&trailing).is_err());
        assert!(parse(&frame(
            Operation::RefsPage {
                after: Some("refs/heads/main".into()),
                expected: None
            },
            &[]
        ))
        .is_err());
    }

    #[test]
    fn ssh_read_responses_bind_slice_identity_extent_and_preserve_rejections() {
        let id = "ab".repeat(32);
        let request = Request {
            version: 1,
            repository: "project".into(),
            operation: Operation::ObjectSlice {
                id: id.clone(),
                offset: 2,
            },
        };
        let mut payload = 5u64.to_be_bytes().to_vec();
        payload.extend_from_slice(&crate::binary::oid(&id).unwrap());
        payload.extend_from_slice(b"abc");
        response(&request, &[], &success(), &payload).unwrap();
        assert!(response(&request, &[], &success(), &payload[..payload.len() - 1]).is_err());
        payload[8] ^= 1;
        assert!(response(&request, &[], &success(), &payload).is_err());
        let rejected = Response {
            version: 1,
            ok: false,
            publication_unknown: false,
            error: Some("RPC packet exceeds 64 MiB".into()),
            state: None,
            tip: None,
        };
        response(&request, &[], &rejected, &[]).unwrap();
        assert!(response(&request, &[], &rejected, b"unexpected").is_err());
    }
}
