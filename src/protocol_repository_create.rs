use super::*;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepositoryForkSource {
    pub repository: String,
    pub generation: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepositoryCreateRequest {
    pub version: u32,
    pub operation_id: String,
    pub actor: String,
    pub repository: String,
    pub source: Option<RepositoryForkSource>,
    pub policy_generation: u64,
    pub expires_at: u64,
}
impl RepositoryCreateRequest {
    pub fn validate(&self) -> Result<(), String> {
        if self.version != 1
            || self.policy_generation == 0
            || self.policy_generation > NODE_SAFE_INTEGER_MAX
            || self.expires_at == 0
            || self.expires_at > NODE_SAFE_INTEGER_MAX
        {
            return Err("invalid repository creation admission".into());
        }
        crate::binary::oid(&self.operation_id)?;
        repository_component(&self.actor)?;
        repository_name(&self.repository)?;
        if let Some(source) = &self.source {
            repository_name(&source.repository)?;
            crate::binary::oid(&source.generation)?;
            if source.repository == self.repository {
                return Err("fork source and destination coincide".into());
            }
        }
        Ok(())
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepositoryCreateReply {
    pub version: u32,
    pub original: RepositoryCreateRequest,
    pub created: bool,
    pub closed: bool,
    pub initial_state: Option<RepositoryState>,
}
impl RepositoryCreateReply {
    pub fn validate_for(&self, request: &RepositoryCreateRequest) -> Result<(), String> {
        request.validate()?;
        if self.version != 1
            || self.original != *request
            || self.created != self.initial_state.is_some()
            || self.created && self.closed
        {
            return Err("repository creation identity mismatch".into());
        }
        if let Some(state) = &self.initial_state {
            if let Some(source) = &request.source {
                use sha2::Digest;
                if format!("{:x}", sha2::Sha256::digest(crate::binary::encode(state)?))
                    != source.generation
                {
                    return Err("fork initial references differ from the original source".into());
                }
            } else if state.head != "main" || !state.branches.is_empty() || !state.tags.is_empty() {
                return Err("new repository is not empty".into());
            }
        }
        Ok(())
    }
}
