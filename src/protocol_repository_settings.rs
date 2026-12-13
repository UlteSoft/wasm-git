use super::*;
use crate::pull::MergeMethod;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum HostingState {
    #[default]
    Active,
    Archived,
    Deleted,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HostingRule {
    pub reference: String,
    pub required_reviews: u16,
    pub check_issuers: BTreeMap<String, Vec<String>>,
    pub methods: Vec<MergeMethod>,
}
impl HostingRule {
    fn validate(&self) -> Result<(), String> {
        let pattern = self
            .reference
            .strip_prefix("refs/heads/")
            .or_else(|| self.reference.strip_prefix("refs/tags/"))
            .ok_or("invalid protected namespace")?;
        if pattern != "*" {
            crate::repository::validate_ref_name(
                pattern
                    .strip_suffix('*')
                    .unwrap_or(pattern)
                    .trim_end_matches('/'),
            )?;
        }
        if self.reference.len() > 150
            || self.required_reviews > 64
            || self.check_issuers.len() > 32
            || self.methods.is_empty()
            || self.methods.len() > 3
            || self
                .methods
                .iter()
                .enumerate()
                .any(|(i, m)| self.methods[..i].contains(m))
        {
            return Err("invalid hosted reference rule".into());
        }
        for (context, principals) in &self.check_issuers {
            if context.trim().is_empty()
                || context.len() > 128
                || context.chars().any(char::is_control)
                || principals.is_empty()
                || principals.len() > 32
                || principals.iter().collect::<BTreeSet<_>>().len() != principals.len()
            {
                return Err("invalid check issuer set".into());
            }
            for principal in principals {
                repository_component(principal)?;
            }
        }
        Ok(())
    }
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct HostingSettings {
    pub revision: u64,
    pub state: HostingState,
    pub rules: Vec<HostingRule>,
}
impl HostingSettings {
    pub fn validate(&self) -> Result<(), String> {
        if self.revision > NODE_SAFE_INTEGER_MAX
            || self.rules.len() > 64
            || self
                .rules
                .iter()
                .map(|r| &r.reference)
                .collect::<BTreeSet<_>>()
                .len()
                != self.rules.len()
        {
            return Err("invalid hosted settings".into());
        }
        for rule in &self.rules {
            rule.validate()?;
        }
        Ok(())
    }
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HostingChange {
    Archive,
    Delete,
    Protect(Vec<HostingRule>),
    Delegate(HostingDelegations),
    Enroll,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HostingDelegations {
    pub managers: Vec<String>,
    pub shares: Vec<HostingShare>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HostingShare {
    pub repository: String,
    pub actor: String,
}

impl HostingDelegations {
    pub fn validate(&self, source: &str) -> Result<(), String> {
        if self.managers.len() > 32
            || self.shares.len() > 64
            || self.managers.iter().collect::<BTreeSet<_>>().len() != self.managers.len()
            || self
                .shares
                .iter()
                .map(|s| (&s.repository, &s.actor))
                .collect::<BTreeSet<_>>()
                .len()
                != self.shares.len()
        {
            return Err("invalid repository delegations".into());
        }
        for principal in &self.managers {
            repository_component(principal)?;
        }
        for share in &self.shares {
            repository_name(&share.repository)?;
            repository_component(&share.actor)?;
            if share.repository == source {
                return Err("a sharing destination must be a different repository".into());
            }
        }
        Ok(())
    }
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HostingRequest {
    pub version: u32,
    pub operation_id: String,
    pub repository: String,
    pub actor: String,
    pub policy_generation: u64,
    pub expires_at: u64,
    pub expected_revision: u64,
    pub change: HostingChange,
}
impl HostingRequest {
    pub fn validate(&self) -> Result<(), String> {
        if self.version != 1
            || self.policy_generation == 0
            || self.policy_generation > NODE_SAFE_INTEGER_MAX
            || self.expected_revision >= NODE_SAFE_INTEGER_MAX
            || self.expires_at == 0
            || self.expires_at > NODE_SAFE_INTEGER_MAX
        {
            return Err("invalid hosting operation".into());
        }
        crate::binary::oid(&self.operation_id)?;
        repository_name(&self.repository)?;
        repository_component(&self.actor)?;
        if let HostingChange::Protect(rules) = &self.change {
            HostingSettings {
                revision: 0,
                state: HostingState::Active,
                rules: rules.clone(),
            }
            .validate()?;
        }
        if let HostingChange::Delegate(delegations) = &self.change {
            delegations.validate(&self.repository)?;
        }
        Ok(())
    }
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HostingOutcome {
    Pending,
    Applied,
    Closed,
    RevisionConflict,
    Unavailable,
    Retained,
    Forbidden,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostingReply {
    pub version: u32,
    pub original: HostingRequest,
    pub outcome: HostingOutcome,
    pub settings: Option<HostingSettings>,
}
impl HostingReply {
    pub fn validate_for(&self, request: &HostingRequest) -> Result<(), String> {
        request.validate()?;
        if self.version != 1
            || self.original != *request
            || self.settings.is_some() != (self.outcome == HostingOutcome::Applied)
        {
            return Err("hosting receipt mismatch".into());
        }
        if let Some(settings) = &self.settings {
            settings.validate()?;
            let revision = request.expected_revision
                + u64::from(!matches!(&request.change, HostingChange::Enroll));
            if settings.revision != revision
                || !match &request.change {
                    HostingChange::Archive => settings.state == HostingState::Archived,
                    HostingChange::Delete => settings.state == HostingState::Deleted,
                    HostingChange::Protect(rules) => {
                        settings.state == HostingState::Active && settings.rules == *rules
                    }
                    HostingChange::Delegate(_) => settings.state == HostingState::Active,
                    HostingChange::Enroll => settings.state == HostingState::Active,
                }
            {
                return Err("hosting settings differ from the requested change".into());
            }
        }
        Ok(())
    }
}
