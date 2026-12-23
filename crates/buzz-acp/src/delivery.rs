//! Verify that the relay stored an actual reply to an authorized human input.

use std::time::Duration;

use buzz_core::kind::KIND_STREAM_MESSAGE;
use nostr::{Event, EventId, PublicKey, Timestamp};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::queue::parse_thread_tags;
use crate::relay::RestClient;

/// Persisted separately from the input so a publication retry never reruns work.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) enum ReplyPhase {
    #[default]
    Work,
    ReplyOnly,
    VerifyOnly,
}

/// Receipt check for one input that passed current admission rules.
pub(crate) struct ReplyCheck {
    pub request: ReplyRequirement,
    pub phase: ReplyPhase,
}

/// The conversation, direct parent, and human recipient required for a reply.
pub(crate) struct ReplyRequirement {
    channel: Uuid,
    input: EventId,
    root: EventId,
    human: PublicKey,
    since: Timestamp,
}

impl ReplyRequirement {
    /// Bind the receipt to a signed stream message already admitted by the harness.
    pub(crate) fn new(channel: Uuid, event: &Event) -> Option<Self> {
        if event.kind.as_u16() as u32 != KIND_STREAM_MESSAGE
            || event.verify().is_err()
            || !in_channel(event, channel)
        {
            return None;
        }
        let root = parse_thread_tags(event)
            .root_event_id
            .and_then(|id| EventId::from_hex(&id).ok())
            .unwrap_or(event.id);
        Some(Self {
            channel,
            input: event.id,
            root,
            human: event.pubkey,
            since: event.created_at,
        })
    }

    /// Explicitly bind the CLI reply to the request. The CLI resolves its thread root.
    pub(crate) fn instruction(&self, phase: ReplyPhase) -> String {
        let scope = format!(
            "For this human request, post your answer using buzz messages send --channel {} --reply-to {} --mention {} --content <answer>. This direct reply takes precedence over generic thread and reply defaults. Confirm accepted=true and an event_id. If they asked for a separate top-level post, also reply here with its status.",
            self.channel, self.input.to_hex(), self.human.to_hex()
        );
        match phase {
            ReplyPhase::Work => scope,
            ReplyPhase::ReplyOnly => format!(
                "The previous turn ended without a verified Buzz reply. Only publish a truthful answer or status for this request. Use existing session context and read-only receipts. Do not redo the task or create, file, change, approve, or share anything. If you cannot verify completion, say so. {scope}"
            ),
            ReplyPhase::VerifyOnly => String::new(),
        }
    }

    fn matches(&self, reply: &Event, agent: PublicKey, now: Timestamp) -> bool {
        if reply.pubkey != agent
            || reply.kind.as_u16() as u32 != KIND_STREAM_MESSAGE
            || reply.content.trim().is_empty()
            || reply.created_at < self.since
            || reply.created_at.as_secs() > now.as_secs().saturating_add(60)
            || !in_channel(reply, self.channel)
            || reply.verify().is_err()
        {
            return false;
        }
        let thread = parse_thread_tags(reply);
        thread.parent_event_id.as_deref() == Some(self.input.to_hex().as_str())
            && thread.root_event_id.as_deref() == Some(self.root.to_hex().as_str())
            && thread.mentioned_pubkeys.contains(&self.human.to_hex())
    }

    /// Read the exact reply from the same authenticated relay and conversation.
    pub(crate) async fn probe(&self, rest: &RestClient) -> ReplyProbe {
        use nostr::{Alphabet, Filter, Kind, SingleLetterTag};

        const LIMIT: usize = 100;
        let filter = Filter::new()
            .kind(Kind::Custom(KIND_STREAM_MESSAGE as u16))
            .author(rest.keys.public_key())
            .custom_tags(
                SingleLetterTag::lowercase(Alphabet::H),
                [self.channel.to_string()],
            )
            .custom_tags(
                SingleLetterTag::lowercase(Alphabet::E),
                [self.input.to_hex()],
            )
            .since(self.since)
            .limit(LIMIT);
        let response =
            match tokio::time::timeout(Duration::from_secs(3), rest.query(&[filter])).await {
                Ok(Ok(response)) => response,
                _ => return ReplyProbe::Unavailable,
            };
        let Some(events) = response.as_array() else {
            return ReplyProbe::Unavailable;
        };
        for value in events {
            let Ok(event) = serde_json::from_value::<Event>(value.clone()) else {
                return ReplyProbe::Unavailable;
            };
            if self.matches(&event, rest.keys.public_key(), Timestamp::now()) {
                tracing::info!(input_id = %self.input.to_hex(), reply_id = %event.id.to_hex(), "verified human reply");
                return ReplyProbe::Verified;
            }
        }
        if events.len() >= LIMIT {
            ReplyProbe::Unavailable
        } else {
            ReplyProbe::Missing
        }
    }

    /// Report a delivery failure to the original requester without copying model text.
    pub(crate) async fn report_failure(&self, rest: &RestClient) -> bool {
        let thread = buzz_sdk::ThreadRef {
            root_event_id: self.root,
            parent_event_id: self.input,
        };
        let Ok(builder) = buzz_sdk::build_message(
            self.channel,
            "I couldn't confirm that my answer to this request was delivered. I also can't confirm its status in this message.",
            Some(&thread), &[&self.human.to_hex()], false, &[],
        ) else { return false; };
        let Ok(event) = builder.sign_with_keys(&rest.keys) else {
            return false;
        };
        let Ok(Ok(result)) =
            tokio::time::timeout(Duration::from_secs(5), rest.submit_event(&event)).await
        else {
            return false;
        };
        let accepted = result.get("accepted").and_then(serde_json::Value::as_bool) == Some(true)
            && result.get("event_id").and_then(serde_json::Value::as_str)
                == Some(event.id.to_hex().as_str());
        if accepted {
            tracing::warn!(input_id = %self.input.to_hex(), reply_id = %event.id.to_hex(), "posted human reply failure notice");
        }
        accepted
    }
}

fn in_channel(event: &Event, channel: Uuid) -> bool {
    let channel = channel.to_string();
    let mut tags = event
        .tags
        .iter()
        .filter(|tag| tag.as_slice().first().is_some_and(|key| key == "h"));
    tags.next().and_then(|tag| tag.as_slice().get(1)) == Some(&channel) && tags.next().is_none()
}

/// A failed or incomplete read never proves that a post is absent.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ReplyProbe {
    Verified,
    Missing,
    Unavailable,
}

#[cfg(test)]
mod tests {
    use super::*;
    use nostr::{EventBuilder, Keys, Kind, Tag};

    #[test]
    fn only_a_signed_notifying_direct_reply_in_the_original_channel_qualifies() {
        let human = Keys::generate();
        let bot = Keys::generate();
        let channel = Uuid::new_v4();
        let root = EventId::from_hex(&"ab".repeat(32)).unwrap();
        let h = Tag::parse(["h", &channel.to_string()]).unwrap();
        let root_tag = Tag::parse(["e", &root.to_hex(), "", "root"]).unwrap();
        let now = Timestamp::from(100);
        let input = EventBuilder::new(Kind::Custom(KIND_STREAM_MESSAGE as u16), "Question")
            .tags([h.clone(), root_tag.clone()])
            .custom_created_at(now)
            .sign_with_keys(&human)
            .unwrap();
        let requirement = ReplyRequirement::new(channel, &input).unwrap();
        let parent = Tag::parse(["e", &input.id.to_hex(), "", "reply"]).unwrap();
        let notify = Tag::parse(["p", &human.public_key().to_hex()]).unwrap();
        let reply = |tags: Vec<Tag>, keys: &Keys| {
            EventBuilder::new(Kind::Custom(KIND_STREAM_MESSAGE as u16), "Answer")
                .tags(tags)
                .custom_created_at(now)
                .sign_with_keys(keys)
                .unwrap()
        };
        let tags = vec![h.clone(), root_tag.clone(), parent.clone(), notify.clone()];
        let valid = reply(tags.clone(), &bot);
        assert!(requirement.matches(&valid, bot.public_key(), now));
        assert!(!requirement.matches(&reply(tags, &human), bot.public_key(), now));
        assert!(!requirement.matches(
            &reply(vec![h.clone(), root_tag.clone(), notify], &bot),
            bot.public_key(),
            now
        ));
        assert!(!requirement.matches(
            &reply(vec![h, root_tag, parent], &bot),
            bot.public_key(),
            now
        ));
        assert!(!ReplyRequirement {
            channel: Uuid::new_v4(),
            ..requirement
        }
        .matches(&valid, bot.public_key(), now));
    }
}
