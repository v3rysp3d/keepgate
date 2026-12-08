//! Call rates and result sizes: what the `[[limit]]` blocks of a policy
//! enforce.
//!
//! # Rates
//!
//! Each block with a `rate` has token buckets: one for each tool it matches
//! (`per = "tool"`, the default) or one for all of them (`per = "server"`).
//! A bucket holds up to `burst` tokens and gains `count` every period. A
//! call takes one token from every bucket that applies to it, or none: if
//! any is empty the call is refused and nothing is taken.
//!
//! Buckets are in memory, in one keepgate process, which serves one client.
//! They start full and are forgotten when the process ends.
//!
//! # Sizes
//!
//! A result larger than the smallest `max_result` that applies is cut to
//! it, or refused. The size is that of the result as JSON.

use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

use keepgate_policy::{Limit, LimitScope, OversizeResult, Rate};
use serde_json::{Value, json};

/// Most buckets kept. Tool names come from the client, so the map must not
/// grow with them without bound; past this, calls to tools without a bucket
/// share one.
const MAX_BUCKETS: usize = 4096;

/// The bucket key for calls beyond [`MAX_BUCKETS`]. Not a possible tool
/// name's key because it is paired with an empty limit scope marker below.
const OVERFLOW: &str = "\u{0}overflow";

#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: f64,
    updated: Instant,
}

impl Bucket {
    /// The tokens in the bucket at `now`.
    fn level(&self, rate: &Rate, now: Instant) -> f64 {
        let elapsed = now.saturating_duration_since(self.updated).as_secs_f64();
        let gained = elapsed * f64::from(rate.count) / rate.per.as_secs_f64();
        (self.tokens + gained).min(f64::from(rate.burst))
    }
}

/// A call refused for its rate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RateRefusal {
    /// The `id` of the limit block whose bucket was empty.
    pub(crate) limit: String,
    /// What the block allows, for the message.
    pub(crate) allowed: String,
    /// How long until that bucket holds a token again.
    pub(crate) retry_after: Duration,
}

/// The token buckets of one session.
#[derive(Debug, Default)]
pub(crate) struct Buckets {
    buckets: HashMap<(String, String), Bucket>,
}

impl Buckets {
    /// Take one token from every bucket of `limits` that a call to `tool`
    /// draws on, or refuse the call and take none. On a refusal the limit
    /// reported is the one that takes longest to refill.
    pub(crate) fn take<'a>(
        &mut self,
        limits: impl Iterator<Item = &'a Limit>,
        tool: &str,
        now: Instant,
    ) -> Result<(), RateRefusal> {
        let mut drawn = Vec::new();
        let mut refusal: Option<RateRefusal> = None;
        for limit in limits {
            let Some(rate) = limit.rate else { continue };
            let scope = match limit.scope {
                LimitScope::Tool => tool,
                LimitScope::Server => "",
            };
            let mut key = (limit.id.clone(), scope.to_owned());
            if !self.buckets.contains_key(&key) && self.buckets.len() >= MAX_BUCKETS {
                self.forget_full(now);
                if self.buckets.len() >= MAX_BUCKETS {
                    key.1 = OVERFLOW.to_owned();
                }
            }
            let level = self
                .buckets
                .get(&key)
                .map_or(f64::from(rate.burst), |bucket| bucket.level(&rate, now));
            if level >= 1.0 {
                drawn.push((key, level));
            } else {
                let wait = (1.0 - level) * rate.per.as_secs_f64() / f64::from(rate.count);
                // A period of centuries makes a wait no `Duration` holds.
                let retry_after =
                    Duration::try_from_secs_f64(wait.max(0.0)).unwrap_or(Duration::MAX);
                if refusal
                    .as_ref()
                    .is_none_or(|worst| retry_after > worst.retry_after)
                {
                    refusal = Some(RateRefusal {
                        limit: limit.id.clone(),
                        allowed: limit.describe(),
                        retry_after,
                    });
                }
            }
        }
        if let Some(refusal) = refusal {
            return Err(refusal);
        }
        for (key, level) in drawn {
            self.buckets.insert(
                key,
                Bucket {
                    tokens: level - 1.0,
                    updated: now,
                },
            );
        }
        Ok(())
    }

    /// Drop buckets that have not been drawn on for a day: whatever their
    /// rate, they are full again or soon will be, and a fresh bucket starts
    /// full.
    fn forget_full(&mut self, now: Instant) {
        const IDLE: Duration = Duration::from_secs(86_400);
        self.buckets
            .retain(|_, bucket| now.saturating_duration_since(bucket.updated) < IDLE);
    }
}

/// The size cap on a tool's results: the smallest `max_result` of the limit
/// blocks that apply. Between two blocks with the same cap, the one that
/// refuses wins over the one that cuts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SizeCap {
    pub(crate) limit: String,
    pub(crate) max: u64,
    pub(crate) on_oversize: OversizeResult,
}

pub(crate) fn size_cap<'a>(limits: impl Iterator<Item = &'a Limit>) -> Option<SizeCap> {
    limits
        .filter_map(|limit| {
            Some(SizeCap {
                limit: limit.id.clone(),
                max: limit.max_result?,
                on_oversize: limit.on_oversize,
            })
        })
        .min_by_key(|cap| (cap.max, cap.on_oversize == OversizeResult::Truncate))
}

/// What was left out of a result that was cut.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Cut {
    /// Content blocks left out entirely.
    pub(crate) blocks_dropped: usize,
    /// A text block was shortened.
    pub(crate) text_shortened: bool,
    /// `structuredContent` was left out.
    pub(crate) structured_dropped: bool,
}

/// How far over its cap a cut result may be: the notice and the JSON
/// around the content. A result that is still larger after the cut carries
/// its bulk somewhere other than its content, and is refused.
pub(crate) const CUT_ALLOWANCE: u64 = 2048;

pub(crate) fn json_len(value: &Value) -> usize {
    serde_json::to_vec(value).map_or(usize::MAX, |json| json.len())
}

/// Cut a tool result, given as JSON, so that its content fits in `max`
/// bytes, and append `notice(cut)` as a last text block.
///
/// Content blocks are kept whole, in order, while they fit. The first that
/// does not fit is shortened if it is text and left out otherwise, and
/// everything after it is left out. `structuredContent` is kept only if it
/// fits whole in what is left: half a structure is worse than none. The
/// notice and the JSON around the content are not counted.
pub(crate) fn cut_result(result: &mut Value, max: u64, notice: impl FnOnce(Cut) -> String) {
    let mut budget = usize::try_from(max).unwrap_or(usize::MAX);
    let mut cut = Cut {
        blocks_dropped: 0,
        text_shortened: false,
        structured_dropped: false,
    };
    let blocks = result
        .get_mut("content")
        .and_then(Value::as_array_mut)
        .map(std::mem::take)
        .unwrap_or_default();
    let mut kept = Vec::with_capacity(blocks.len());
    let mut full = false;
    for mut block in blocks {
        if full {
            cut.blocks_dropped += 1;
            continue;
        }
        let size = json_len(&block);
        if size <= budget {
            budget -= size;
            kept.push(block);
            continue;
        }
        full = true;
        // Shorten a text block to what is left, at a character boundary.
        // Its JSON is a little longer than its text, so take that off too.
        let text = (block["type"] == "text")
            .then(|| block["text"].as_str())
            .flatten();
        let overhead = text.map_or(0, |text| size.saturating_sub(text.len()));
        match text {
            Some(text) if budget > overhead => {
                let mut end = (budget - overhead).min(text.len());
                while !text.is_char_boundary(end) {
                    end -= 1;
                }
                let shortened = text[..end].to_owned();
                block["text"] = json!(shortened);
                kept.push(block);
                cut.text_shortened = true;
                budget = 0;
            }
            _ => cut.blocks_dropped += 1,
        }
    }
    if result
        .get("structuredContent")
        .is_some_and(|structured| json_len(structured) > budget)
        && let Some(object) = result.as_object_mut()
    {
        object.remove("structuredContent");
        cut.structured_dropped = true;
    }
    kept.push(json!({"type": "text", "text": notice(cut)}));
    result["content"] = Value::Array(kept);
}

#[cfg(test)]
mod tests {
    use keepgate_policy::Config;

    use super::*;

    fn limits(text: &str) -> Vec<Limit> {
        Config::from_toml(&format!("version = 1\n{text}"))
            .unwrap()
            .policy
            .limits()
            .to_vec()
    }

    #[test]
    fn a_bucket_allows_a_burst_then_refills_at_the_rate() {
        let limits = limits("[[limit]]\nrate = \"60/min\"\nburst = 3");
        let mut buckets = Buckets::default();
        let start = Instant::now();
        for _ in 0..3 {
            assert!(buckets.take(limits.iter(), "t", start).is_ok());
        }
        let refusal = buckets.take(limits.iter(), "t", start).unwrap_err();
        assert_eq!(refusal.limit, "1");
        assert_eq!(refusal.retry_after, Duration::from_secs(1));
        // Half a second later there is half a token.
        let later = start + Duration::from_millis(500);
        let refusal = buckets.take(limits.iter(), "t", later).unwrap_err();
        assert_eq!(refusal.retry_after, Duration::from_millis(500));
        // A refused call takes nothing, so one second is still enough.
        let later = start + Duration::from_secs(1);
        assert!(buckets.take(limits.iter(), "t", later).is_ok());
        assert!(buckets.take(limits.iter(), "t", later).is_err());
        // However long it rests, a bucket never holds more than its burst.
        let much_later = start + Duration::from_secs(3600);
        for _ in 0..3 {
            assert!(buckets.take(limits.iter(), "t", much_later).is_ok());
        }
        assert!(buckets.take(limits.iter(), "t", much_later).is_err());
    }

    /// A period as long as the format can write. The wait until the next
    /// token is then longer than a `Duration` can hold, and working it out
    /// used to panic on the first refused call.
    #[test]
    fn the_longest_period_there_is_refuses_without_panicking() {
        let limits = limits("[[limit]]\nrate = \"1/18446744073709551615s\"");
        let mut buckets = Buckets::default();
        let now = Instant::now();
        assert!(buckets.take(limits.iter(), "t", now).is_ok());
        let refusal = buckets.take(limits.iter(), "t", now).unwrap_err();
        assert!(refusal.retry_after > Duration::from_secs(u64::MAX / 2));
        // A day later the bucket is as good as empty still.
        let later = now + Duration::from_secs(86_400);
        assert!(buckets.take(limits.iter(), "t", later).is_err());
    }

    #[test]
    fn buckets_are_per_tool_or_shared() {
        let now = Instant::now();
        let per_tool = limits("[[limit]]\nrate = \"1/min\"");
        let mut buckets = Buckets::default();
        assert!(buckets.take(per_tool.iter(), "a", now).is_ok());
        assert!(buckets.take(per_tool.iter(), "b", now).is_ok());
        assert!(buckets.take(per_tool.iter(), "a", now).is_err());

        let shared = limits("[[limit]]\nrate = \"1/min\"\nper = \"server\"");
        let mut buckets = Buckets::default();
        assert!(buckets.take(shared.iter(), "a", now).is_ok());
        assert!(buckets.take(shared.iter(), "b", now).is_err());
    }

    #[test]
    fn every_limit_that_applies_must_have_a_token_and_a_refusal_takes_none() {
        let all = limits(
            "[[limit]]\nid = \"wide\"\nrate = \"2/h\"\nper = \"server\"\n\
             [[limit]]\nid = \"narrow\"\nmatch = { tool = \"search\" }\nrate = \"1/s\"",
        );
        let now = Instant::now();
        let for_tool = |tool: &str| -> Vec<Limit> {
            all.iter()
                .filter(|limit| limit.applies("srv", tool))
                .cloned()
                .collect()
        };
        let search = for_tool("search");
        let other = for_tool("other");
        let mut buckets = Buckets::default();
        assert!(buckets.take(search.iter(), "search", now).is_ok());
        // `narrow` is empty: refused, and `wide` keeps its second token.
        let refusal = buckets.take(search.iter(), "search", now).unwrap_err();
        assert_eq!(refusal.limit, "narrow");
        assert!(buckets.take(other.iter(), "other", now).is_ok());
        // Now `wide` is empty too, and it is the longer wait.
        let refusal = buckets.take(search.iter(), "search", now).unwrap_err();
        assert_eq!(refusal.limit, "wide");
        assert_eq!(refusal.retry_after, Duration::from_secs(1800));
    }

    #[test]
    fn the_number_of_buckets_is_bounded() {
        let limits = limits("[[limit]]\nrate = \"1/h\"");
        let mut buckets = Buckets::default();
        let now = Instant::now();
        for n in 0..MAX_BUCKETS + 50 {
            let _ = buckets.take(limits.iter(), &format!("tool-{n}"), now);
        }
        assert!(buckets.buckets.len() <= MAX_BUCKETS + 1);
        // Past the bound, new names share a bucket, which is now empty.
        assert!(buckets.take(limits.iter(), "yet-another", now).is_err());
        // A day on, the idle buckets are forgotten and names are counted
        // apart again.
        let tomorrow = now + Duration::from_secs(90_000);
        assert!(buckets.take(limits.iter(), "fresh", tomorrow).is_ok());
        assert!(buckets.buckets.len() < 10);
    }

    #[test]
    fn the_smallest_cap_applies() {
        let limits = limits(
            "[[limit]]\nid = \"a\"\nmax_result = \"1MiB\"\n\
             [[limit]]\nid = \"b\"\nmax_result = \"4KiB\"\non_oversize = \"deny\"\n\
             [[limit]]\nid = \"c\"\nmax_result = \"4KiB\"\n\
             [[limit]]\nid = \"d\"\nrate = \"1/s\"",
        );
        assert_eq!(
            size_cap(limits.iter()),
            Some(SizeCap {
                limit: "b".to_owned(),
                max: 4096,
                on_oversize: OversizeResult::Deny
            })
        );
        assert_eq!(size_cap(limits[3..].iter()), None);
    }

    #[test]
    fn a_result_is_cut_block_by_block() {
        let mut result = json!({
            "content": [
                {"type": "text", "text": "a".repeat(100)},
                {"type": "text", "text": "\u{4e2d}".repeat(200)},
                {"type": "image", "data": "AAAA", "mimeType": "image/png"},
                {"type": "text", "text": "tail"},
            ],
            "structuredContent": {"rows": [1, 2, 3]},
        });
        let mut seen = None;
        cut_result(&mut result, 400, |cut| {
            seen = Some(cut);
            "NOTICE".to_owned()
        });
        let content = result["content"].as_array().unwrap();
        assert_eq!(content.len(), 3);
        assert_eq!(content[0]["text"].as_str().unwrap().len(), 100);
        let shortened = content[1]["text"].as_str().unwrap();
        assert!(!shortened.is_empty() && shortened.len() < 600);
        assert!(shortened.chars().all(|c| c == '\u{4e2d}'));
        assert_eq!(content[2]["text"], "NOTICE");
        assert_eq!(result.get("structuredContent"), None);
        assert_eq!(
            seen,
            Some(Cut {
                blocks_dropped: 2,
                text_shortened: true,
                structured_dropped: true
            })
        );
        // What is kept of the content is within the cap.
        let kept: usize = content[..2].iter().map(json_len).sum();
        assert!(kept <= 400, "{kept}");
    }

    #[test]
    fn structured_content_that_fits_is_kept() {
        let mut result = json!({
            "content": [{"type": "text", "text": "x".repeat(5000)}],
            "structuredContent": {"ok": true},
            "isError": false,
        });
        cut_result(&mut result, 5100, |_| "n".to_owned());
        assert_eq!(result["structuredContent"], json!({"ok": true}));
        assert_eq!(result["isError"], false);
        assert_eq!(result["content"].as_array().unwrap().len(), 2);
    }
}
