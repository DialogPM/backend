//! Lists by phone model among the settings of calls (settings.rs): which phones send video with
//! restrictions (`calls_video_models`) and which take the echo out of the voice in software
//! (`calls_echo_models`). Announced in `/v1/info` (`call_rules`) and applied by the phone apps,
//! each to its own model; the server never learns which phone matched.
//!
//! A pattern is a model as the phone names itself (Android `Build.MODEL`, "SM-A125F"; Apple's
//! machine identifier, "iPhone12,1"), or the beginning of one followed by `*`. Upper and lower
//! case are the same.

use serde_json::{json, Value};

/// Entries of a list: every app reads both each time it connects.
pub const MAX_MODELS: usize = 50;
const MAX_PATTERN: usize = 64;

/// The largest picture the camera of a listed phone may be opened at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VideoStart {
    P720,
    P480,
    P360,
}

impl VideoStart {
    const ALL: [VideoStart; 3] = [VideoStart::P720, VideoStart::P480, VideoStart::P360];

    fn as_str(self) -> &'static str {
        match self {
            VideoStart::P720 => "720",
            VideoStart::P480 => "480",
            VideoStart::P360 => "360",
        }
    }
}

/// What the phones of one pattern may not do in video, on top of the apps' own rules.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VideoModel {
    pub model: String,
    pub no_vp9: bool,
    /// None: as the app decides.
    pub start: Option<VideoStart>,
}

impl VideoModel {
    fn to_json(&self) -> Value {
        json!({ "model": self.model, "no_vp9": self.no_vp9, "start": self.start.map(VideoStart::as_str) })
    }
}

fn pattern(v: &Value, name: &str) -> Result<String, String> {
    let text = v.as_str().map(str::trim).ok_or_else(|| format!("{name}: a model must be a string"))?;
    let stem = text.strip_suffix('*').unwrap_or(text);
    let known = |c: char| c.is_ascii_alphanumeric() || " -_.,()+/&'".contains(c);
    if text.is_empty() || text.len() > MAX_PATTERN || !stem.chars().all(known) {
        return Err(format!("{name}: a model must have 1..{MAX_PATTERN} letters, digits, spaces or -_.,()+/&' and may end in *"));
    }
    Ok(text.to_string())
}

fn entries<'a>(v: &'a Value, name: &str) -> Result<&'a Vec<Value>, String> {
    v.as_array().filter(|a| a.len() <= MAX_MODELS).ok_or_else(|| format!("{name} must be a list of at most {MAX_MODELS} entries"))
}

fn distinct<'a>(models: impl Iterator<Item = &'a str>, name: &str) -> Result<(), String> {
    let mut seen = std::collections::HashSet::new();
    for m in models {
        if !seen.insert(m.to_ascii_lowercase()) {
            return Err(format!("{name}: {m} is listed twice"));
        }
    }
    Ok(())
}

pub fn parse_video_models(v: &Value) -> Result<Vec<VideoModel>, String> {
    const NAME: &str = "calls_video_models";
    let mut out = Vec::new();
    for e in entries(v, NAME)? {
        let o = e.as_object().ok_or_else(|| format!("{NAME}: an entry must be an object"))?;
        if let Some(k) = o.keys().find(|k| !["model", "no_vp9", "start"].contains(&k.as_str())) {
            return Err(format!("{NAME}: unknown key {k:?}"));
        }
        let model = pattern(&e["model"], NAME)?;
        let no_vp9 = match o.get("no_vp9") {
            None => false,
            Some(b) => b.as_bool().ok_or_else(|| format!("{NAME}: no_vp9 must be a boolean"))?,
        };
        let start = match o.get("start") {
            None | Some(Value::Null) => None,
            Some(s) => Some(
                VideoStart::ALL
                    .into_iter()
                    .find(|x| s.as_str() == Some(x.as_str()))
                    .ok_or_else(|| format!("{NAME}: start must be \"720\", \"480\" or \"360\""))?,
            ),
        };
        out.push(VideoModel { model, no_vp9, start });
    }
    distinct(out.iter().map(|m| m.model.as_str()), NAME)?;
    Ok(out)
}

pub fn video_models_json(models: &[VideoModel]) -> Value {
    models.iter().map(VideoModel::to_json).collect()
}

pub fn parse_echo_models(v: &Value) -> Result<Vec<String>, String> {
    const NAME: &str = "calls_echo_models";
    let out = entries(v, NAME)?.iter().map(|e| pattern(e, NAME)).collect::<Result<Vec<_>, _>>()?;
    distinct(out.iter().map(String::as_str), NAME)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn video_models() {
        let parse = |v: Value| parse_video_models(&v);
        assert_eq!(parse(json!([])).unwrap(), []);
        let got = parse(json!([
            {"model": " SM-A12* ", "no_vp9": true, "start": "480"},
            {"model": "iPhone12,1", "start": null},
            {"model": "*", "no_vp9": false, "start": "720"},
        ]))
        .unwrap();
        assert_eq!(got[0], VideoModel { model: "SM-A12*".into(), no_vp9: true, start: Some(VideoStart::P480) });
        assert_eq!(
            video_models_json(&got),
            json!([
                {"model": "SM-A12*", "no_vp9": true, "start": "480"},
                {"model": "iPhone12,1", "no_vp9": false, "start": null},
                {"model": "*", "no_vp9": false, "start": "720"},
            ])
        );
        assert_eq!(parse(video_models_json(&got)).unwrap(), got, "what is stored is read back");
        for bad in [
            json!({}),
            json!("SM-A12*"),
            json!(["SM-A12*"]),
            json!([{}]),
            json!([{"no_vp9": true}]),
            json!([{"model": 12}]),
            json!([{"model": "a", "no_vp9": 1}]),
            json!([{"model": "a", "start": 480}]),
            json!([{"model": "a", "start": "1080"}]),
            json!([{"model": "a", "strat": "480"}]),
            json!([{"model": "a"}, {"model": "A"}]),
        ] {
            assert!(parse(bad.clone()).is_err(), "{bad}");
        }
    }

    #[test]
    fn echo_models() {
        let parse = |v: Value| parse_echo_models(&v);
        assert_eq!(parse(json!(["Pixel 8", "moto g(7) *", " M2101K6G "])).unwrap(), ["Pixel 8", "moto g(7) *", "M2101K6G"]);
        for bad in [json!(null), json!("x"), json!([1]), json!([{"model": "x"}]), json!(["x", "X"])] {
            assert!(parse(bad.clone()).is_err(), "{bad}");
        }
    }

    #[test]
    fn patterns_and_lists_are_bounded() {
        let one = |s: &str| parse_echo_models(&json!([s])).is_ok();
        assert!(one(&"x".repeat(64)) && !one(&"x".repeat(65)));
        for bad in ["", "  ", "a*b", "**", "a\"b", "a\\b", "<b>", "a\nb", "ăb", "a;b"] {
            assert!(!one(bad), "{bad:?}");
        }
        let list = |n: usize| -> Value { (0..n).map(|i| json!({"model": format!("{i:064}"), "no_vp9": false, "start": "720"})).collect() };
        let longest = parse_video_models(&list(MAX_MODELS)).unwrap();
        assert!(video_models_json(&longest).to_string().len() <= 8000, "fits its column (migration 49)");
        assert!(parse_video_models(&list(MAX_MODELS + 1)).is_err());
    }
}
