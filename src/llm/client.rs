//! Chat clients for tool-calling LLMs: Anthropic's Messages API and the OpenAI-style `chat/completions`
//! (OpenAI, DeepSeek, or any compatible server).

use crate::alerters::http::Http;
use anyhow::{Context, Result, bail};
use reqwest::Method;
use serde_json::{Value, json};
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Provider {
    Anthropic,
    OpenAi,
    DeepSeek,
    Compatible,
}

impl Provider {
    pub fn parse(s: &str) -> Result<Provider> {
        Ok(match s {
            "anthropic" => Provider::Anthropic,
            "openai" => Provider::OpenAi,
            "deepseek" => Provider::DeepSeek,
            "openai_compatible" => Provider::Compatible,
            _ => bail!("unknown llm provider {s} (known: anthropic, openai, deepseek, openai_compatible)"),
        })
    }

    pub fn default_url(self) -> Option<&'static str> {
        match self {
            Provider::Anthropic => Some("https://api.anthropic.com"),
            Provider::OpenAi => Some("https://api.openai.com/v1"),
            Provider::DeepSeek => Some("https://api.deepseek.com"),
            Provider::Compatible => None,
        }
    }
}

pub struct ToolDef {
    pub name: String,
    pub description: String,
    pub schema: Value,
}

#[derive(Clone, Debug)]
pub struct Call {
    pub id: String,
    pub name: String,
    pub args: Value,
}

pub enum Msg {
    User(String),
    Assistant { text: String, calls: Vec<Call> },
    /// Results of the calls of the previous assistant message: (call id, content).
    Results(Vec<(String, String)>),
}

#[derive(Debug, Default)]
pub struct Reply {
    pub text: String,
    pub calls: Vec<Call>,
    pub tokens_in: u64,
    pub tokens_out: u64,
}

pub struct Client {
    pub provider: Provider,
    url: String,
    key: String,
    max_tokens: u64,
    /// `reasoning_effort` of the provider (`none` turns thinking off); not sent when unset.
    pub effort: Option<String>,
    http: Http,
}

impl Client {
    pub fn new(provider: Provider, url: String, key: String, max_tokens: u64, http: Http) -> Client {
        Client { provider, url: url.trim_end_matches('/').to_string(), key, max_tokens, effort: None, http }
    }

    /// `sent` counts the HTTP requests made to the provider, retries included.
    pub async fn chat(&self, model: &str, system: &str, msgs: &[Msg], tools: &[ToolDef], sent: &mut u64) -> Result<Reply> {
        let (url, headers, mut body) = match self.provider {
            Provider::Anthropic => (
                format!("{}/v1/messages", self.url),
                vec![("x-api-key".to_string(), self.key.clone()), ("anthropic-version".into(), "2023-06-01".into())],
                anthropic_request(model, self.max_tokens, system, msgs, tools),
            ),
            p => (
                format!("{}/chat/completions", self.url),
                vec![("Authorization".to_string(), format!("Bearer {}", self.key))],
                openai_request(p == Provider::OpenAi, model, self.max_tokens, system, msgs, tools),
            ),
        };
        if let Some(e) = &self.effort {
            set_effort(&mut body, self.provider, e);
        }
        let mut last = String::new();
        for (attempt, pause) in [0u64, 2, 6].into_iter().enumerate() {
            if pause > 0 {
                tokio::time::sleep(Duration::from_secs(pause)).await;
            }
            *sent += 1;
            let resp = self.http.request(Method::POST, "calling the LLM", &url, &headers, Some(&body)).await;
            let resp = match resp {
                Ok(r) => r,
                Err(e) => {
                    last = e.to_string();
                    continue;
                }
            };
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            if status.is_success() {
                let v: Value = serde_json::from_str(&text).with_context(|| format!("LLM answer is not JSON: {}", clip(&text, 200)))?;
                return if self.provider == Provider::Anthropic { anthropic_reply(&v) } else { openai_reply(&v) };
            }
            last = format!("LLM returned HTTP {}: {}", status.as_u16(), clip(&text, 300));
            // Overloaded or rate limited: worth another try. Anything else (bad key, bad request) is not.
            if !(status.as_u16() == 429 || status.as_u16() == 529 || status.is_server_error()) || attempt == 2 {
                break;
            }
        }
        bail!("{last}")
    }
}

fn clip(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// DeepSeek turns thinking off with its own `thinking` object; elsewhere `reasoning_effort` says it all.
fn set_effort(body: &mut Value, provider: Provider, effort: &str) {
    if provider == Provider::DeepSeek && effort == "none" {
        body["thinking"] = json!({"type": "disabled"});
    } else {
        body["reasoning_effort"] = json!(effort);
    }
}

pub fn anthropic_request(model: &str, max_tokens: u64, system: &str, msgs: &[Msg], tools: &[ToolDef]) -> Value {
    let messages: Vec<Value> = msgs
        .iter()
        .map(|m| match m {
            Msg::User(t) => json!({"role": "user", "content": t}),
            Msg::Assistant { text, calls } => {
                let mut blocks = vec![];
                if !text.is_empty() {
                    blocks.push(json!({"type": "text", "text": text}));
                }
                blocks.extend(calls.iter().map(|c| json!({"type": "tool_use", "id": c.id, "name": c.name, "input": c.args})));
                json!({"role": "assistant", "content": blocks})
            }
            Msg::Results(rs) => json!({"role": "user", "content": rs.iter().map(|(id, c)| json!({"type": "tool_result", "tool_use_id": id, "content": c})).collect::<Vec<_>>()}),
        })
        .collect();
    json!({
        "model": model,
        "max_tokens": max_tokens,
        // The system prompt and the tools are the same for every triage: cache them.
        "system": [{"type": "text", "text": system, "cache_control": {"type": "ephemeral"}}],
        "tools": tools.iter().map(|t| json!({"name": t.name, "description": t.description, "input_schema": t.schema})).collect::<Vec<_>>(),
        "messages": messages,
    })
}

pub fn anthropic_reply(v: &Value) -> Result<Reply> {
    let blocks = v["content"].as_array().context("LLM answer has no content")?;
    let mut r = Reply::default();
    for b in blocks {
        match b["type"].as_str() {
            Some("text") => r.text.push_str(b["text"].as_str().unwrap_or("")),
            Some("tool_use") => r.calls.push(Call { id: b["id"].as_str().unwrap_or("").into(), name: b["name"].as_str().unwrap_or("").into(), args: b["input"].clone() }),
            _ => {}
        }
    }
    let u = &v["usage"];
    r.tokens_in = ["input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens"].iter().map(|k| u[k].as_u64().unwrap_or(0)).sum();
    r.tokens_out = u["output_tokens"].as_u64().unwrap_or(0);
    Ok(r)
}

pub fn openai_request(is_openai: bool, model: &str, max_tokens: u64, system: &str, msgs: &[Msg], tools: &[ToolDef]) -> Value {
    let mut messages = vec![json!({"role": "system", "content": system})];
    for m in msgs {
        match m {
            Msg::User(t) => messages.push(json!({"role": "user", "content": t})),
            Msg::Assistant { text, calls } => {
                let mut o = json!({"role": "assistant", "content": if text.is_empty() { Value::Null } else { json!(text) }});
                if !calls.is_empty() {
                    o["tool_calls"] = calls.iter().map(|c| json!({"id": c.id, "type": "function", "function": {"name": c.name, "arguments": c.args.to_string()}})).collect();
                }
                messages.push(o);
            }
            Msg::Results(rs) => messages.extend(rs.iter().map(|(id, c)| json!({"role": "tool", "tool_call_id": id, "content": c}))),
        }
    }
    let mut body = json!({
        "model": model,
        "messages": messages,
        "tools": tools.iter().map(|t| json!({"type": "function", "function": {"name": t.name, "description": t.description, "parameters": t.schema}})).collect::<Vec<_>>(),
    });
    // OpenAI's newer models refuse `max_tokens`; DeepSeek and most compatible servers only know it.
    body[if is_openai { "max_completion_tokens" } else { "max_tokens" }] = json!(max_tokens);
    // An empty list of tools is refused.
    if tools.is_empty() {
        body.as_object_mut().expect("map").remove("tools");
    }
    body
}

pub fn openai_reply(v: &Value) -> Result<Reply> {
    let msg = v["choices"].get(0).map(|c| &c["message"]).context("LLM answer has no choices")?;
    let mut r = Reply { text: msg["content"].as_str().unwrap_or("").to_string(), ..Reply::default() };
    for c in msg["tool_calls"].as_array().into_iter().flatten() {
        let raw = c["function"]["arguments"].as_str().unwrap_or("{}");
        let args = serde_json::from_str(raw).unwrap_or_else(|_| json!({"_invalid_arguments": clip(raw, 200)}));
        r.calls.push(Call { id: c["id"].as_str().unwrap_or("").into(), name: c["function"]["name"].as_str().unwrap_or("").into(), args });
    }
    r.tokens_in = v["usage"]["prompt_tokens"].as_u64().unwrap_or(0);
    r.tokens_out = v["usage"]["completion_tokens"].as_u64().unwrap_or(0);
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tool() -> ToolDef {
        ToolDef { name: "t".into(), description: "d".into(), schema: json!({"type": "object"}) }
    }

    #[test]
    fn reasoning_effort() {
        let mut b = json!({});
        set_effort(&mut b, Provider::DeepSeek, "low");
        assert_eq!(b, json!({"reasoning_effort": "low"}));
        let mut b = json!({});
        set_effort(&mut b, Provider::DeepSeek, "none");
        assert_eq!(b, json!({"thinking": {"type": "disabled"}}));
        let mut b = json!({});
        set_effort(&mut b, Provider::OpenAi, "none");
        assert_eq!(b, json!({"reasoning_effort": "none"}));
    }

    fn convo() -> Vec<Msg> {
        let c = Call { id: "c1".into(), name: "t".into(), args: json!({"a": 1}) };
        vec![Msg::User("hi".into()), Msg::Assistant { text: String::new(), calls: vec![c] }, Msg::Results(vec![("c1".into(), "res".into())])]
    }

    #[test]
    fn anthropic_wire_format() {
        let b = anthropic_request("m", 100, "sys", &convo(), &[tool()]);
        assert_eq!(b["system"][0]["cache_control"]["type"], "ephemeral");
        assert_eq!(b["tools"][0]["input_schema"], json!({"type": "object"}));
        assert_eq!(b["messages"][1]["content"][0], json!({"type": "tool_use", "id": "c1", "name": "t", "input": {"a": 1}}));
        assert_eq!(b["messages"][2]["content"][0], json!({"type": "tool_result", "tool_use_id": "c1", "content": "res"}));
        let r = anthropic_reply(&json!({"content": [{"type": "text", "text": "x"}, {"type": "tool_use", "id": "c2", "name": "t", "input": {"b": 2}}],
            "usage": {"input_tokens": 10, "cache_read_input_tokens": 5, "output_tokens": 3}}))
        .unwrap();
        assert_eq!((r.text.as_str(), r.calls[0].args.clone(), r.tokens_in, r.tokens_out), ("x", json!({"b": 2}), 15, 3));
    }

    #[test]
    fn openai_wire_format() {
        let b = openai_request(true, "m", 100, "sys", &convo(), &[tool()]);
        assert_eq!(b["max_completion_tokens"], 100);
        assert!(b.get("max_tokens").is_none());
        assert_eq!(b["messages"][0], json!({"role": "system", "content": "sys"}));
        assert_eq!(b["messages"][2]["tool_calls"][0]["function"]["arguments"], "{\"a\":1}");
        assert_eq!(b["messages"][3], json!({"role": "tool", "tool_call_id": "c1", "content": "res"}));
        assert_eq!(openai_request(false, "m", 7, "s", &[], &[])["max_tokens"], 7);
        let r = openai_reply(&json!({"choices": [{"message": {"content": null, "tool_calls": [
            {"id": "c", "type": "function", "function": {"name": "t", "arguments": "{\"x\":1}"}},
            {"id": "d", "type": "function", "function": {"name": "t", "arguments": "not json"}}]}}],
            "usage": {"prompt_tokens": 4, "completion_tokens": 2}}))
        .unwrap();
        assert_eq!((r.calls[0].args.clone(), r.tokens_in, r.tokens_out), (json!({"x": 1}), 4, 2));
        assert!(r.calls[1].args["_invalid_arguments"].is_string());
    }

    #[test]
    fn providers() {
        assert_eq!(Provider::parse("deepseek").unwrap(), Provider::DeepSeek);
        assert!(Provider::parse("gemini").is_err());
        assert!(Provider::Compatible.default_url().is_none());
    }
}
