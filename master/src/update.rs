//! Updating the nodes' program. The admin puts keel-node binaries and their
//! signed list (keel-node-release.json, written by keel-release) into dist;
//! the master tells the nodes one at a time. Nodes check the signature
//! themselves, so what is read here is only used to decide whom to ask.

use axum::extract::ws::Message;
use base64::Engine;
use rusqlite::Connection;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::Path;

use crate::app::App;
use crate::db;
use crate::live::NodeLive;
use crate::period::now;

const FILE: &str = "keel-node-release.json";
/// The first node runs a new version this long before the others get it.
const SOAK: i64 = 600;
/// A node asked to update has an outcome within this (it gives up itself
/// after 15 minutes), or it is taken for lost.
const LIMIT: i64 = 1200;
/// Local hours of the "night" mode.
const NIGHT: std::ops::Range<i64> = 3..6;

pub const MODES: &[&str] = &["auto", "night", "manual"];

#[derive(Clone, Debug, Default, Deserialize)]
pub struct Release {
    pub version: String,
    #[serde(default)]
    files: HashMap<String, String>,
}

impl Release {
    fn has(&self, arch: &str) -> bool {
        self.files.contains_key(&format!("keel-node-linux-{arch}"))
    }
}

/// The release in dist, if there is one.
pub fn release(dist: &Path) -> Option<Release> {
    #[derive(Deserialize)]
    struct Envelope {
        payload: String,
    }
    let content = std::fs::read(dist.join(FILE)).ok()?;
    let e: Envelope = serde_json::from_slice(&content).ok()?;
    let payload = base64::engine::general_purpose::STANDARD.decode(e.payload).ok()?;
    let r: Release = serde_json::from_slice(&payload).ok()?;
    (!r.version.is_empty()).then_some(r)
}

pub fn mode(conn: &Connection) -> String {
    let saved = db::get_setting(conn, "node_update").ok().flatten();
    saved.filter(|m| MODES.contains(&m.as_str())).unwrap_or_else(|| "auto".into())
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Stage {
    Done,
    /// Asked, no outcome yet.
    Asked,
    /// It said the update failed (and went back to its old program).
    Failed,
    /// Asked and never heard of an outcome.
    Lost,
    /// Can be asked.
    Waiting,
    /// Cannot update itself: too old, or not set up for it.
    Manual,
    /// The release has no binary for its CPU.
    NoBinary,
}

fn stage(l: &NodeLive, r: &Release, ts: i64) -> Stage {
    let outcome = l.update.as_ref().filter(|u| u.version == r.version);
    if outcome.is_some_and(|u| !u.error.is_empty()) {
        return Stage::Failed;
    }
    let current = l.hello.node_version == r.version;
    if let Some((_, at)) = l.asked.as_ref().filter(|(v, _)| *v == r.version) {
        // It may still go back after connecting with the new program.
        if current && l.online() && (outcome.is_some() || ts - l.connected_at >= SOAK) {
            return Stage::Done;
        }
        return if ts - at > LIMIT { Stage::Lost } else { Stage::Asked };
    }
    if current {
        Stage::Done
    } else if !l.update.as_ref().is_some_and(|u| u.ready) {
        Stage::Manual
    } else if !r.has(&l.hello.arch) {
        Stage::NoBinary
    } else {
        Stage::Waiting
    }
}

/// The node to ask next: one at a time, the least busy first and the others
/// once that has run the new version for a while. A failure stops the
/// rollout until the admin retries that node or publishes another version.
fn next(nodes: &HashMap<i64, NodeLive>, r: &Release, ts: i64) -> Option<i64> {
    let stages: Vec<(i64, &NodeLive, Stage)> = nodes.iter().map(|(id, l)| (*id, l, stage(l, r, ts))).collect();
    if stages.iter().any(|(_, _, s)| matches!(s, Stage::Asked | Stage::Failed | Stage::Lost)) {
        return None;
    }
    let mut done = stages.iter().filter(|(_, l, s)| *s == Stage::Done && l.online()).peekable();
    if done.peek().is_some() && !done.any(|(_, l, _)| ts - l.connected_at >= SOAK) {
        return None;
    }
    let waiting = stages.iter().filter(|(_, l, s)| *s == Stage::Waiting && l.online());
    waiting.min_by_key(|(id, l, _)| (l.conns.values().sum::<i64>(), *id)).map(|(id, _, _)| *id)
}

fn in_window(mode: &str, ts: i64, tz: i64) -> bool {
    match mode {
        "auto" => true,
        "night" => NIGHT.contains(&(ts + tz * 60).rem_euclid(86_400).div_euclid(3600)),
        _ => false,
    }
}

fn send(id: i64, l: &mut NodeLive, r: &Release, ts: i64) -> bool {
    let msg = json!({"type": "update", "version": r.version}).to_string();
    if !l.conn.as_ref().is_some_and(|c| c.send(Message::Text(msg.into()))) {
        return false;
    }
    eprintln!("node {id}: asked to update from {:?} to {}", l.hello.node_version, r.version);
    l.asked = Some((r.version.clone(), ts));
    // What it says from now on is about this request.
    if let Some(u) = l.update.as_mut() {
        u.version.clear();
        u.error.clear();
    }
    true
}

/// Asks the next node, if it is time. Called every 30 s.
pub fn tick(app: &App) {
    let Some(r) = release(&app.dist) else { return };
    let ts = now();
    let (mode, tz) = {
        let conn = app.reader();
        (mode(&conn), crate::api::tz_of(&conn))
    };
    if !in_window(&mode, ts, tz) {
        return;
    }
    let mut live = app.live();
    if let Some(id) = next(&live.nodes, &r, ts) {
        if let Some(l) = live.nodes.get_mut(&id) {
            send(id, l, &r, ts);
        }
    }
}

/// The admin asks one node, whatever the mode or earlier failures.
pub fn ask(app: &App, id: i64) -> Result<(), &'static str> {
    let r = release(&app.dist).ok_or("主控上还没有签过名的节点程序")?;
    let ts = now();
    let mut live = app.live();
    let l = live.nodes.get_mut(&id).filter(|l| l.online()).ok_or("节点不在线")?;
    if !l.update.as_ref().is_some_and(|u| u.ready) {
        return Err("这个节点还不能自动更新，先在节点上重跑一次安装命令");
    }
    match stage(l, &r, ts) {
        Stage::Done => return Err("已经是最新版本"),
        Stage::Asked => return Err("正在更新"),
        _ if !r.has(&l.hello.arch) => return Err("发布里没有这个节点的 CPU 架构"),
        _ => {}
    }
    if send(id, l, &r, ts) {
        Ok(())
    } else {
        Err("没发出去，等节点重新连上再试")
    }
}

/// What the panel shows for a node; None when there is nothing to say.
pub fn view(l: &NodeLive, r: &Release, ts: i64) -> Option<Value> {
    let (stage, error) = match stage(l, r, ts) {
        Stage::Done => return None,
        Stage::Asked => ("asked", ""),
        Stage::Failed => ("failed", l.update.as_ref().map_or("", |u| u.error.as_str())),
        Stage::Lost => ("failed", "20 分钟没有结果"),
        Stage::Waiting => ("waiting", ""),
        Stage::Manual => ("manual", ""),
        Stage::NoBinary => ("failed", "发布里没有这个节点的 CPU 架构"),
    };
    Some(json!({"stage": stage, "error": error}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::live::{Conn, UpdateReport};
    use std::sync::Arc;

    const T: i64 = 1_800_000_000;

    fn rel() -> Release {
        Release { version: "new".into(), files: [("keel-node-linux-amd64".to_string(), String::new())].into() }
    }

    fn node(version: &str, connected_at: i64) -> NodeLive {
        let mut l = NodeLive::default();
        l.conn = Some(Conn { id: 1, tx: tokio::sync::mpsc::channel(4).0, stop: Arc::default() });
        l.connected_at = connected_at;
        l.hello.node_version = version.into();
        l.hello.arch = "amd64".into();
        l.update = Some(UpdateReport { ready: true, ..Default::default() });
        l
    }

    fn outcome(error: &str) -> Option<UpdateReport> {
        Some(UpdateReport { ready: true, version: "new".into(), error: error.into() })
    }

    #[test]
    fn one_first_then_the_rest_one_by_one() {
        let r = rel();
        let mut nodes: HashMap<i64, NodeLive> = (1..=3).map(|i| (i, node("old", T - 9999))).collect();
        nodes.get_mut(&1).unwrap().conns.insert("u1".into(), 5);
        assert_eq!(next(&nodes, &r, T), Some(2), "the least busy goes first");

        nodes.get_mut(&2).unwrap().asked = Some(("new".into(), T));
        assert_eq!(next(&nodes, &r, T + 30), None, "one at a time");

        // Back with the new program, but it has not said it is fine yet.
        let l = nodes.get_mut(&2).unwrap();
        l.hello.node_version = "new".into();
        l.connected_at = T + 40;
        assert_eq!(stage(&nodes[&2], &r, T + 45), Stage::Asked);
        nodes.get_mut(&2).unwrap().update = outcome("");
        assert_eq!(stage(&nodes[&2], &r, T + 60), Stage::Done);
        assert_eq!(next(&nodes, &r, T + 60), None, "the first one is watched for a while");
        assert_eq!(next(&nodes, &r, T + 40 + SOAK), Some(3));

        // The others follow without another wait.
        let l = nodes.get_mut(&3).unwrap();
        l.asked = Some(("new".into(), T + 700));
        l.hello.node_version = "new".into();
        l.connected_at = T + 710;
        l.update = outcome("");
        assert_eq!(next(&nodes, &r, T + 730), Some(1));
    }

    #[test]
    fn a_failure_stops_the_rollout() {
        let r = rel();
        let mut nodes: HashMap<i64, NodeLive> = (1..=2).map(|i| (i, node("old", T))).collect();
        nodes.get_mut(&1).unwrap().update = outcome("没起来");
        assert_eq!(stage(&nodes[&1], &r, T), Stage::Failed);
        assert_eq!(next(&nodes, &r, T), None);
        // Another version starts over.
        assert_eq!(next(&nodes, &Release { version: "newer".into(), ..rel() }, T), Some(1));

        // A node that vanished after being asked stops it too.
        let l = nodes.get_mut(&1).unwrap();
        l.update = Some(UpdateReport { ready: true, ..Default::default() });
        l.asked = Some(("new".into(), T));
        l.conn = None;
        assert_eq!(stage(&nodes[&1], &r, T + LIMIT), Stage::Asked);
        assert_eq!(stage(&nodes[&1], &r, T + LIMIT + 1), Stage::Lost);
        assert_eq!(next(&nodes, &r, T + LIMIT + 1), None);
    }

    #[test]
    fn nodes_that_cannot_update_are_left_alone() {
        let r = rel();
        let mut old = node("old", T);
        old.update = None;
        let mut arm = node("old", T);
        arm.hello.arch = "arm64".into();
        let mut gone = node("old", T);
        gone.conn = None;
        assert_eq!((stage(&old, &r, T), stage(&arm, &r, T)), (Stage::Manual, Stage::NoBinary));
        assert_eq!(next(&[(1, old), (2, arm), (3, gone)].into(), &r, T), None);
    }

    #[test]
    fn night_is_local() {
        let midnight = T - T.rem_euclid(86_400);
        assert!(in_window("night", midnight + 19 * 3600, 480), "03:00 in UTC+8");
        assert!(!in_window("night", midnight + 22 * 3600, 480), "06:00 in UTC+8");
        assert!(!in_window("night", midnight + 3 * 3600, 480));
        assert!(in_window("auto", midnight, 480) && !in_window("manual", midnight, 480));
    }

    /// The list as cmd/keel-release writes it.
    #[test]
    fn reads_the_signed_list() {
        let dir = std::env::temp_dir().join(format!("keel-update-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(release(&dir).is_none());
        let payload = r#"{"version":"abc1234","time":"2026-12-23T04:00:00Z","files":{"keel-node-linux-amd64":"00"}}"#;
        let payload = base64::engine::general_purpose::STANDARD.encode(payload);
        std::fs::write(dir.join(FILE), json!({"payload": payload, "signature": "AA=="}).to_string()).unwrap();
        let r = release(&dir).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(r.version, "abc1234");
        assert!(r.has("amd64") && !r.has("arm64"));
    }
}
