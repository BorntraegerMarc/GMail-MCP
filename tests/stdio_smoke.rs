//! The built binary as an MCP client starts it: JSON-RPC lines on stdin, answers on stdout.
//!
//! It pins what the README and ADR 0014 promise about the tool list (exactly the four read
//! tools, each marked read-only), that a call without credentials fails as a tool error rather
//! than a crash, and that the end of stdin ends the process. No test here may reach the real
//! credential store: listing tools reads nothing from it, because credentials load on the first
//! tool call (ADR 0006), and the one tool call runs only where the store is the fail-closed
//! stub, so it never runs on macOS, where it would read the real Keychain.

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

/// Long enough for a slow CI machine; a hang fails the test instead of the whole run.
const DEADLINE: Duration = Duration::from_secs(20);

fn start() -> Child {
    Command::new(env!("CARGO_BIN_EXE_gmail-mcp"))
        .arg("serve")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the binary can be started")
}

/// Sends `requests`, one JSON line each, closes stdin, and returns every line the server wrote
/// to stdout, parsed, and how the process ended.
fn exchange(requests: &[Value]) -> (Vec<Value>, ExitStatus) {
    let mut child = start();
    let mut stdin = child.stdin.take().expect("stdin is piped");
    for request in requests {
        writeln!(stdin, "{request}").expect("the server reads stdin");
    }
    stdin.flush().expect("stdin can be flushed");

    let stdout = child.stdout.take().expect("stdout is piped");
    let (lines, received) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            if lines.send(line).is_err() {
                break;
            }
        }
    });

    // Wait for an answer to every request that has an id before closing stdin, so the end of
    // input cannot overtake a request still being handled.
    let expected = requests.iter().filter(|r| r.get("id").is_some()).count();
    let start = Instant::now();
    let mut answers = Vec::new();
    while answers.len() < expected {
        let left = DEADLINE.saturating_sub(start.elapsed());
        let line = received
            .recv_timeout(left)
            .expect("the server answers every request in time");
        answers.push(serde_json::from_str(&line).expect("every stdout line is JSON"));
    }
    drop(stdin);

    let status = loop {
        if let Some(status) = child.try_wait().expect("the process can be polled") {
            break status;
        }
        if start.elapsed() > DEADLINE {
            child.kill().ok();
            panic!("the server did not exit after stdin was closed");
        }
        thread::sleep(Duration::from_millis(20));
    };
    answers.extend(
        received
            .try_iter()
            .map(|line| serde_json::from_str::<Value>(&line).expect("every stdout line is JSON")),
    );
    (answers, status)
}

fn initialize() -> [Value; 2] {
    [
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": { "name": "stdio-smoke", "version": "0" }
            }
        }),
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
    ]
}

fn answer(answers: &[Value], id: u64) -> &Value {
    answers
        .iter()
        .find(|a| a.get("id").and_then(Value::as_u64) == Some(id))
        .unwrap_or_else(|| panic!("no answer to request {id}: {answers:?}"))
}

#[test]
fn the_server_offers_exactly_the_four_read_tools() {
    let [init, initialized] = initialize();
    let list = json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" });
    let (answers, status) = exchange(&[init, initialized, list]);

    let init = &answer(&answers, 1)["result"];
    assert_eq!(init["serverInfo"]["name"], "gmail-mcp");
    assert!(
        init["capabilities"]["tools"].is_object(),
        "tools capability missing"
    );

    let tools = answer(&answers, 2)["result"]["tools"]
        .as_array()
        .expect("tools/list returns a list");
    let mut names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        ["get_message", "get_thread", "list_labels", "search_threads"],
        "the server must offer exactly the four read tools (ADR 0014)"
    );
    for tool in tools {
        let hints = &tool["annotations"];
        assert_eq!(
            hints["readOnlyHint"], true,
            "{} is not read-only",
            tool["name"]
        );
        assert_eq!(
            hints["destructiveHint"], false,
            "{} is marked destructive",
            tool["name"]
        );
    }
    assert!(
        status.success(),
        "the end of stdin must end the process cleanly"
    );
}

/// Where the store is the fail-closed stub, a call fails as a tool error with the store's
/// static reason, and the server keeps running. Not on macOS: there it would read the real
/// Keychain.
#[cfg(not(target_os = "macos"))]
#[test]
fn a_tool_call_without_a_credential_store_is_a_tool_error() {
    let [init, initialized] = initialize();
    let call = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": { "name": "list_labels", "arguments": {} }
    });
    let (answers, status) = exchange(&[init, initialized, call]);

    let result = &answer(&answers, 2)["result"];
    assert_eq!(result["isError"], true, "the call must fail: {result}");
    assert_eq!(
        result["content"][0]["text"],
        gmail_mcp::store::Error::Unsupported.reason()
    );
    assert!(status.success(), "a failed call must not end the process");
}
