use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Stdio};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tauri::State;

struct SidecarState {
    stdin: Mutex<ChildStdin>,
    stdout: Mutex<BufReader<ChildStdout>>,
    _child: Mutex<Child>,
}

#[derive(Serialize)]
struct SidecarRequest<'a> {
    id: u32,
    method: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    params: Option<Value>,
}

#[derive(Deserialize)]
struct SidecarResponse {
    #[allow(dead_code)]
    id: u32,
    ok: bool,
    data: Option<Value>,
    error: Option<String>,
}

#[tauri::command]
fn call_sidecar(
    method: String,
    params: Option<Value>,
    state: State<Arc<SidecarState>>,
) -> Result<Value, String> {
    static COUNTER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);
    let id = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);

    let req = SidecarRequest {
        id,
        method: &method,
        params,
    };
    let mut line = serde_json::to_string(&req).map_err(|e| e.to_string())?;
    line.push('\n');

    {
        let mut stdin = state.stdin.lock().map_err(|e| e.to_string())?;
        stdin
            .write_all(line.as_bytes())
            .map_err(|e| e.to_string())?;
        stdin.flush().map_err(|e| e.to_string())?;
    }

    let resp_line = {
        let mut stdout = state.stdout.lock().map_err(|e| e.to_string())?;
        let mut buf = String::new();
        stdout.read_line(&mut buf).map_err(|e| e.to_string())?;
        buf
    };

    let resp: SidecarResponse = serde_json::from_str(&resp_line).map_err(|e| e.to_string())?;

    if resp.ok {
        Ok(resp.data.unwrap_or(Value::Null))
    } else {
        Err(resp.error.unwrap_or_else(|| "unknown sidecar error".into()))
    }
}

pub fn run() {
    // Resolve sidecar path relative to the executable at runtime.
    let sidecar_path = std::env::current_exe()
        .expect("can't find current exe")
        .parent()
        .expect("no parent dir")
        .join("netstab-sidecar");

    let mut child = std::process::Command::new(&sidecar_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap_or_else(|e| panic!("failed to spawn sidecar at {:?}: {}", sidecar_path, e));

    let stdin = child.stdin.take().unwrap();
    let stdout = BufReader::new(child.stdout.take().unwrap());

    tauri::Builder::default()
        .manage(Arc::new(SidecarState {
            stdin: Mutex::new(stdin),
            stdout: Mutex::new(stdout),
            _child: Mutex::new(child),
        }))
        .invoke_handler(tauri::generate_handler![call_sidecar])
        .run(tauri::generate_context!())
        .expect("error while running netstab");
}
