//! Relay de ejecucion de AIDversary (fase 5).
//!
//! Habla el mismo protocolo JSON por lineas que `RelayExecutor` (Python):
//! lee una peticion por linea de stdin, ejecuta el comando ya renderizado en la
//! maquina local y escribe una respuesta por linea en stdout.
//!
//!   peticion  {"op","run_id","marker","user","host","executor","command"}
//!   respuesta {"exit_code","stdout","pid","blocked","error","started_at","ended_at"}
//!
//! AVISO: ejecuta lo que recibe. Pensado para el host objetivo en un laboratorio
//! autorizado; no exponer sin autenticacion. El binario es el relay de
//! produccion; la referencia en Python (`relay_reference.py`) es equivalente.

use std::io::{self, BufRead, Write};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
struct Request {
    #[serde(default)]
    op: String,
    #[serde(default)]
    executor: String,
    #[serde(default)]
    command: String,
}

#[derive(Serialize)]
struct Response {
    exit_code: i32,
    stdout: String,
    pid: Option<u32>,
    blocked: bool,
    error: String,
    started_at: String,
    ended_at: String,
}

/// Marca de tiempo ISO-8601 aproximada en UTC (segundos epoch como sufijo Z),
/// suficiente para la ventana de correlacion; el nucleo usa su propio reloj.
fn now_iso() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{}", secs)
}

fn run(req: &Request) -> Response {
    let started = now_iso();
    let exec = req.executor.to_lowercase();
    let mut cmd = if exec == "powershell" || exec == "pwsh" {
        let mut c = Command::new("powershell");
        c.args(["-NoProfile", "-NonInteractive", "-Command", &req.command]);
        c
    } else if exec == "sh" || exec == "bash" {
        let mut c = Command::new("sh");
        c.args(["-c", &req.command]);
        c
    } else {
        let mut c = Command::new("cmd");
        c.args(["/C", &req.command]);
        c
    };

    match cmd.output() {
        Ok(out) => {
            let mut stdout = String::from_utf8_lossy(&out.stdout).into_owned();
            stdout.push_str(&String::from_utf8_lossy(&out.stderr));
            Response {
                exit_code: out.status.code().unwrap_or(-1),
                stdout,
                pid: None,
                blocked: false,
                error: String::new(),
                started_at: started,
                ended_at: now_iso(),
            }
        }
        Err(e) => Response {
            exit_code: 1,
            stdout: String::new(),
            pid: None,
            blocked: false,
            error: e.to_string(),
            started_at: started,
            ended_at: now_iso(),
        },
    }
}

fn main() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    for line in stdin.lock().lines() {
        let line = match line {
            Ok(l) => l,
            Err(_) => break,
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<Request>(trimmed) {
            Ok(req) => {
                // 'op' acepta "run" y "cleanup"; ambos ejecutan un comando.
                let _ = &req.op;
                run(&req)
            }
            Err(e) => Response {
                exit_code: 1,
                stdout: String::new(),
                pid: None,
                blocked: false,
                error: format!("json invalido: {}", e),
                started_at: now_iso(),
                ended_at: now_iso(),
            },
        };
        let encoded = serde_json::to_string(&resp).unwrap_or_else(|_| {
            String::from("{\"exit_code\":1,\"error\":\"fallo al serializar\"}")
        });
        if writeln!(out, "{}", encoded).is_err() {
            break;
        }
        let _ = out.flush();
    }
}
