//! ESSAIS SEULEMENT : sert l'interface dans un navigateur, avec la vraie logique et un trousseau
//! en mémoire. N'est ni compilé ni livré avec l'application.
//!
//! cargo run -p mcp-vault-desk --example bridge -- PORT DOSSIER

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mcp_vault_core::crypto::KdfParameters;
use mcp_vault_core::error::Result;
use mcp_vault_desk::{Clipboard, Desk, Keychain};
use serde_json::{Value, json};
use zeroize::Zeroizing;

#[derive(Default)]
struct Memory(Mutex<HashMap<String, String>>);

impl Keychain for Memory {
    fn get(&self, name: &str) -> Result<Option<Zeroizing<String>>> {
        Ok(self.0.lock().unwrap().get(name).cloned().map(Zeroizing::new))
    }
    fn set(&self, name: &str, value: &str) -> Result<()> {
        self.0.lock().unwrap().insert(name.into(), value.into());
        Ok(())
    }
    fn delete(&self, name: &str) -> Result<()> {
        self.0.lock().unwrap().remove(name);
        Ok(())
    }
}

#[derive(Default)]
struct Board(Mutex<String>);

impl Clipboard for Board {
    fn copy(&self, text: &str) -> Result<()> {
        *self.0.lock().unwrap() = text.into();
        Ok(())
    }
    fn clear_if(&self, text: &str) -> Result<()> {
        let mut now = self.0.lock().unwrap();
        if *now == text {
            now.clear();
        }
        Ok(())
    }
}

fn answer(stream: &mut TcpStream, status: &str, kind: &str, body: &[u8]) {
    let csp = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:";
    let head = format!("HTTP/1.1 {status}\r\ncontent-type: {kind}\r\ncontent-length: {}\r\ncontent-security-policy: {csp}\r\ncache-control: no-store\r\nconnection: close\r\n\r\n", body.len());
    let _ = stream.write_all(head.as_bytes()).and_then(|()| stream.write_all(body));
}

fn serve(mut stream: TcpStream, desk: &Desk, board: &Board) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut first = String::new();
    let (mut size, mut ours) = (0, false);
    if reader.read_line(&mut first).is_err() {
        return;
    }
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) < 3 {
            break;
        }
        let line = line.to_lowercase();
        if let Some(value) = line.strip_prefix("content-length:") {
            size = value.trim().parse().unwrap_or(0);
        }
        // En-tête qu'un autre site ne peut pas envoyer sans accord préalable.
        ours |= line.starts_with("x-essai:");
    }
    let path = first.split(' ').nth(1).unwrap_or("/").to_owned();
    if path == "/invoke" && ours {
        let mut body = vec![0; size];
        let _ = reader.read_exact(&mut body);
        let request: Value = serde_json::from_slice(&body).unwrap_or_default();
        let command = request["command"].as_str().unwrap_or_default();
        let result = if command == "essai_presse_papiers" { Ok(json!(*board.0.lock().unwrap())) } else { desk.invoke(command, &request["args"]) };
        let (status, value) = match result {
            Ok(value) => ("200 OK", value),
            Err(value) => ("400 Bad Request", value),
        };
        return answer(&mut stream, status, "application/json", value.to_string().as_bytes());
    }
    let name = if path == "/" { "index.html" } else { path.trim_start_matches('/') };
    let file = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../app/ui").join(name);
    match std::fs::read(&file) {
        Ok(body) if !name.contains("..") => {
            let kind = match file.extension().and_then(|e| e.to_str()) {
                Some("js") => "text/javascript",
                Some("css") => "text/css",
                _ => "text/html; charset=utf-8",
            };
            answer(&mut stream, "200 OK", kind, &body);
        }
        _ => answer(&mut stream, "404 Not Found", "text/plain", b""),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let board = Arc::new(Board::default());
    let desk = Desk::new(PathBuf::from(&args[2]), Arc::new(Memory::default()), board.clone()).unwrap();
    let desk = Arc::new(desk.with_kdf(|| KdfParameters::with_cost(65_536, 2, 1)));
    let beat = desk.clone();
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(Duration::from_secs(5));
            beat.tick();
        }
    });
    let listener = TcpListener::bind(("127.0.0.1", args[1].parse().unwrap())).unwrap();
    println!("prêt : http://127.0.0.1:{}", args[1]);
    for stream in listener.incoming().flatten() {
        let (desk, board) = (desk.clone(), board.clone());
        std::thread::spawn(move || serve(stream, &desk, &board));
    }
}
