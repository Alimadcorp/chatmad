use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::broadcast,
}; // tokio is an asynchronous runtime for Rust!

use serde::{Serialize, Deserialize}; // parsing and encoding jsons
use chrono::Local; // get local time
use std::{error::Error, io::ErrorKind}; // representation of error values

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Message {
    username: String,
    content: String, 
    time: String,
    system: bool, // whether this is a system or a user message
}

#[tokio::main] // loads its async capabilities into main()
async fn main() -> Result<(), Box<dyn Error>> {
    // create the main listener on port 6789
    let listener = match TcpListener::bind("0.0.0.0:6789").await {
        Ok(l) => l,
        Err(e) if e.kind() == ErrorKind::AddrInUse => {
            eprintln!("Port 6789 already in use");
            return Ok(());
        },
        Err(e) => {
            println!("Failed to start server: {e}");
            return Err(e.into());
        }
    };

    println!("Server listening on {}", listener.local_addr()?);

    // create a broadcast channel
    let (tx, _) = broadcast::channel::<String>(100); // max of 100

    loop {
        // accept all connections
        let (socket, addr) = match listener.accept().await {
            Ok(pair) => pair,
            Err(e) => {
                eprintln!("Connection failed: {e}");
                continue;
            }
        };

        println!("[{}] New connection from {}", Local::now().format("%H:%M:%S"), addr);

        let tx = tx.clone();
        let rx = tx.subscribe();

        // move this connection to be asynchronously managed by the client_connection
        tokio::spawn(async move {
            let _ = (socket, addr, tx);
        });
    }

    // function to handle per-client connection
    async fn handle_connection (
        mut socket: TcpStream,
        tx: broadcast::Sender<String>,
        mut rx: broadcast::Receiver<String>,
    ) {

    }
}