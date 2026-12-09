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
    // create the main listener on port 6789 and handle errors
    let listener: TcpListener = match TcpListener::bind("0.0.0.0:6789").await {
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
    let (tx, _) = broadcast::channel::<String>(253); // max of 253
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

        let tx: broadcast::Sender<String> = tx.clone(); // sender
        let rx: broadcast::Receiver<String> = tx.subscribe(); // receiver
        // move this connection to be asynchronously managed by the client_connection
        tokio::spawn(async move {
            let _ = handle_connection(socket, tx, rx).await;
        });
    }

    // function to handle per-client connection
    async fn handle_connection (
        mut socket: TcpStream,
        tx: broadcast::Sender<String>,
        mut rx: broadcast::Receiver<String>,
    ) {
        // split the socket into reader and writer
        let (reader, mut writer) = socket.split();
        let mut reader: BufReader<tokio::net::tcp::ReadHalf<'_>> = BufReader::new(reader);

        // read the user's username
        let mut username: String = String::new();
        reader.read_line(&mut username).await.unwrap();
        let username = username.trim().to_string();

        println!("[{}] {} connected", Local::now().format("%H:%M:%S"), username);
        // create a system message notifying about the user joining
        let join_msg = Message {
            username: username.clone(),
            content: "joined the chat".to_string(),
            time: Local::now().format("%H:%M:%S").to_string(),
            system: true,
        };
        // convert the created message to json and send
        let join_json: String = serde_json::to_string(&join_msg).unwrap();
        tx.send(join_json).unwrap();

        // buffer for incoming messages
        let mut line: String = String::new();
        loop {
            tokio::select! {
                result = reader.read_line(&mut line) => {
                    if result.unwrap() == 0 {
                        break;
                    }
                    let msg = Message {
                        username: username.clone(),
                        content: line.trim().to_string(),
                        time: Local::now().format("%H:%M:%S").to_string(),
                        system: false,
                    };
                    let json = serde_json::to_string(&msg).unwrap();
                    tx.send(json).unwrap();
                    line.clear();
                } 

                // forward incoming broadcasts
                result = rx.recv() => {
                    let msg = result.unwrap();
                    writer.write_all(msg.as_bytes()).await.unwrap();
                    writer.write_all(b"\n").await.unwrap();
                }
            }
        }

        // as the loop ends, the connection ends, so send a left message
        let left_msg = Message {
            username: username.clone(),
            content: "left the chat".to_string(),
            time: Local::now().format("%H:%M:%S").to_string(),
            system: true,
        };
        // convert the created message to json and send
        let left_json: String = serde_json::to_string(&left_msg).unwrap();
        tx.send(left_json).unwrap();
        println!("[{}] {} disconnected", Local::now().format("%H:%M:%S"), username);
    }
}
