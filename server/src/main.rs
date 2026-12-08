// hi there!
// this is the Chatmad webserver!
// this Rust code exposes a websocket on port 6789
// currently this code does not implement end-to-end encryption
// rustqlite is used as a database
// the documentation on the schema is written in SCHEMA.md

use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::{accept_async, tungstenite::Message};

// structs for client-server messages
#[derive(Deserialize)]
struct ClientMsg {
    action: String,
    value: i32,
}

#[derive(Serialize)]
struct ServerReply {
    status: String,
    result: i32,
}

#[tokio::main]
async fn main() {
    // initiate listener
    let listener = TcpListener::bind("127.0.0.1:8080").await.unwrap();
    println!("Listening on ws://127.0.0.1:8080");
    while let Ok((stream, _)) = listener.accept().await {
        // forward incoming messages until the program is stopped
        tokio::spawn(handle_connection(stream));
    }
}

async fn handle_connection(stream: TcpStream) {
    // update the tcp connection to a websocket one
    let Ok(mut ws_stream) = accept_async(stream).await else {
        return;
    };

    // Keep reading messages from this specific client until they disconnect
    while let Some(Ok(msg)) = ws_stream.next().await {
        if let Message::Text(text) = msg {
            match serde_json::from_str::<ClientMsg>(&text) {
                Ok(parsed) => {
                    let reply = ServerReply {
                        status: format!("received {}", parsed.action),
                        result: parsed.value,
                    };

                    let reply_json = serde_json::to_string(&reply).unwrap();

                    if ws_stream.send(Message::Text(reply_json.into())).await.is_err() {
                        break;
                    }
                }
                Err(_) => {
                    let _ = ws_stream.send(Message::Text(r#"{"error":"failed to parse json"}"#.into())).await;
                }
            }
        }
    }
}

