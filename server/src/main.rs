// hi there!
// this is the Chatmad webserver!
// this Rust code exposes a websocket on port 6789
// currently this code does not implement end-to-end encryption
// rustqlite is used as a database
// the documentation on the schema is written in SCHEMA.md

use futures_util::{SinkExt, StreamExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::accept_async;

#[tokio::main]
async fn main() {
    let listener = TcpListener::bind("127.0.0.1:6789").await.unwrap();
    println!("up and running on port 6789");

    while let Ok((stream, _)) = listener.accept().await {
        tokio::spawn(handle_connection(stream));
    }
}

async fn handle_connection(stream: TcpStream) {
    let Ok(mut ws_stream) = accept_async(stream).await else { return; }

    while let Some(Ok(msg)) = ws_stream.next().await {
        if msg.is_text() || msg.is_binary() {
            if ws_stream.send(msg).await.is_err() { break; }
        }
    }
}
