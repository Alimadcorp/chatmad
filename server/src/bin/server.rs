use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        State,
    },
    response::IntoResponse,
    routing::get,
    Json, Router,
};
use serde_json::{json, Value};
use tokio::sync::broadcast;
// Shared application state
type AppState = broadcast::Sender<String>;

#[tokio::main]
async fn main() {
    // Create a broadcast channel for messaging
    let (tx, _) = broadcast::channel::<String>(253);
    // Create our application router
    let app = Router::new()
        .route("/health", get(health_check))
        .route("/ws", get(ws_handler))
        .with_state(tx);
    // Start listening
    let listener = tokio::net::TcpListener::bind("127.0.0.1:6789")
        .await
        .unwrap();
    axum::serve(listener, app).await.unwrap();
}

// HTTP Health Check endpoint
async fn health_check() -> Json<Value> {
    Json(json!({
        "Status": "online",
        "Service": "chatmad-server"
    }))
}

async fn ws_handler(ws: WebSocketUpgrade, State(tx): State<AppState>) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_socket(socket, tx))
}

// Handle each Websocket connection
async fn handle_socket(mut socket: WebSocket, tx: AppState) {
    let mut rx = tx.subscribe();
    println!("New Websocket connection");
    loop {
        tokio::select! {

            // Recieve messages from this client
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Text(text))) => {
                        let _ = tx.send(text.to_string());
                    }
                    Some(Ok(Message::Close(_))) | None => {
                        break;
                    }
                    Some(Err(error)) => {
                        eprintln!("WebSocket error: {error}");
                        break;
                    }
                    _ => {}

                }
            }

            // Recieve messages from other clients
            outgoing = rx.recv() => {
                match outgoing {
                    Ok(message) => {
                        if socket.send(Message::Text(message.into())).await.is_err(){
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        eprintln!("WebSocket client missed messages");
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        break;
                    }
                }
            }
        }
    }
    println!("WebSocket connection closed ");
}
