// hi there!
// this is the Chatmad webserver!
// this Rust code exposes a websocket on port 6789
// currently this code does not implement end-to-end encryption
// rustqlite is used as a database
// the documentation on the schema is written in SCHEMA.md

use futures_util::{SinkExt, StreamExt};
use tokio::net::{TcpListener, TcpStream};
