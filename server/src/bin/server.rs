use tokio::{
    net::{TcpListener, TcpStream},
    sync::broadcast,
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
};

use serde::{Serialize, Deserialize}; // parsing and encoding jsons
use chrono::Local; // get local time
use std::error::Error; // representation of error values

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Message {
    username: String,
    content: String, 
    time: String,
    system: bool, // whether this is a system or a user message
}

fn main() {
    println!("hi lol");
}