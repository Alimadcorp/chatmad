use chrono::Local;
use cursive::{
    align::HAlign,
    event::Key,
    theme::{BaseColor, BorderStyle, Color, Palette, PaletteColor, Theme},
    traits::*,
    views::{Dialog, DummyView, EditView, LinearLayout, Panel, ScrollView, TextView},
    Cursive,
};

use futures_util::{SinkExt, StreamExt};
use std::{env, error::Error};
use tokio::sync::mpsc;
use tokio_tungstenite::{connect_async, tungstenite::Message};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ChatMessage {
    username: String,
    content: String,
    timestamp: String,
    message_type: String,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    // fetch the username from args
    // cargo run -bin client <Username>
    let username = env::args()
        .nth(1)
        .expect("Please provide a username like: ./client <Username>");

    // create cursive runnable
    let mut siv = cursive::default();
    siv.set_theme(create_theme());

    // header to display usnm
    let head = TextView::new(format!(
        r#"Chatmad - User: {} - Time: {}"#,
        username,
        Local::now().format("%H:%M:%S")
    ))
    .style(Color::Light(BaseColor::Green))
    .h_align(HAlign::Center);

    // message area with scrollable text view
    let messages = TextView::new("")
        .with_name("messages")
        .min_height(20)
        .scrollable();
    let messages = ScrollView::new(messages)
        .scroll_strategy(cursive::view::ScrollStrategy::StickToBottom)
        .min_width(60)
        .full_width();

    // todo: input textarea
    let input = EditView::new()
        .on_submit(move |s, text| send_message(s, text.to_string()))
        .with_name("input")
        .max_height(3)
        .min_width(50)
        .full_width();

    // help text
    let help = TextView::new("Esc: Quit | Enter to send | Commands: /help /clear /quit")
        .style(Color::Dark(BaseColor::White));

    // layout
    let layout = LinearLayout::vertical()
        .child(Panel::new(head))
        .child(
            Dialog::around(messages)
                .title("Messages")
                .title_position(HAlign::Center)
                .full_width(),
        )
        .child(
            Dialog::around(input)
                .title("Message")
                .title_position(HAlign::Center)
                .full_width(),
        )
        .child(Panel::new(help).full_width());

    // centered layout
    let centered_layout = LinearLayout::horizontal()
        .child(DummyView.full_width())
        .child(layout)
        .child(DummyView.full_width());

    // finally add it as a fullscreen layer
    siv.add_fullscreen_layer(centered_layout);
    siv.focus_name("input").unwrap(); // focus on input

    // input bindings!
    siv.add_global_callback(Key::Esc, |s| s.quit()); // esc to quit
    siv.add_global_callback('/', |s| {
        s.call_on_name("input", |view: &mut EditView| {
            view.set_content("/");
        })
        .expect("error")
    }); // insert / in input

    // Connect to the axum webSocket server

    // Connect to the Axum WebSocket server
    let (ws_stream, _) = connect_async("ws://127.0.0.1:6789/ws").await?;

    println!("Connected to Chatmad Server!");

    let (mut ws_writer, mut ws_reader) = ws_stream.split();

    // Channel for sending messages from Cursive to WebSocket
    let (tx, mut rx) = mpsc::unbounded_channel::<String>();

    // Store sender and username for send_message()
    siv.set_user_data((tx, username.clone()));

    // Handle outgoing messages
    tokio::spawn(async move {
        while let Some(text) = rx.recv().await {
            if ws_writer.send(Message::Text(text.into())).await.is_err() {
                break;
            }
        }
    });

    // Handle incoming messages
    let sink = siv.cb_sink().clone();

    tokio::spawn(async move {
        while let Some(result) = ws_reader.next().await {
            match result {
                  Ok(Message::Text(text)) => {
                    match serde_json::from_str::<ChatMessage>(&text){
                         Ok(chat_message) => {
                            let formatted = format!(
                                "\n[{}] {}: {}",
                                chat_message.timestamp,
                                chat_message.username,
                                chat_message.content
                            );
                            if sink
                            .send(Box::new(move |siv: &mut Cursive| {
                                siv.call_on_name("messages", |view: &mut TextView| {
                                    view.append(formatted);
                                });
                            }))
                            .is_err(){ break; }

                         }
                         Err(error) => {
                            eprintln!("Invalid message recieved:  {error}");
                         }
                    }
                  }
                

                Ok(Message::Close(_)) => break,

                Err(error) => {
                    eprintln!("WebSocket error: {error}");
                    break;
                }

                _ => {}
            }
        }
    });
    // update the ui
    siv.run();
    // close and exit the writer gracefully

    return Ok(());
}

// send message implementation through WebSocket
fn send_message(siv: &mut Cursive, msg: String) {
    let msg = msg.trim().to_string();
    if msg.is_empty() {
        return;
    }

    match msg.as_str() {
        "/help" => {
            siv.call_on_name("messages", |view: &mut TextView| {
                view.append(
                    "\n=== Commands ===\n\
                    /help - Show commands\n\
                    /clear - Clear messages\n\
                    /quit - Exit the chat\n\n",
                );
            });
        }

        "/clear" => {
            siv.call_on_name("messages", |view: &mut TextView| {
                view.set_content("");
            });
        }

        "/quit" => {
            siv.quit();
            return;
        }

        _ => {
            let (sender, username) = siv
                .user_data::<(mpsc::UnboundedSender<String>, String)>()
                .expect("WebSocket sender not found");

            let text = format!("{}: {}", username, msg);

            if sender.send(text).is_err() {
                siv.call_on_name("messages", |view: &mut TextView| {
                    view.append("\n[System] Failed to send message.\n");
                });
            }
        }
    }

    siv.call_on_name("input", |view: &mut EditView| {
        view.set_content("");
    });
}

fn create_theme() -> Theme {
    // create a theme for the app
    let mut theme = Theme::retro();
    theme.shadow = true;
    theme.borders = BorderStyle::Simple;
    let mut palette = Palette::retro();
    palette[PaletteColor::Background] = Color::Rgb(0, 0, 20);
    palette[PaletteColor::View] = Color::Rgb(0, 0, 20);
    palette[PaletteColor::Primary] = Color::Rgb(255, 255, 255);
    palette[PaletteColor::Secondary] = Color::Rgb(200, 200, 200);
    palette[PaletteColor::TitlePrimary] = Color::Rgb(20, 255, 20);
    palette[PaletteColor::Highlight] = Color::Rgb(0, 255, 255);
    palette[PaletteColor::HighlightInactive] = Color::Rgb(0, 128, 128);
    palette[PaletteColor::Shadow] = Color::Rgb(0, 0, 40);
    theme.palette = palette;
    return theme;
}
