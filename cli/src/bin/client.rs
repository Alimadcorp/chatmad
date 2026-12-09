use chrono::Local;
use cursive::{
    align::HAlign,
    event::Key,
    theme::{BaseColor, BorderStyle, Color, Palette, PaletteColor, Theme},
    traits::*,
    views::{Dialog, DummyView, EditView, LinearLayout, Panel, ScrollView, TextView},
    Cursive,
};
use serde::{Deserialize, Serialize};
use std::{env, error::Error, sync::Arc};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
    sync::Mutex,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Message {
    username: String,
    content: String,
    time: String,
    system: bool, // whether this is a system or a user message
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
    let help = TextView::new("Esc: Quit | Enter to send | Commands: /help /clear /exit")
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

    // input bindings!
    siv.add_global_callback(Key::Esc, |s| s.quit()); // esc to quit
    siv.add_global_callback('/', |s| {
        s.call_on_name("input", |view: &mut EditView| {
            view.set_content("/");
        })
        .expect("error")
    }); // insert / in input
    siv.add_global_callback(Key::Enter, |s| s.quit());

    // server connection
    let stream = TcpStream::connect("127.0.0.1:6789").await?;
    let (reader, mut writer) = stream.into_split();
    writer
        .write_all(format!("{}\n", username).as_bytes())
        .await?;

    // here we make da writer
    let writer = Arc::new(Mutex::new(writer));
    // the writer now writes
    let writer_clone = Arc::clone(&writer);
    siv.set_user_data(writer);

    // create a reader and a sink for messages
    let reader = BufReader::new(reader);
    let mut lines = reader.lines();
    let sink = siv.cb_sink().clone();

    // handle incoming messages
    tokio::spawn(async move {
        // read line by line
        while let Ok(Some(line)) = lines.next_line().await {
            // parse the message
            if let Ok(msg) = serde_json::from_str::<Message>(&line) {
                let formatted = match msg.system {
                    // format message (system and user messages are different)
                    true => format!("\n[{}] {} {}", msg.time, msg.username, msg.content),
                    false => format!("\n[{}] {}: {}", msg.time, msg.username, msg.content),
                };
                // add it to the view through the sink
                if sink
                    .send(Box::new(move |siv: &mut Cursive| {
                        siv.call_on_name("messages", |view: &mut TextView| {
                            view.append(formatted);
                        });
                    }))
                    .is_err() { break; }
            }
        }
    });

    // update the ui
    siv.run();
    // close and exit the writer gracefully
    let _ = writer_clone.lock().await.shutdown().await;

    return Ok(());
}

// send message implementation
fn send_message(siv: &mut Cursive, msg: String) {
    if msg.is_empty() { return };

    // check commands first, otherwise send the message to network
    match msg.as_str() {
        "/help" => {
            siv.call_on_name("messages", |view :&mut TextView| {
                view.append("\n=== Commands ===\n/help - why do u want an explanation for this\n/clear - clear past messages\n/quit - exits the chat\n\n");
            });
            siv.call_on_name("input", |view: &mut EditView| view.set_content(""));
            return;
        },
        "/clear" => {
            siv.call_on_name("messages", |view :&mut TextView| {
                view.set_content("");
            });
            siv.call_on_name("input", |view: &mut EditView| view.set_content(""));
            return;
        },
        "/quit" => { siv.quit(); return; },
        _ => {}
    }

    // if the above match didnt cause it to return;, send the message to the network
    // spawn another writer
    let writer = siv.user_data::<Arc<Mutex<tokio::net::tcp::OwnedWriteHalf>>>().unwrap().clone();
    tokio::spawn(async move {
        let _ = writer.lock().await.write_all(format!("{}\n", msg).as_bytes()).await;
    });
    siv.call_on_name("input", |view: &mut EditView| view.set_content(""));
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
