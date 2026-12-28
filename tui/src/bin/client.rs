
use chrono::Local;
use crossterm::{
    event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use futures_util::{SinkExt, StreamExt};
use ratatui::{
    backend::CrosstermBackend,
    layout::{Constraint, Direction, Layout},
    style::{Color, Modifier, Style},
    text::{Line, Text},
    widgets::{Block, Borders, Paragraph, Wrap},
    Terminal,
};
use serde::{Deserialize, Serialize};
use std::{
    env,
    error::Error,
    io,
    time::Duration,
};
use tokio::sync::mpsc;
use tokio_tungstenite::{connect_async, tungstenite::Message};

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ChatMessage {
    username: String,
    content: String,
    timestamp: String,
    message_type: String,
}

struct App {
    username: String,
    input: String,
    messages: Vec<String>,
    scroll: u16,
    auto_scroll: bool,
}

impl App {
    fn new(username: String) -> Self {
        Self {
            username,
            input: String::new(),
            messages: Vec::new(),
            scroll: 0,
            auto_scroll: true,
        }
    }

    fn add_message(&mut self, message: String) {
        self.messages.push(message);
        self.auto_scroll = true;
    }

    fn clear_messages(&mut self) {
        self.messages.clear();
        self.scroll = 0;
        self.auto_scroll = true;
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let username = env::args()
        .nth(1)
        .expect("Please provide a username: cargo run --bin client <Username>");

    // Connect to the WebSocket server.
    let (ws_stream, _) =
        connect_async("ws://127.0.0.1:6789/ws").await?;

    let (mut ws_writer, mut ws_reader) = ws_stream.split();

    // Channel for outgoing messages.
    let (tx, mut rx) = mpsc::unbounded_channel::<String>();

    // Channel for incoming messages.
    let (incoming_tx, mut incoming_rx) =
        mpsc::unbounded_channel::<String>();

    // WebSocket writer task.
    tokio::spawn(async move {
        while let Some(message) = rx.recv().await {
            if ws_writer
                .send(Message::Text(message.into()))
                .await
                .is_err()
            {
                break;
            }
        }
    });

    // WebSocket reader task.
    tokio::spawn(async move {
        while let Some(result) = ws_reader.next().await {
            match result {
                Ok(Message::Text(text)) => {
                    match serde_json::from_str::<ChatMessage>(&text) {
                        Ok(chat_message) => {
                            let formatted = format!(
                                "[{}] {}: {}",
                                chat_message.timestamp,
                                chat_message.username,
                                chat_message.content
                            );

                            if incoming_tx.send(formatted).is_err() {
                                break;
                            }
                        }

                        Err(error) => {
                            let _ = incoming_tx.send(format!(
                                "[System] Invalid message: {error}"
                            ));
                        }
                    }
                }

                Ok(Message::Close(_)) => break,

                Err(error) => {
                    let _ = incoming_tx.send(format!(
                        "[System] WebSocket error: {error}"
                    ));
                    break;
                }

                _ => {}
            }
        }
    });

    let mut app = App::new(username);

    // Initialize terminal.
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;

    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    // Run the application.
    let result = run_app(&mut terminal, &mut app, &tx, &mut incoming_rx).await;

    // Restore terminal.
    disable_raw_mode()?;
    execute!(
        terminal.backend_mut(),
        LeaveAlternateScreen
    )?;
    terminal.show_cursor()?;

    result
}

async fn run_app(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    app: &mut App,
    tx: &mpsc::UnboundedSender<String>,
    incoming_rx: &mut mpsc::UnboundedReceiver<String>,
) -> Result<(), Box<dyn Error>> {
    loop {
        // Receive incoming messages.
        while let Ok(message) = incoming_rx.try_recv() {
            app.add_message(message);
        }

        // Draw the interface.
        terminal.draw(|frame| {
            let area = frame.area();

            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Length(3),
                    Constraint::Min(5),
                    Constraint::Length(3),
                    Constraint::Length(1),
                ])
                .split(area);

            // Header.
            let header = Paragraph::new(format!(
                " Chatmad | User: {} | Time: {} ",
                app.username,
                Local::now().format("%H:%M:%S")
            ))
            .style(
                Style::default()
                    .fg(Color::Green)
                    .add_modifier(Modifier::BOLD),
            )
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(" CHATMAD "),
            );

            frame.render_widget(header, chunks[0]);

            // Messages.
            let message_text = Text::from(
                app.messages
                    .iter()
                    .map(|message| Line::from(message.clone()))
                    .collect::<Vec<_>>(),
            );

            let message_area_height = chunks[1].height.saturating_sub(2);

            let max_scroll = app
                .messages
                .len()
                .saturating_sub(message_area_height as usize)
                as u16;

            if app.auto_scroll {
                app.scroll = max_scroll;
            }

            let messages = Paragraph::new(message_text)
                .wrap(Wrap { trim: false })
                .scroll((app.scroll, 0))
                .block(
                    Block::default()
                        .borders(Borders::ALL)
                        .title(" Messages "),
                );

            frame.render_widget(messages, chunks[1]);

            // Input.
            let input = Paragraph::new(app.input.as_str())
                .style(Style::default().fg(Color::White))
                .block(
                    Block::default()
                        .borders(Borders::ALL)
                        .title(" Message "),
                );

            frame.render_widget(input, chunks[2]);

            // Footer.
            let footer = Paragraph::new(
                " Enter: Send | ↑↓: Scroll | Esc: Quit | /help /clear /quit",
            )
            .style(Style::default().fg(Color::Gray));

            frame.render_widget(footer, chunks[3]);

            // Position cursor inside input box.
            frame.set_cursor_position((
                chunks[2].x + 1 + app.input.len() as u16,
                chunks[2].y + 1,
            ));
        })?;

        // Handle keyboard input.
        if event::poll(Duration::from_millis(50))? {
            if let Event::Key(key) = event::read()? {
                if key.kind != KeyEventKind::Press {
                    continue;
                }

                match key.code {
                    KeyCode::Esc => break,

                    KeyCode::Char('c')
                        if key.modifiers.contains(KeyModifiers::CONTROL) =>
                    {
                        break;
                    }

                    KeyCode::Enter => {
                        let message = app.input.trim().to_string();

                        if message.is_empty() {
                            continue;
                        }

                        match message.as_str() {
                            "/help" => {
                                app.add_message(
                                    "=== Commands ===".to_string(),
                                );
                                app.add_message(
                                    "/help - Show commands".to_string(),
                                );
                                app.add_message(
                                    "/clear - Clear messages".to_string(),
                                );
                                app.add_message(
                                    "/quit - Exit chat".to_string(),
                                );
                            }

                            "/clear" => {
                                app.clear_messages();
                            }

                            "/quit" => break,

                            _ => {
                                let outgoing = format!(
                                    "{}: {}",
                                    app.username,
                                    message
                                );

                                if tx.send(outgoing).is_err() {
                                    app.add_message(
                                        "[System] Failed to send message."
                                            .to_string(),
                                    );
                                }
                            }
                        }

                        app.input.clear();
                    }

                    KeyCode::Char(character) => {
                        app.input.push(character);
                    }

                    KeyCode::Backspace => {
                        app.input.pop();
                    }

                    KeyCode::Up => {
                        app.auto_scroll = false;
                        app.scroll = app.scroll.saturating_sub(1);
                    }

                    KeyCode::Down => {
                        app.scroll = app.scroll.saturating_add(1);
                    }

                    _ => {}
                }
            }
        }
    }

    Ok(())
}
