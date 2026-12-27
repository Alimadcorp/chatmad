
import { useState } from 'react'
import './App.css'

type Message = {
  id: number
  text: string
  sender: string
  time: string
}

const conversations = [
  { id: 1, name: 'Alimad', message: 'Hey guys hows the project going rn any updates?', time: '6:50 pm', avatar: 'AC' },
  { id: 2, name: 'Ali Sarwar', message: 'The latest update is ready i am commiting it.', time: '6:52 pm', avatar: 'AS' },
  { id: 3, name: 'Raham Bilol', message: 'I havent done anything Sybau Alimad', time: '9:32 am', avatar: 'RB' },
]

function App() {
  const [activeChat, setActiveChat] = useState<number | null>(null)
  const [search, setSearch] = useState('')
  const [message, setMessage] = useState('')
  const [messages, setMessages] = useState<Record<number, Message[]>>({})

  const filteredConversations = conversations.filter((chat) =>
    chat.name.toLowerCase().includes(search.toLowerCase())
  )

  const selectedChat = conversations.find(
    (chat) => chat.id === activeChat
  )

  function sendMessage(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault()

    const text = message.trim()

    if (!text || activeChat === null) return

    const chatId = activeChat

    const newMessage: Message = {
      id: Date.now(),
      text,
      sender: 'You',
      time: new Date().toLocaleTimeString([], {
        hour: 'numeric',
        minute: '2-digit',
      }),
    }

    setMessages((previousMessages) => ({
      ...previousMessages,
      [chatId]: [...(previousMessages[chatId] ?? []), newMessage],
    }))

    setMessage('')
  }

  return (
    <main className="chatmad">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon">C</div>
          <span>Chatmad</span>
        </div>

        <div className="sidebar-heading">
          <span>MESSAGES</span>
          <button className="new-chat" title="New Conversation">+</button>
        </div>

        <input
          className="search"
          type="text"
          placeholder="Search Conversations..."
          value={search}
          onChange={(event) => setSearch(event.target.value)}
        />

        <div className="conversation-list">
          {filteredConversations.map((chat) => (
            <button
              className={`conversation ${activeChat === chat.id ? 'active' : ''}`}
              key={chat.id}
              onClick={() => setActiveChat(chat.id)}
            >
              <div className="avatar">{chat.avatar}</div>

              <div className="conversation-info">
                <div className="conversation-top">
                  <span>{chat.name}</span>
                  <small>{chat.time}</small>
                </div>

                <p>{chat.message}</p>
              </div>
            </button>
          ))}

          {filteredConversations.length === 0 && (
            <p className="empty-search">No conversations found.</p>
          )}
        </div>

        <div className="profile">
          <div className="avatar profile-avatar">AS</div>

          <div>
            <strong>Ali Sarwar</strong>
            <small>Personal Account</small>
          </div>

          <span className="profile-menu">•••</span>
        </div>
      </aside>

      <section className="chat-area">
        <header className="topbar">
          <span className="connection-status">
            <span className="status-dot" />
            Chatmad
          </span>

          <span className="topbar-version">WEB CLIENT · 0.1</span>
        </header>

        {activeChat === null ? (
          <div className="welcome">
            <div className="welcome-logo">C</div>
            <h1>Welcome to Chatmad.</h1>
            <p>
              Your conversations belong here.
              <br />
              Select a conversation to get started.
            </p>
            <div className="welcome-footer">
              PRIVATE. CONNECTED. CHATMAD.
            </div>
          </div>
        ) : (
          <div className="chat-window">
            <div className="chat-header">
              <div className="avatar">{selectedChat?.avatar}</div>
              <div>
                <strong>{selectedChat?.name}</strong>
                <small>Conversation preview</small>
              </div>
            </div>

            <div className="messages">
              {(messages[activeChat] ?? []).length === 0 ? (
                <p className="no-messages">No messages yet. Say hello!</p>
              ) : (
                (messages[activeChat] ?? []).map((msg) => (
                  <div className="message-row sent" key={msg.id}>
                    <div className="message-bubble">
                      <p>{msg.text}</p>
                      <small>{msg.time}</small>
                    </div>
                  </div>
                ))
              )}
            </div>

            <form className="message-composer" onSubmit={sendMessage}>
              <input
                type="text"
                placeholder={`Message ${selectedChat?.name ?? ''}...`}
                value={message}
                onChange={(event) => setMessage(event.target.value)}
              />

              <button type="submit" disabled={!message.trim()}>
                Send
              </button>
            </form>
          </div>
        )}
      </section>
    </main>
  )
}

export default App