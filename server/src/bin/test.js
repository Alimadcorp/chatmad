class TestClient {
  constructor(host = "localhost:6789", { secure = false, autoReconnect = true } = {}) {
    this.httpUrl = `${secure ? "https" : "http"}://${host}`;
    this.wsUrl = `${secure ? "wss" : "ws"}://${host}/ws`;
    this.autoReconnect = autoReconnect;
    this.socket = null;
    this.reconnectDelay = 2000;
    this.manuallyClosed = false;
    this.onOpen = () => {};
    this.onMessage = (text) => {};
    this.onClose = (event) => {};
    this.onError = (error) => {};
  }

  async healthCheck() {
    const res = await fetch(`${this.httpUrl}/health`);
    if (!res.ok) {
      throw new Error(`Health check failed: ${res.status} ${res.statusText}`);
    }
    return res.json();
  }

  connect() {
    if (this.socket && this.socket.readyState === WebSocket.OPEN) return;

    this.manuallyClosed = false;
    this.socket = new WebSocket(this.wsUrl);

    this.socket.addEventListener("open", () => {
      console.log(`Connected to ${this.wsUrl}`);
      this.onOpen();
    });

    this.socket.addEventListener("message", (event) => {
      this.onMessage(event.data);
    });

    this.socket.addEventListener("error", (error) => {
      console.error("WebSocket error:", error);
      this.onError(error);
    });

    this.socket.addEventListener("close", (event) => {
      console.log("WebSocket closed");
      this.onClose(event);

      if (this.autoReconnect && !this.manuallyClosed) {
        setTimeout(() => this.connect(), this.reconnectDelay);
      }
    });
  }

  send(message) {
    if (!this.socket || this.socket.readyState !== WebSocket.OPEN) {
      throw new Error("WebSocket is not connected.");
    }
    this.socket.send(typeof message === "string" ? message : JSON.stringify(message));
  }

  disconnect() {
    this.manuallyClosed = true;
    if (this.socket) {
      this.socket.close();
      this.socket = null;
    }
  }
}

const client = new ChatMadClient("localhost:6789");

client.onOpen = () => {
  client.send("Hello from JS!");
};

client.onMessage = (msg) => {
  console.log("Received:", msg);
};

client.healthCheck()
  .then((status) => {
    console.log("Server status:", status);
    client.connect();
  })
  .catch((err) => console.error("Server unreachable:", err));
