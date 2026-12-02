const express = require('express');
const fs = require('fs');
const path = require('path');

class SignalServer {
  constructor(storageDir) {
    this.storageDir = storageDir;
    this.usersFile = path.join(storageDir, 'users.json');
    this.messagesFile = path.join(storageDir, 'messages.json');

    if (!fs.existsSync(storageDir)) fs.mkdirSync(storageDir, { recursive: true });
    if (!fs.existsSync(this.usersFile)) fs.writeFileSync(this.usersFile, '{}');
    if (!fs.existsSync(this.messagesFile)) fs.writeFileSync(this.messagesFile, '[]');
  }

  readJson(filePath) {
    return JSON.parse(fs.readFileSync(filePath, 'utf8'));
  }

  writeJson(filePath, data) {
    fs.writeFileSync(filePath, JSON.stringify(data, null, 2), 'utf8');
  }

  registerUser(username, bundle) {
    const users = this.readJson(this.usersFile);
    users[username] = bundle;
    this.writeJson(this.usersFile, users);
  }

  replenishOPKs(username, newOpks) {
    const users = this.readJson(this.usersFile);
    if (!users[username]) return false;
    users[username].oneTimePreKeys.push(...newOpks);
    this.writeJson(this.usersFile, users);
    return true;
  }

  // Strictly requires an available OPK for new sessions
  getPreKeyBundle(username) {
    const users = this.readJson(this.usersFile);
    const user = users[username];
    if (!user) return { error: 'User not found', code: 404 };
    if (!user.oneTimePreKeys || user.oneTimePreKeys.length === 0) {
      return { error: 'Recipient has no One-Time PreKeys left. Try again after they come online.', code: 410 };
    }

    const opk = user.oneTimePreKeys.shift();
    this.writeJson(this.usersFile, users);

    return {
      bundle: {
        identityKey: user.identityKey,
        identitySigningKey: user.identitySigningKey,
        signedPreKey: user.signedPreKey,
        oneTimePreKey: opk
      }
    };
  }

  // Sealed Sender: server only knows `to`, never `from`
  enqueueMessage(to, payload) {
    const users = this.readJson(this.usersFile);
    if (!users[to]) return false;
    const messages = this.readJson(this.messagesFile);
    messages.push({
      id: Date.now() + '-' + Math.random().toString(36).slice(2, 9),
      to,
      payload
    });
    this.writeJson(this.messagesFile, messages);
    return true;
  }

  dequeueMessages(username) {
    const messages = this.readJson(this.messagesFile);
    const forUser = messages.filter(m => m.to === username);
    const remaining = messages.filter(m => m.to !== username);
    this.writeJson(this.messagesFile, remaining);
    return forUser;
  }
}

const app = express();
app.use(express.json({ limit: '25mb' }));
app.use(express.static(path.join(__dirname, 'public')));
app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'public', 'client.html')));

const server = new SignalServer(path.join(__dirname, 'storage'));

app.post('/api/register', (req, res) => {
  const { username, bundle } = req.body;
  if (!username || !bundle) return res.status(400).json({ error: 'Invalid payload' });
  server.registerUser(username, bundle);
  res.json({ ok: true });
});

app.post('/api/opks', (req, res) => {
  const { username, opks } = req.body;
  if (!username || !Array.isArray(opks)) return res.status(400).json({ error: 'Invalid payload' });
  if (!server.replenishOPKs(username, opks)) return res.status(404).json({ error: 'User not found' });
  res.json({ ok: true });
});

app.get('/api/bundle/:username', (req, res) => {
  const result = server.getPreKeyBundle(req.params.username);
  if (result.error) return res.status(result.code).json({ error: result.error });
  res.json(result.bundle);
});

app.post('/api/send', (req, res) => {
  const { to, payload } = req.body;
  if (!to || !payload) return res.status(400).json({ error: 'Invalid payload' });
  if (!server.enqueueMessage(to, payload)) return res.status(404).json({ error: 'Recipient not found' });
  res.json({ ok: true });
});

app.get('/api/messages/:username', (req, res) => {
  res.json(server.dequeueMessages(req.params.username));
});

app.listen(3000, '0.0.0.0', () => console.log('Sealed Signal Relay running on http://localhost:3000'));