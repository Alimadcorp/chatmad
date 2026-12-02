const express = require('express')
const fs = require('fs')
const path = require('path')

class SignalServer {
  constructor (storage) {
    this.storage = storage
    if (this.storage == null) {
      this.usersFile = 'users'
      this.messagesFile = 'messages'
      this.users = {}
      this.messages = []
    } else {
      this.usersFile = path.join(storage, 'users.json')
      this.messagesFile = path.join(storage, 'messages.json')
      if (!fs.existsSync(storage)) fs.mkdirSync(storage, { recursive: true })
      if (!fs.existsSync(this.usersFile)) fs.writeFileSync(this.usersFile, '{}')
      if (!fs.existsSync(this.messagesFile))
        fs.writeFileSync(this.messagesFile, '[]')
    }
  }

  readJson (filePath) {
    if (!filePath.endsWith('.json')) {
      return this[filePath]
    }
    return JSON.parse(fs.readFileSync(filePath, 'utf8'))
  }

  writeJson (filePath, data) {
    if (!filePath.endsWith('.json')) {
      this[filePath] = data
      return
    }
    fs.writeFileSync(filePath, JSON.stringify(data, null, 2), 'utf8')
  }

  registerUser (username, bundle) {
    const users = this.readJson(this.usersFile)
    const existing = users[username]
    if (existing && existing.identityKey === bundle.identityKey) {
      existing.signedPreKey = bundle.signedPreKey
      if (existing.oneTimePreKeys.length === 0) {
        existing.oneTimePreKeys = bundle.oneTimePreKeys
      }
    } else {
      users[username] = bundle
    }
    this.writeJson(this.usersFile, users)
  }

  replenishOPKs (username, newOpks) {
    const users = this.readJson(this.usersFile)
    if (!users[username]) return false
    users[username].oneTimePreKeys.push(...newOpks)
    this.writeJson(this.usersFile, users)
    return true
  }

  getPreKeyBundle (username) {
    const users = this.readJson(this.usersFile)
    const user = users[username]
    if (!user) return { error: 'User not found', code: 404 }
    if (!user.oneTimePreKeys || user.oneTimePreKeys.length === 0) {
      return {
        error:
          'Recipient has no One-Time PreKeys left. Try again after they come online.',
        code: 410
      }
    }

    const opk = user.oneTimePreKeys.shift()
    this.writeJson(this.usersFile, users)

    return {
      bundle: {
        identityKey: user.identityKey,
        identitySigningKey: user.identitySigningKey,
        signedPreKey: user.signedPreKey,
        oneTimePreKey: opk
      }
    }
  }

  enqueueMessage (to, payload) {
    const users = this.readJson(this.usersFile)
    if (!users[to]) return false
    const messages = this.readJson(this.messagesFile)
    messages.push({
      id: Date.now() + '-' + Math.random().toString(36).slice(2, 9),
      to,
      payload
    })
    this.writeJson(this.messagesFile, messages)
    return true
  }

  dequeueMessages (username) {
    const messages = this.readJson(this.messagesFile)
    const forUser = messages.filter(m => m.to === username)
    const remaining = messages.filter(m => m.to !== username)
    this.writeJson(this.messagesFile, remaining)
    return forUser
  }
}

const app = express()
app.use(express.json({ limit: '25mb' }))
app.use(express.static(path.join(__dirname, 'public')))

const server = new SignalServer(
  process.env.VERCEL ? null : path.join(__dirname, 'storage')
)

app.post('/api/register', (req, res) => {
  const { username, bundle } = req.body
  if (!username || !bundle)
    return res.status(400).json({ error: 'Invalid payload' })
  server.registerUser(username, bundle)
  res.json({ ok: true })
})

app.post('/api/opks', (req, res) => {
  const { username, opks } = req.body
  if (!username || !Array.isArray(opks))
    return res.status(400).json({ error: 'Invalid payload' })
  if (!server.replenishOPKs(username, opks))
    return res.status(404).json({ error: 'User not found' })
  res.json({ ok: true })
})

app.get('/api/bundle/:username', (req, res) => {
  const result = server.getPreKeyBundle(req.params.username)
  if (result.error) return res.status(result.code).json({ error: result.error })
  res.json(result.bundle)
})

app.post('/api/send', (req, res) => {
  const { to, payload } = req.body
  if (!to || !payload) return res.status(400).json({ error: 'Invalid payload' })
  if (!server.enqueueMessage(to, payload))
    return res.status(404).json({ error: 'Recipient not found' })
  res.json({ ok: true })
})

app.get('/api/messages/:username', (req, res) => {
  res.json(server.dequeueMessages(req.params.username))
})

if (!process.env.VERCEL) {
  const PORT = process.env.PORT || 3000
  app.listen(PORT, '0.0.0.0', () =>
    console.log(`Server running on http://localhost:${PORT}`)
  )
}

module.exports = app
