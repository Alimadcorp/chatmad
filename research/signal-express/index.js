const express = require('express')
const fs = require('fs')
const path = require('path')

class SignalServer {
  constructor (storage) {
    this.storage = storage
    this.kvUrl =
      process.env.STORAGE_KV_REST_API_URL || process.env.KV_REST_API_URL
    this.kvToken =
      process.env.STORAGE_KV_REST_API_TOKEN || process.env.KV_REST_API_TOKEN

    if (this.storage == null) {
      this.usersFile = 'signal:users'
      this.messagesFile = 'signal:messages'
      this.mem = { 'signal:users': {}, 'signal:messages': [] }
    } else {
      this.usersFile = path.join(storage, 'users.json')
      this.messagesFile = path.join(storage, 'messages.json')
      if (!fs.existsSync(storage)) fs.mkdirSync(storage, { recursive: true })
      if (!fs.existsSync(this.usersFile)) fs.writeFileSync(this.usersFile, '{}')
      if (!fs.existsSync(this.messagesFile))
        fs.writeFileSync(this.messagesFile, '[]')
    }
  }

  async readJson (keyOrPath) {
    if (!keyOrPath.endsWith('.json')) {
      if (this.kvUrl && this.kvToken) {
        const res = await fetch(
          `${this.kvUrl}/get/${encodeURIComponent(keyOrPath)}`,
          {
            headers: { Authorization: `Bearer ${this.kvToken}` }
          }
        )
        const data = await res.json()
        if (!data.result) return keyOrPath.endsWith('users') ? {} : []
        return JSON.parse(data.result)
      }
      return this.mem[keyOrPath]
    }
    return JSON.parse(fs.readFileSync(keyOrPath, 'utf8'))
  }

  async writeJson (keyOrPath, data) {
    if (!keyOrPath.endsWith('.json')) {
      if (this.kvUrl && this.kvToken) {
        await fetch(`${this.kvUrl}/set/${encodeURIComponent(keyOrPath)}`, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${this.kvToken}`,
            'Content-Type': 'application/json'
          },
          body: JSON.stringify(JSON.stringify(data))
        })
        return
      }
      this.mem[keyOrPath] = data
      return
    }
    fs.writeFileSync(keyOrPath, JSON.stringify(data, null, 2), 'utf8')
  }

  async registerUser (username, bundle) {
    const users = await this.readJson(this.usersFile)
    const existing = users[username]
    if (existing && existing.identityKey === bundle.identityKey) {
      existing.signedPreKey = bundle.signedPreKey
      if (!existing.oneTimePreKeys || existing.oneTimePreKeys.length === 0) {
        existing.oneTimePreKeys = bundle.oneTimePreKeys
      }
    } else {
      users[username] = bundle
    }
    await this.writeJson(this.usersFile, users)
  }

  async replenishOPKs (username, newOpks) {
    const users = await this.readJson(this.usersFile)
    if (!users[username]) return false
    users[username].oneTimePreKeys.push(...newOpks)
    await this.writeJson(this.usersFile, users)
    return true
  }

  async getPreKeyBundle (username) {
    const users = await this.readJson(this.usersFile)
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
    await this.writeJson(this.usersFile, users)

    return {
      bundle: {
        identityKey: user.identityKey,
        identitySigningKey: user.identitySigningKey,
        signedPreKey: user.signedPreKey,
        oneTimePreKey: opk
      }
    }
  }

  async enqueueMessage (to, payload) {
    const users = await this.readJson(this.usersFile)
    if (!users[to]) return false
    const messages = await this.readJson(this.messagesFile)
    messages.push({
      id: Date.now() + '-' + Math.random().toString(36).slice(2, 9),
      to,
      payload
    })
    await this.writeJson(this.messagesFile, messages)
    return true
  }

  async dequeueMessages (username) {
    const messages = await this.readJson(this.messagesFile)
    const forUser = messages.filter(m => m.to === username)
    if (forUser.length > 0) {
      const remaining = messages.filter(m => m.to !== username)
      await this.writeJson(this.messagesFile, remaining)
    }
    return forUser
  }
}

const app = express()
app.use(express.json({ limit: '25mb' }))
app.use(express.static(path.join(__dirname, 'public')))
app.get('/', (req, res) =>
  res.sendFile(path.join(__dirname, 'public', 'client.html'))
)

const server = new SignalServer(
  process.env.VERCEL ? null : path.join(__dirname, 'storage')
)

app.post('/api/register', async (req, res) => {
  try {
    const { username, bundle } = req.body
    if (!username || !bundle)
      return res.status(400).json({ error: 'Invalid payload' })
    await server.registerUser(username, bundle)
    res.json({ ok: true })
  } catch (err) {
    res.status(500).json({ error: err.message })
  }
})

app.post('/api/opks', async (req, res) => {
  try {
    const { username, opks } = req.body
    if (!username || !Array.isArray(opks))
      return res.status(400).json({ error: 'Invalid payload' })
    if (!(await server.replenishOPKs(username, opks)))
      return res.status(404).json({ error: 'User not found' })
    res.json({ ok: true })
  } catch (err) {
    res.status(500).json({ error: err.message })
  }
})

app.get('/api/bundle/:username', async (req, res) => {
  try {
    const result = await server.getPreKeyBundle(req.params.username)
    if (result.error)
      return res.status(result.code).json({ error: result.error })
    res.json(result.bundle)
  } catch (err) {
    res.status(500).json({ error: err.message })
  }
})

app.post('/api/send', async (req, res) => {
  try {
    const { to, payload } = req.body
    if (!to || !payload)
      return res.status(400).json({ error: 'Invalid payload' })
    if (!(await server.enqueueMessage(to, payload)))
      return res.status(404).json({ error: 'Recipient not found' })
    res.json({ ok: true })
  } catch (err) {
    res.status(500).json({ error: err.message })
  }
})

app.get('/api/messages/:username', async (req, res) => {
  try {
    const r = await server.dequeueMessages(req.params.username)
    res.json(r)
  } catch (err) {
    res.status(500).json({ error: err.message })
  }
})

if (!process.env.VERCEL) {
  const PORT = process.env.PORT || 3000
  app.listen(PORT, '0.0.0.0', () =>
    console.log(`Server running on http://localhost:${PORT}`)
  )
}

module.exports = app
