const express = require('express')
const fs = require('fs')
const path = require('path')
const crypto = require('crypto')

class SignalServer {
  constructor (storage) {
    this.storage = storage
    this.kvUrl =
      process.env.STORAGE_KV_REST_API_URL || process.env.KV_REST_API_URL
    this.kvToken =
      process.env.STORAGE_KV_REST_API_TOKEN || process.env.KV_REST_API_TOKEN

    if (this.storage == null) {
      this.memUsers = {}
      this.memMsgs = {}
    } else {
      this.usersFile = path.join(storage, 'users.json')
      this.messagesFile = path.join(storage, 'messages.json')
      if (!fs.existsSync(storage)) fs.mkdirSync(storage, { recursive: true })
      if (!fs.existsSync(this.usersFile)) fs.writeFileSync(this.usersFile, '{}')
      if (!fs.existsSync(this.messagesFile))
        fs.writeFileSync(this.messagesFile, '{}')
    }
  }

  async kvCmd (...args) {
    const res = await fetch(this.kvUrl, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${this.kvToken}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify(args)
    })
    const data = await res.json()
    if (data.error) throw new Error(data.error)
    return data.result
  }

  async getUser (username) {
    if (this.storage == null) {
      if (this.kvUrl && this.kvToken) {
        const raw = await this.kvCmd('GET', `sig:user:${username}`)
        return raw ? JSON.parse(raw) : null
      }
      return this.memUsers[username] || null
    }
    const users = JSON.parse(fs.readFileSync(this.usersFile, 'utf8'))
    return users[username] || null
  }

  async setUser (username, userObj) {
    if (this.storage == null) {
      if (this.kvUrl && this.kvToken) {
        await this.kvCmd('SET', `sig:user:${username}`, JSON.stringify(userObj))
        return
      }
      this.memUsers[username] = userObj
      return
    }
    const users = JSON.parse(fs.readFileSync(this.usersFile, 'utf8'))
    users[username] = userObj
    fs.writeFileSync(this.usersFile, JSON.stringify(users, null, 2))
  }

  verifyAuth (identitySigningKeyB64, messageStr, sigB64) {
    try {
      const pubRaw = Buffer.from(identitySigningKeyB64, 'base64')
      const spkiPrefix = Buffer.from(
        '3059301306072a8648ce3d020106082a8648ce3d030107034200',
        'hex'
      )
      const keyObj = crypto.createPublicKey({
        key: Buffer.concat([spkiPrefix, pubRaw]),
        format: 'der',
        type: 'spki'
      })
      return crypto.verify(
        'sha256',
        Buffer.from(messageStr, 'utf8'),
        { key: keyObj, dsaEncoding: 'ieee-p1363' },
        Buffer.from(sigB64, 'base64')
      )
    } catch {
      return false
    }
  }

  validateAuthWindow (ts) {
    return typeof ts === 'number' && Math.abs(Date.now() - ts) < 60_000
  }

  async registerUser (username, bundle, auth) {
    if (!/^[a-zA-Z0-9_-]{2,32}$/.test(username)) {
      return { error: 'Username must be 2-32 alphanumeric chars', code: 400 }
    }
    if (
      !auth ||
      !this.validateAuthWindow(auth.ts) ||
      !this.verifyAuth(
        bundle.identitySigningKey,
        `REGISTER:${username}:${auth.ts}`,
        auth.sig
      )
    ) {
      return { error: 'Invalid identity signature', code: 401 }
    }

    const existing = await this.getUser(username)
    if (existing) {
      if (existing.identitySigningKey !== bundle.identitySigningKey) {
        return {
          error: 'Username already claimed by another identity key',
          code: 403
        }
      }
      existing.signedPreKey = bundle.signedPreKey
      if (!existing.oneTimePreKeys || existing.oneTimePreKeys.length === 0) {
        existing.oneTimePreKeys = bundle.oneTimePreKeys
      }
      await this.setUser(username, existing)
    } else {
      await this.setUser(username, bundle)
    }
    return { ok: true }
  }

  async replenishOPKs (username, newOpks, auth) {
    const user = await this.getUser(username)
    if (!user) return { error: 'User not found', code: 404 }
    if (
      !auth ||
      !this.validateAuthWindow(auth.ts) ||
      !this.verifyAuth(
        user.identitySigningKey,
        `OPKS:${username}:${auth.ts}`,
        auth.sig
      )
    ) {
      return { error: 'Unauthorized OPK upload', code: 401 }
    }
    if (user.oneTimePreKeys.length > 100)
      return { error: 'OPK limit reached', code: 429 }

    user.oneTimePreKeys.push(...newOpks.slice(0, 25))
    await this.setUser(username, user)
    return { ok: true }
  }

  async getPreKeyBundle (username) {
    const user = await this.getUser(username)
    if (!user) return { error: 'User not found', code: 404 }
    if (!user.oneTimePreKeys || user.oneTimePreKeys.length === 0) {
      return {
        error:
          'Recipient has no One-Time PreKeys left. Try again after they come online.',
        code: 410
      }
    }

    const opk = user.oneTimePreKeys.shift()
    await this.setUser(username, user)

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
    const user = await this.getUser(to)
    if (!user) return false
    const item = JSON.stringify({
      id: Date.now() + '-' + crypto.randomBytes(6).toString('hex'),
      payload
    })

    if (this.storage == null) {
      if (this.kvUrl && this.kvToken) {
        await this.kvCmd('RPUSH', `sig:q:${to}`, item)
        await this.kvCmd('LTRIM', `sig:q:${to}`, -200, -1)
        return true
      }
      this.memMsgs[to] = this.memMsgs[to] || []
      this.memMsgs[to].push(JSON.parse(item))
      return true
    }

    const all = JSON.parse(fs.readFileSync(this.messagesFile, 'utf8'))
    all[to] = all[to] || []
    all[to].push(JSON.parse(item))
    fs.writeFileSync(this.messagesFile, JSON.stringify(all, null, 2))
    return true
  }

  async dequeueMessages (username, auth) {
    const user = await this.getUser(username)
    if (!user) return { error: 'User not found', code: 404 }
    if (
      !auth ||
      !this.validateAuthWindow(auth.ts) ||
      !this.verifyAuth(
        user.identitySigningKey,
        `POLL:${username}:${auth.ts}`,
        auth.sig
      )
    ) {
      return { error: 'Unauthorized poll', code: 401 }
    }

    if (this.storage == null) {
      if (this.kvUrl && this.kvToken) {
        const res = await fetch(`${this.kvUrl}/multi-exec`, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${this.kvToken}`,
            'Content-Type': 'application/json'
          },
          body: JSON.stringify([
            ['LRANGE', `sig:q:${username}`, 0, -1],
            ['DEL', `sig:q:${username}`]
          ])
        })
        const data = await res.json()
        if (data.error) throw new Error(data.error)
        const items = data[0]?.result || []
        return items.map(x => JSON.parse(x))
      }
      const out = this.memMsgs[username] || []
      this.memMsgs[username] = []
      return out
    }

    const all = JSON.parse(fs.readFileSync(this.messagesFile, 'utf8'))
    const out = all[username] || []
    if (out.length > 0) {
      all[username] = []
      fs.writeFileSync(this.messagesFile, JSON.stringify(all, null, 2))
    }
    return out
  }
}

const app = express()
app.use(express.json({ limit: '10mb' }))
app.use(express.static(path.join(__dirname, 'public')))
app.get('/', (req, res) =>
  res.sendFile(path.join(__dirname, 'public', 'client.html'))
)

const server = new SignalServer(
  process.env.VERCEL ? null : path.join(__dirname, 'storage')
)

app.post('/api/register', async (req, res) => {
  try {
    const { username, bundle, auth } = req.body
    if (!username || !bundle)
      return res.status(400).json({ error: 'Invalid payload' })
    const result = await server.registerUser(username, bundle, auth)
    if (result.error)
      return res.status(result.code).json({ error: result.error })
    res.json({ ok: true })
  } catch (err) {
    res.status(500).json({ error: err.message })
  }
})

app.post('/api/opks', async (req, res) => {
  try {
    const { username, opks, auth } = req.body
    if (!username || !Array.isArray(opks))
      return res.status(400).json({ error: 'Invalid payload' })
    const result = await server.replenishOPKs(username, opks, auth)
    if (result.error)
      return res.status(result.code).json({ error: result.error })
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
    if (!(await server.enqueueMessage(to, payload))) {
      return res.status(404).json({ error: 'Recipient not found' })
    }
    res.json({ ok: true })
  } catch (err) {
    res.status(500).json({ error: err.message })
  }
})

app.post('/api/messages/:username', async (req, res) => {
  try {
    const result = await server.dequeueMessages(
      req.params.username,
      req.body.auth
    )
    if (result.error)
      return res.status(result.code).json({ error: result.error })
    res.json(result)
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
