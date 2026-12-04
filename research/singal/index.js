const express = require('express')
const fs = require('fs')
const path = require('path')
const crypto = require('crypto')

// notifications setup
let _webpushPromise = null
async function getWebPush () {
  if (!process.env.VAPID_PUBLIC_KEY || !process.env.VAPID_PRIVATE_KEY) {
    return null
  }
  if (!_webpushPromise) {
    _webpushPromise = import('web-push').then(mod => {
      const wp = mod.default || mod
      wp.setVapidDetails(
        process.env.VAPID_SUBJECT || 'mailto:admin@localhost',
        process.env.VAPID_PUBLIC_KEY,
        process.env.VAPID_PRIVATE_KEY
      )
      return wp
    })
  }
  return _webpushPromise
}

// the Singal Server
class SignalServer {
  // begin storage constructor
  constructor (storage) {
    this.storage = storage
    this.kvUrl =
      process.env.STORAGE_KV_REST_API_URL || process.env.KV_REST_API_URL
    this.kvToken =
      process.env.STORAGE_KV_REST_API_TOKEN || process.env.KV_REST_API_TOKEN

    if (this.storage == null) {
      this.memUsers = {}
      this.memMsgs = {}
      this.memBlobs = {}
      this.memProv = {}
    } else {
      this.usersFile = path.join(storage, 'users.json')
      this.messagesFile = path.join(storage, 'messages.json')
      this.blobsFile = path.join(storage, 'blobs.json')
      this.provFile = path.join(storage, 'prov.json')
      if (!fs.existsSync(storage)) fs.mkdirSync(storage, { recursive: true })
      if (!fs.existsSync(this.usersFile)) fs.writeFileSync(this.usersFile, '{}')
      if (!fs.existsSync(this.messagesFile))
        fs.writeFileSync(this.messagesFile, '{}')
      if (!fs.existsSync(this.blobsFile)) fs.writeFileSync(this.blobsFile, '{}')
      if (!fs.existsSync(this.provFile)) fs.writeFileSync(this.provFile, '{}')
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
  // end storage constructor

  // authentication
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

  verifyDeviceAuth (user, action, username, auth) {
    if (!auth || !this.validateAuthWindow(auth.ts)) return { ok: false, error: 'Expired auth timestamp', code: 401 }
    if (!this.verifyAuth(user.identitySigningKey, `${action}:${username}:${auth.ts}`, auth.sig)) {
      return { ok: false, error: 'Invalid identity signature', code: 401 }
    }
    if (auth.deviceId && Array.isArray(user.revokedDevices) && user.revokedDevices.includes(auth.deviceId)) {
      return { ok: false, error: 'DEVICE_REVOKED', code: 403 }
    }
    return { ok: true }
  }

  touchDeviceSession (user, deviceMeta) {
    if (!deviceMeta || !deviceMeta.deviceId) return false
    user.devices = user.devices || []
    user.revokedDevices = user.revokedDevices || []
    if (user.revokedDevices.includes(deviceMeta.deviceId)) return false

    const idx = user.devices.findIndex(d => d.deviceId === deviceMeta.deviceId)
    const entry = {
      deviceId: deviceMeta.deviceId,
      name: String(deviceMeta.name || 'Browser Session').slice(0, 48),
      createdAt: idx >= 0 ? user.devices[idx].createdAt : Date.now(),
      lastSeen: Date.now()
    }
    if (idx >= 0) user.devices[idx] = entry
    else user.devices.unshift(entry)
    return true
  }

  async registerUser (username, bundle, auth, deviceMeta) {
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
      if (deviceMeta?.deviceId && existing.revokedDevices?.includes(deviceMeta.deviceId)) {
        return { error: 'DEVICE_REVOKED', code: 403 }
      }
      existing.signedPreKey = bundle.signedPreKey
      if (!existing.oneTimePreKeys || existing.oneTimePreKeys.length === 0) {
        existing.oneTimePreKeys = bundle.oneTimePreKeys
      }
      this.touchDeviceSession(existing, deviceMeta)
      await this.setUser(username, existing)
    } else {
      bundle.devices = []
      bundle.revokedDevices = []
      this.touchDeviceSession(bundle, deviceMeta)
      await this.setUser(username, bundle)
    }
    return { ok: true }
  }

  async getDevices (username, auth) {
    const user = await this.getUser(username)
    if (!user) return { error: 'User not found', code: 404 }
    const check = this.verifyDeviceAuth(user, 'DEVICES', username, auth)
    if (!check.ok) return check
    return { devices: user.devices || [] }
  }

  async revokeDevice (username, targetDeviceId, auth) {
    const user = await this.getUser(username)
    if (!user) return { error: 'User not found', code: 404 }
    const check = this.verifyDeviceAuth(user, 'REVOKE', username, auth)
    if (!check.ok) return check

    user.revokedDevices = user.revokedDevices || []
    user.devices = user.devices || []

    if (targetDeviceId === 'ALL_OTHERS') {
      const keepId = auth.deviceId
      user.devices.forEach(d => {
        if (d.deviceId !== keepId && !user.revokedDevices.includes(d.deviceId)) {
          user.revokedDevices.push(d.deviceId)
        }
      })
      user.devices = user.devices.filter(d => d.deviceId === keepId)
    } else {
      if (!user.revokedDevices.includes(targetDeviceId)) {
        user.revokedDevices.push(targetDeviceId)
      }
      user.devices = user.devices.filter(d => d.deviceId !== targetDeviceId)
    }

    await this.setUser(username, user)
    return { ok: true, devices: user.devices }
  }

  async savePushSubscription (username, subscription, auth) {
    const user = await this.getUser(username)
    if (!user) return { error: 'User not found', code: 404 }
    const check = this.verifyDeviceAuth(user, 'PUSH', username, auth)
    if (!check.ok) return check

    if (!subscription || !subscription.endpoint) {
      return { error: 'Invalid push subscription', code: 400 }
    }

    user.pushSubs = (user.pushSubs || []).filter(
      s => s.endpoint !== subscription.endpoint
    )
    user.pushSubs.push(subscription)
    await this.setUser(username, user)
    return { ok: true }
  }

  async sendPushNotification (username, payload) {
    const wp = await getWebPush()
    if (!wp) return

    const user = await this.getUser(username)
    if (!user || !Array.isArray(user.pushSubs) || user.pushSubs.length === 0) return

    const deadEndpoints = new Set()
    await Promise.all(
      user.pushSubs.map(async sub => {
        try {
          await wp.sendNotification(sub, JSON.stringify(payload))
        } catch (err) {
          if (err.statusCode === 404 || err.statusCode === 410) {
            deadEndpoints.add(sub.endpoint)
          }
        }
      })
    )

    if (deadEndpoints.size > 0) {
      const freshUser = await this.getUser(username)
      if (freshUser && Array.isArray(freshUser.pushSubs)) {
        freshUser.pushSubs = freshUser.pushSubs.filter(
          s => !deadEndpoints.has(s.endpoint)
        )
        await this.setUser(username, freshUser)
      }
    }
  }

  async putProvisioning (code, payload) {
    if (!/^[a-zA-Z0-9_-]{8,64}$/.test(code)) return { error: 'Invalid link code', code: 400 }
    const entry = JSON.stringify({ payload, ts: Date.now() })
    if (this.storage == null) {
      if (this.kvUrl && this.kvToken) {
        await this.kvCmd('SET', `sig:prov:${code}`, entry, 'EX', 300)
        return { ok: true }
      }
      this.memProv[code] = JSON.parse(entry)
      return { ok: true }
    }
    const all = JSON.parse(fs.readFileSync(this.provFile, 'utf8'))
    all[code] = JSON.parse(entry)
    fs.writeFileSync(this.provFile, JSON.stringify(all, null, 2))
    return { ok: true }
  }

  async popProvisioning (code) {
    if (!/^[a-zA-Z0-9_-]{8,64}$/.test(code)) return { error: 'Invalid link code', code: 400 }
    if (this.storage == null) {
      if (this.kvUrl && this.kvToken) {
        const res = await fetch(`${this.kvUrl}/multi-exec`, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${this.kvToken}`,
            'Content-Type': 'application/json'
          },
          body: JSON.stringify([
            ['GET', `sig:prov:${code}`],
            ['DEL', `sig:prov:${code}`]
          ])
        })
        const data = await res.json()
        const raw = data[0]?.result
        if (!raw) return { pending: true }
        return { payload: JSON.parse(raw).payload }
      }
      const item = this.memProv[code]
      if (!item) return { pending: true }
      delete this.memProv[code]
      return { payload: item.payload }
    }
    const all = JSON.parse(fs.readFileSync(this.provFile, 'utf8'))
    const item = all[code]
    if (!item) return { pending: true }
    delete all[code]
    fs.writeFileSync(this.provFile, JSON.stringify(all, null, 2))
    return { payload: item.payload }
  }

  async replenishOPKs (username, newOpks, auth) {
    const user = await this.getUser(username)
    if (!user) return { error: 'User not found', code: 404 }
    const check = this.verifyDeviceAuth(user, 'OPKS', username, auth)
    if (!check.ok) return check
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

  async requestDeviceLink (username, code, pubB64, deviceName) {
    if (!/^[a-zA-Z0-9_-]{8,64}$/.test(code)) return { error: 'Invalid link code', code: 400 }
    if (!pubB64 || typeof pubB64 !== 'string' || pubB64.length > 200) {
      return { error: 'Invalid public key', code: 400 }
    }
    const user = await this.getUser(username)
    if (!user) return { error: 'User not found', code: 404 }

    user.pendingLinks = (user.pendingLinks || []).filter(
      l => Date.now() - l.ts < 300_000
    )
    if (user.pendingLinks.length >= 5) {
      return { error: 'Too many pending link requests', code: 429 }
    }

    user.pendingLinks.push({
      code,
      pubB64,
      deviceName: String(deviceName || 'New Device').slice(0, 48),
      ts: Date.now()
    })
    await this.setUser(username, user)
    return { ok: true }
  }

  async enqueueMessage (to, payload, silent = false) {
    const user = await this.getUser(to)
    if (!user) return false
    const item = JSON.stringify({
      id: Date.now() + '-' + crypto.randomBytes(6).toString('hex'),
      payload
    })

    if (this.storage == null) {
      if (this.kvUrl && this.kvToken) {
        await this.kvCmd('RPUSH', `sig:q:${to}`, item)
        await this.kvCmd('LTRIM', `sig:q:${to}`, -300, -1)
        if (!silent) {
          this.sendPushNotification(to, {
            title: 'Signal?',
            body: 'New message',
            chatId: ''
          }).catch(() => {})
        }
        return true
      }
      this.memMsgs[to] = this.memMsgs[to] || []
      this.memMsgs[to].push(JSON.parse(item))
      if (!silent) {
        this.sendPushNotification(to, {
          title: 'Signal?',
          body: 'New message',
          chatId: ''
        }).catch(() => {})
      }
      return true
    }

    const all = JSON.parse(fs.readFileSync(this.messagesFile, 'utf8'))
    all[to] = all[to] || []
    all[to].push(JSON.parse(item))
    fs.writeFileSync(this.messagesFile, JSON.stringify(all, null, 2))
    if (!silent) {
      this.sendPushNotification(to, {
        title: 'Signal',
        body: 'New encrypted message',
        chatId: ''
      }).catch(() => {})
    }
    return true
  }

  async fanoutGroupMessage (recipients, packet, silent = false) {
    const blobId = Date.now() + '-' + crypto.randomBytes(8).toString('hex')
    const blobStr = JSON.stringify(packet)

    if (this.storage == null) {
      if (this.kvUrl && this.kvToken) {
        await this.kvCmd('SET', `sig:blob:${blobId}`, blobStr, 'EX', 604800)
      } else {
        this.memBlobs[blobId] = packet
      }
    } else {
      const blobs = JSON.parse(fs.readFileSync(this.blobsFile, 'utf8'))
      blobs[blobId] = packet
      fs.writeFileSync(this.blobsFile, JSON.stringify(blobs, null, 2))
    }

    let delivered = 0
    for (const member of recipients) {
      const ok = await this.enqueueMessage(
        member,
        {
          type: 'GROUP_MSG',
          blobId
        },
        silent
      )
      if (ok) delivered++
    }
    return { delivered, blobId }
  }

  async getBlob (blobId) {
    if (!/^[a-zA-Z0-9_-]{8,64}$/.test(blobId)) return null
    if (this.storage == null) {
      if (this.kvUrl && this.kvToken) {
        const raw = await this.kvCmd('GET', `sig:blob:${blobId}`)
        return raw ? JSON.parse(raw) : null
      }
      return this.memBlobs[blobId] || null
    }
    const blobs = JSON.parse(fs.readFileSync(this.blobsFile, 'utf8'))
    return blobs[blobId] || null
  }

  async dequeueMessages (username, auth, deviceMeta) {
    const user = await this.getUser(username)
    if (!user) return { error: 'User not found', code: 404 }
    const check = this.verifyDeviceAuth(user, 'POLL', username, auth)
    if (!check.ok) return check

    if (deviceMeta && deviceMeta.deviceId) {
      this.touchDeviceSession(user, deviceMeta)
      await this.setUser(username, user)
    }

    const opkCount = Array.isArray(user.oneTimePreKeys) ? user.oneTimePreKeys.length : 0
    const pendingLinks = (user.pendingLinks || []).filter(l => Date.now() - l.ts < 300_000)
    if (user.pendingLinks && user.pendingLinks.length > 0) {
      user.pendingLinks = []
      await this.setUser(username, user)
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
        return { messages: items.map(x => JSON.parse(x)), opkCount, pendingLinks }
      }
      const out = this.memMsgs[username] || []
      this.memMsgs[username] = []
      return { messages: out, opkCount, pendingLinks }
    }

    const all = JSON.parse(fs.readFileSync(this.messagesFile, 'utf8'))
    const out = all[username] || []
    if (out.length > 0) {
      all[username] = []
      fs.writeFileSync(this.messagesFile, JSON.stringify(all, null, 2))
    }
    return { messages: out, opkCount, pendingLinks }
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
    const { username, bundle, auth, device } = req.body
    if (!username || !bundle)
      return res.status(400).json({ error: 'Invalid payload' })
    const result = await server.registerUser(username, bundle, auth, device)
    if (result.error)
      return res.status(result.code).json({ error: result.error })
    res.json({ ok: true })
  } catch (err) {
    res.status(500).json({ error: err.message })
  }
})

app.post('/api/devices/:username', async (req, res) => {
  try {
    const result = await server.getDevices(req.params.username, req.body.auth)
    if (result.error)
      return res.status(result.code).json({ error: result.error })
    res.json(result)
  } catch (err) {
    res.status(500).json({ error: err.message })
  }
})

app.post('/api/devices/:username/revoke', async (req, res) => {
  try {
    const { targetDeviceId, auth } = req.body
    const result = await server.revokeDevice(req.params.username, targetDeviceId, auth)
    if (result.error)
      return res.status(result.code).json({ error: result.error })
    res.json(result)
  } catch (err) {
    res.status(500).json({ error: err.message })
  }
})

app.post('/api/device/provision', async (req, res) => {
  try {
    const { code, payload } = req.body
    const result = await server.putProvisioning(code, payload)
    if (result.error)
      return res.status(result.code).json({ error: result.error })
    res.json(result)
  } catch (err) {
    res.status(500).json({ error: err.message })
  }
})

app.get('/api/device/provision/:code', async (req, res) => {
  try {
    const result = await server.popProvisioning(req.params.code)
    if (result.error)
      return res.status(result.code).json({ error: result.error })
    res.json(result)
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
    const { to, payload, silent } = req.body
    if (!to || !payload)
      return res.status(400).json({ error: 'Invalid payload' })
    if (!(await server.enqueueMessage(to, payload, !!silent))) {
      return res.status(404).json({ error: 'Recipient not found' })
    }
    res.json({ ok: true })
  } catch (err) {
    res.status(500).json({ error: err.message })
  }
})

app.post('/api/group/send', async (req, res) => {
  try {
    const { recipients, packet, silent } = req.body
    if (!Array.isArray(recipients) || !packet)
      return res.status(400).json({ error: 'Invalid group payload' })
    const result = await server.fanoutGroupMessage(recipients, packet, !!silent)
    res.json({ ok: true, ...result })
  } catch (err) {
    res.status(500).json({ error: err.message })
  }
})

app.get('/api/blob/:blobId', async (req, res) => {
  try {
    const packet = await server.getBlob(req.params.blobId)
    if (!packet) return res.status(404).json({ error: 'Blob not found' })
    res.json(packet)
  } catch (err) {
    res.status(500).json({ error: err.message })
  }
})

app.post('/api/messages/:username', async (req, res) => {
  try {
    const result = await server.dequeueMessages(
      req.params.username,
      req.body.auth,
      req.body.device
    )
    if (result.error)
      return res.status(result.code).json({ error: result.error })
    res.json(result)
  } catch (err) {
    res.status(500).json({ error: err.message })
  }
})

app.get('/api/push/vapid-key', (req, res) => {
  res.json({ publicKey: process.env.VAPID_PUBLIC_KEY || '' })
})

app.post('/api/push/subscribe', async (req, res) => {
  try {
    const { username, subscription, auth } = req.body
    const result = await server.savePushSubscription(username, subscription, auth)
    if (result.error)
      return res.status(result.code).json({ error: result.error })
    res.json({ ok: true })
  } catch (err) {
    res.status(500).json({ error: err.message })
  }
})

app.post('/api/device/request-link', async (req, res) => {
  try {
    const { username, code, pubB64, deviceName } = req.body
    if (!username || !code || !pubB64) {
      return res.status(400).json({ error: 'Invalid payload' })
    }
    const result = await server.requestDeviceLink(username, code, pubB64, deviceName)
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
