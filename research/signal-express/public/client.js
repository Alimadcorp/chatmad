;(() => {
  const te = new TextEncoder(),
    td = new TextDecoder()
  const hex = b =>
    [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('')
  const fp = b => hex(b).slice(0, 12) + '…'
  const b64 = b => {
    const u = new Uint8Array(b)
    let s = ''
    for (let i = 0; i < u.length; i += 0x8000) {
      s += String.fromCharCode.apply(null, u.subarray(i, i + 0x8000))
    }
    return btoa(s)
  }
  const ub64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0)).buffer
  const cat = (...a) => {
    const r = new Uint8Array(a.reduce((s, x) => s + x.byteLength, 0))
    let o = 0
    a.forEach(x => {
      r.set(new Uint8Array(x), o)
      o += x.byteLength
    })
    return r.buffer
  }
  const urlBase64ToUint8Array = base64String => {
    const padding = '='.repeat((4 - (base64String.length % 4)) % 4)
    const base64 = (base64String + padding).replace(/-/g, '+').replace(/_/g, '/')
    const rawData = atob(base64)
    const outputArray = new Uint8Array(rawData.length)
    for (let i = 0; i < rawData.length; ++i) {
      outputArray[i] = rawData.charCodeAt(i)
    }
    return outputArray
  }

  function detectDeviceName () {
    const ua = navigator.userAgent || ''
    let os = 'Device'
    if (/Android/i.test(ua)) os = 'Android'
    else if (/iPhone|iPad/i.test(ua)) os = 'iOS'
    else if (/Mac/i.test(ua)) os = 'macOS'
    else if (/Linux/i.test(ua)) os = 'Linux'
    else if (/Windows/i.test(ua)) os = 'Windows'

    let browser = 'Browser'
    if (/Edg\//i.test(ua)) browser = 'Edge'
    else if (/Chrome\//i.test(ua)) browser = 'Chrome'
    else if (/Firefox\//i.test(ua)) browser = 'Firefox'
    else if (/Safari\//i.test(ua)) browser = 'Safari'
    return `${browser} on ${os}`
  }

  const C = {
    dhAlg: { name: 'ECDH', namedCurve: 'P-256' },
    signAlg: { name: 'ECDSA', namedCurve: 'P-256' },
    genDH: () => crypto.subtle.generateKey(C.dhAlg, true, ['deriveBits']),
    genSign: () =>
      crypto.subtle.generateKey(C.signAlg, true, ['sign', 'verify']),
    expPub: async k => b64(await crypto.subtle.exportKey('raw', k)),
    expPriv: k => crypto.subtle.exportKey('jwk', k),
    impDHPub: s => crypto.subtle.importKey('raw', ub64(s), C.dhAlg, true, []),
    impSignPub: s =>
      crypto.subtle.importKey('raw', ub64(s), C.signAlg, true, ['verify']),
    impDHPriv: j =>
      crypto.subtle.importKey('jwk', j, C.dhAlg, true, ['deriveBits']),
    impSignPriv: j =>
      crypto.subtle.importKey('jwk', j, C.signAlg, true, ['sign']),
    dh: (priv, pub) =>
      crypto.subtle.deriveBits({ name: 'ECDH', public: pub }, priv, 256),
    sign: async (k, d) =>
      b64(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, k, d)),
    verify: (k, sig, d) =>
      crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, k, ub64(sig), d),

    async kdfRK (rk, dhOut, info = 'SignalRK') {
      const km = await crypto.subtle.importKey('raw', dhOut, 'HKDF', false, [
        'deriveBits'
      ])
      const bits = await crypto.subtle.deriveBits(
        { name: 'HKDF', hash: 'SHA-256', salt: rk, info: te.encode(info) },
        km,
        512
      )
      return { rk: bits.slice(0, 32), ck: bits.slice(32, 64) }
    },

    async kdfCK (ck) {
      const hk = await crypto.subtle.importKey(
        'raw',
        ck,
        { name: 'HMAC', hash: 'SHA-256' },
        false,
        ['sign']
      )
      return {
        mk: await crypto.subtle.sign('HMAC', hk, new Uint8Array([1])),
        ck: await crypto.subtle.sign('HMAC', hk, new Uint8Array([2]))
      }
    },

    async enc (mk, obj, ad) {
      const iv = crypto.getRandomValues(new Uint8Array(12))
      const ak = await crypto.subtle.importKey('raw', mk, 'AES-GCM', false, [
        'encrypt'
      ])
      const ct = await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv, additionalData: te.encode(ad) },
        ak,
        te.encode(JSON.stringify(obj))
      )
      return { iv: b64(iv), ct: b64(ct) }
    },

    async dec (mk, iv, ct, ad) {
      const ak = await crypto.subtle.importKey('raw', mk, 'AES-GCM', false, [
        'decrypt'
      ])
      const pt = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: ub64(iv), additionalData: te.encode(ad) },
        ak,
        ub64(ct)
      )
      return JSON.parse(td.decode(pt))
    },

    async sealHeader (recipientIkPubB64, headerObj) {
      const eph = await C.genDH()
      const recIk = await C.impDHPub(recipientIkPubB64)
      const shared = await C.dh(eph.privateKey, recIk)
      const { rk: sealKey } = await C.kdfRK(
        new ArrayBuffer(32),
        shared,
        'SealedSender'
      )
      const ephPubB64 = await C.expPub(eph.publicKey)
      const sealed = await C.enc(sealKey, headerObj, ephPubB64)
      return { ephPub: ephPubB64, iv: sealed.iv, ct: sealed.ct }
    },

    async unsealHeader (myIkPriv, sealedObj) {
      const ephPub = await C.impDHPub(sealedObj.ephPub)
      const shared = await C.dh(myIkPriv, ephPub)
      const { rk: sealKey } = await C.kdfRK(
        new ArrayBuffer(32),
        shared,
        'SealedSender'
      )
      return C.dec(sealKey, sealedObj.iv, sealedObj.ct, sealedObj.ephPub)
    }
  }

  class SignalClient {
    constructor (username, hooks = {}) {
      if (!window.crypto?.subtle) {
        throw new Error(
          'WebCrypto unavailable. Use HTTPS, localhost, or adb reverse.'
        )
      }
      this.u = username
      this.storageKey = `signal_v3_${username}`
      this.deviceIdKey = `signal_dev_id_${username}`
      this.deviceId =
        localStorage.getItem(this.deviceIdKey) ||
        'dev_' + hex(crypto.getRandomValues(new Uint8Array(8)))
      localStorage.setItem(this.deviceIdKey, this.deviceId)
      this.deviceName = detectDeviceName()

      this.hooks = {
        onLog: hooks.onLog || (() => {}),
        onMessage: hooks.onMessage || (() => {}),
        onReceipt: hooks.onReceipt || (() => {}),
        onStateChange: hooks.onStateChange || (() => {}),
        onError: hooks.onError || (() => {}),
        onRevoked: hooks.onRevoked || (() => {}),
        onLinkRequest: hooks.onLinkRequest || (() => {})
      }
      this.sess = {}
      this.senderKeys = {}
      this.opks = {}
      this.trustedKeys = {}
      this.opkCounter = 0
      this.sendLocks = {}
      this.isPolling = false
    }

    log (msg, progress = null) {
      this.hooks.onLog(msg, progress)
    }

    emitState () {
      this.hooks.onStateChange(this.getState())
    }

    getState () {
      return {
        username: this.u,
        deviceId: this.deviceId,
        deviceName: this.deviceName,
        curve: 'P-256',
        ikPub: this.ikPubB64 || '',
        spkPub: this.spkPubB64 || '',
        opkCount: Object.keys(this.opks).length,
        sessions: Object.entries(this.sess).map(([peer, s]) => ({
          peer,
          rkFp: fp(s.RK),
          Ns: s.Ns,
          Nr: s.Nr,
          totalSent: s.totalSent ?? s.Ns,
          totalRecv: s.totalRecv ?? s.Nr,
          hasX3dhPending: !!s.x3dh
        }))
      }
    }

    async makeAuth (action) {
      const ts = Date.now()
      const sig = await C.sign(
        this.sk.privateKey,
        te.encode(`${action}:${this.u}:${ts}`)
      )
      return { ts, sig, deviceId: this.deviceId }
    }

    async exportBundleSnapshot () {
      const opksSer = {}
      for (const [id, kp] of Object.entries(this.opks)) {
        opksSer[id] = {
          pub: await C.expPub(kp.publicKey),
          priv: await C.expPriv(kp.privateKey)
        }
      }

      const sessSer = {}
      for (const [peer, s] of Object.entries(this.sess)) {
        sessSer[peer] = {
          DHs: {
            pub: await C.expPub(s.DHs.publicKey),
            priv: await C.expPriv(s.DHs.privateKey)
          },
          DHr: s.DHr ? await C.expPub(s.DHr) : null,
          RK: b64(s.RK),
          CKs: s.CKs ? b64(s.CKs) : null,
          CKr: s.CKr ? b64(s.CKr) : null,
          Ns: s.Ns,
          Nr: s.Nr,
          totalSent: s.totalSent ?? s.Ns,
          totalRecv: s.totalRecv ?? s.Nr,
          x3dh: s.x3dh || null,
          peerIkPub: s.peerIkPub || null,
          skipped: s.skipped || {}
        }
      }

      return {
        opkCounter: this.opkCounter,
        trustedKeys: this.trustedKeys,
        senderKeys: this.senderKeys,
        ik: { pub: this.ikPubB64, priv: await C.expPriv(this.ik.privateKey) },
        sk: { pub: this.skPubB64, priv: await C.expPriv(this.sk.privateKey) },
        spk: {
          pub: this.spkPubB64,
          priv: await C.expPriv(this.spk.privateKey)
        },
        opks: opksSer,
        sess: sessSer
      }
    }

    async save () {
      const data = await this.exportBundleSnapshot()
      localStorage.setItem(this.storageKey, JSON.stringify(data))
      this.emitState()
    }

    async importBundleSnapshot (d) {
      this.opkCounter = d.opkCounter || 0
      this.trustedKeys = d.trustedKeys || {}
      this.senderKeys = d.senderKeys || {}
      this.ikPubB64 = d.ik.pub
      this.skPubB64 = d.sk.pub
      this.spkPubB64 = d.spk.pub

      this.ik = {
        publicKey: await C.impDHPub(d.ik.pub),
        privateKey: await C.impDHPriv(d.ik.priv)
      }
      this.sk = {
        publicKey: await C.impSignPub(d.sk.pub),
        privateKey: await C.impSignPriv(d.sk.priv)
      }
      this.spk = {
        publicKey: await C.impDHPub(d.spk.pub),
        privateKey: await C.impDHPriv(d.spk.priv)
      }

      this.opks = {}
      for (const [id, kp] of Object.entries(d.opks || {})) {
        this.opks[id] = {
          publicKey: await C.impDHPub(kp.pub),
          privateKey: await C.impDHPriv(kp.priv)
        }
      }

      this.sess = {}
      for (const [peer, s] of Object.entries(d.sess || {})) {
        this.sess[peer] = {
          DHs: {
            publicKey: await C.impDHPub(s.DHs.pub),
            privateKey: await C.impDHPriv(s.DHs.priv)
          },
          DHr: s.DHr ? await C.impDHPub(s.DHr) : null,
          RK: ub64(s.RK),
          CKs: s.CKs ? ub64(s.CKs) : null,
          CKr: s.CKr ? ub64(s.CKr) : null,
          Ns: s.Ns,
          Nr: s.Nr,
          totalSent: s.totalSent ?? s.Ns,
          totalRecv: s.totalRecv ?? s.Nr,
          x3dh: s.x3dh,
          peerIkPub: s.peerIkPub,
          skipped: s.skipped || {}
        }
      }
    }

    async load () {
      const raw = localStorage.getItem(this.storageKey)
      if (!raw) return false
      await this.importBundleSnapshot(JSON.parse(raw))
      return true
    }

    async syncBundleToServer () {
      const sig = await C.sign(this.sk.privateKey, ub64(this.spkPubB64))
      const opkList = []
      for (const [id, kp] of Object.entries(this.opks)) {
        opkList.push({ id, publicKey: await C.expPub(kp.publicKey) })
      }
      const res = await fetch('/api/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: this.u,
          auth: await this.makeAuth('REGISTER'),
          device: { deviceId: this.deviceId, name: this.deviceName },
          bundle: {
            identityKey: this.ikPubB64,
            identitySigningKey: this.skPubB64,
            signedPreKey: { publicKey: this.spkPubB64, signature: sig },
            oneTimePreKeys: opkList
          }
        })
      })
      if (!res.ok) {
        const err = await res.json()
        if (err.error === 'DEVICE_REVOKED') {
          this.resetAccount()
          this.hooks.onRevoked()
        }
        throw new Error(err.error || 'Server rejected identity registration')
      }
    }

    async init () {
      if (await this.load()) {
        this.log(
          `Restored identity & ${
            Object.keys(this.sess).length
          } session(s) from localStorage.`,
          50
        )
        await this.syncBundleToServer()
        this.emitState()
        if (Object.keys(this.opks).length < 5) await this.replenishOPKs(10)
        this.log('Identity authenticated & synced with relay.', 100)
        return
      }

      this.log('Generating P-256 Identity, Signing & Signed PreKeys...', 25)
      this.ik = await C.genDH()
      this.sk = await C.genSign()
      this.spk = await C.genDH()
      this.ikPubB64 = await C.expPub(this.ik.publicKey)
      this.skPubB64 = await C.expPub(this.sk.publicKey)
      this.spkPubB64 = await C.expPub(this.spk.publicKey)

      await this.generateOPKBatch(15)
      this.log('Registering signed public bundle on relay...', 75)
      await this.syncBundleToServer()
      await this.save()
      this.log('Identity registered & locked to your signing key.', 100)
    }

    async subscribePush (swReg) {
      if (!swReg || !('PushManager' in window)) return false
      const keyRes = await fetch('/api/push/vapid-key')
      if (!keyRes.ok) return false
      const { publicKey } = await keyRes.json()
      if (!publicKey) return false

      let subscription = await swReg.pushManager.getSubscription()
      if (!subscription) {
        subscription = await swReg.pushManager.subscribe({
          userVisibleOnly: true,
          applicationServerKey: urlBase64ToUint8Array(publicKey)
        })
      }

      const res = await fetch('/api/push/subscribe', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: this.u,
          subscription: subscription.toJSON(),
          auth: await this.makeAuth('PUSH')
        })
      })
      return res.ok
    }

    static async createLinkRequest () {
      const code = hex(crypto.getRandomValues(new Uint8Array(12)))
      const eph = await C.genDH()
      const pubB64 = await C.expPub(eph.publicKey)
      const privJwk = await C.expPriv(eph.privateKey)
      const linkUrl = `${location.origin}${location.pathname}#link=${code}:${encodeURIComponent(pubB64)}`
      return { code, pubB64, privJwk, linkUrl }
    }

    static async requestLinkFromAccount (username, code, pubB64) {
      const res = await fetch('/api/device/request-link', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username,
          code,
          pubB64,
          deviceName: detectDeviceName()
        })
      })
      const data = await res.json()
      if (!res.ok) throw new Error(data.error || 'Failed to send link request')
      return true
    }

    static async completeLinkLogin (code, privJwk, uiSnapshot = null) {
      const res = await fetch(`/api/device/provision/${encodeURIComponent(code)}`)
      const data = await res.json()
      if (!res.ok) throw new Error(data.error || 'Provisioning failed')
      if (data.pending) return null

      const privKey = await C.impDHPriv(privJwk)
      const decrypted = await C.unsealHeader(privKey, data.payload)
      const { username, cryptoState, uiState } = decrypted

      localStorage.setItem(`signal_v3_${username}`, JSON.stringify(cryptoState))
      if (uiState) {
        localStorage.setItem('signal_ui_state_v2', JSON.stringify(uiState))
      }
      return username
    }

    async approveDeviceLink (code, targetDevPubB64, uiState = null) {
      const cryptoState = await this.exportBundleSnapshot()
      const sealed = await C.sealHeader(targetDevPubB64, {
        username: this.u,
        cryptoState,
        uiState
      })
      const res = await fetch('/api/device/provision', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ code, payload: sealed })
      })
      if (!res.ok) throw new Error('Failed to push encrypted session to device')
      this.log('Linked new device via E2EE provisioning.')
    }

    async fetchActiveDevices () {
      const res = await fetch(`/api/devices/${encodeURIComponent(this.u)}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ auth: await this.makeAuth('DEVICES') })
      })
      const data = await res.json()
      if (!res.ok) throw new Error(data.error || 'Failed to load sessions')
      return data.devices || []
    }

    async revokeDeviceSession (targetDeviceId) {
      const res = await fetch(`/api/devices/${encodeURIComponent(this.u)}/revoke`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          targetDeviceId,
          auth: await this.makeAuth('REVOKE')
        })
      })
      const data = await res.json()
      if (!res.ok) throw new Error(data.error || 'Failed to revoke session')
      return data.devices || []
    }

    async generateOPKBatch (count) {
      const list = []
      for (let i = 0; i < count; i++) {
        const kp = await C.genDH()
        const id = 'opk_' + this.opkCounter++
        this.opks[id] = kp
        list.push({ id, publicKey: await C.expPub(kp.publicKey) })
      }
      return list
    }

    async replenishOPKs (count = 10) {
      const batch = await this.generateOPKBatch(count)
      const res = await fetch('/api/opks', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: this.u,
          auth: await this.makeAuth('OPKS'),
          opks: batch
        })
      })
      if (!res.ok) throw new Error('Failed to upload OPKs')
      await this.save()
      this.log(`Uploaded ${count} fresh One-Time PreKeys to server.`)
    }

    checkPeerTrust (peer, ikPub) {
      if (this.trustedKeys[peer] && this.trustedKeys[peer] !== ikPub) {
        this.log(`WARNING: ${peer}'s Safety Number / Identity Key changed!`)
      }
      this.trustedKeys[peer] = ikPub
    }

    async x3dhOut (target) {
      this.log(`X3DH: Requesting ${target}'s PreKey bundle...`, 20)
      const res = await fetch(`/api/bundle/${encodeURIComponent(target)}`)
      const data = await res.json()
      if (!res.ok)
        throw new Error(data.error || 'Failed to fetch PreKey bundle')

      const sigValid = await C.verify(
        await C.impSignPub(data.identitySigningKey),
        data.signedPreKey.signature,
        ub64(data.signedPreKey.publicKey)
      )
      if (!sigValid) throw new Error('Invalid Signed PreKey signature!')

      this.checkPeerTrust(target, data.identityKey)

      const ikB = await C.impDHPub(data.identityKey)
      const spkB = await C.impDHPub(data.signedPreKey.publicKey)
      const opkB = await C.impDHPub(data.oneTimePreKey.publicKey)
      const ekA = await C.genDH()

      const dhs = cat(
        await C.dh(this.ik.privateKey, spkB),
        await C.dh(ekA.privateKey, ikB),
        await C.dh(ekA.privateKey, spkB),
        await C.dh(ekA.privateKey, opkB)
      )

      const { rk: sk } = await C.kdfRK(new ArrayBuffer(32), dhs)
      const dhsPair = await C.genDH()
      const { rk, ck: CKs } = await C.kdfRK(
        sk,
        await C.dh(dhsPair.privateKey, spkB)
      )

      const ekPubB64 = await C.expPub(ekA.publicKey)
      const senderProof = await C.sign(
        this.sk.privateKey,
        te.encode(`X3DH:${this.u}:${target}:${this.ikPubB64}:${ekPubB64}`)
      )

      this.sess[target] = {
        DHs: dhsPair,
        DHr: spkB,
        RK: rk,
        CKs,
        CKr: null,
        Ns: 0,
        Nr: 0,
        totalSent: 0,
        totalRecv: 0,
        peerIkPub: data.identityKey,
        x3dh: {
          identityKey: this.ikPubB64,
          identitySigningKey: this.skPubB64,
          ephemeralKey: ekPubB64,
          opkId: data.oneTimePreKey.id,
          senderProof
        }
      }
      this.log(
        `X3DH: Consumed ${target}'s ${data.oneTimePreKey.id}. Shared secret established.`,
        60
      )
    }

    async x3dhIn (sender, x3dh, rPub) {
      if (!x3dh.identitySigningKey || !x3dh.senderProof) {
        throw new Error('Missing sender authenticity signature')
      }
      const proofOk = await C.verify(
        await C.impSignPub(x3dh.identitySigningKey),
        x3dh.senderProof,
        te.encode(
          `X3DH:${sender}:${this.u}:${x3dh.identityKey}:${x3dh.ephemeralKey}`
        )
      )
      if (!proofOk)
        throw new Error(`Forged sender identity claimed for ${sender}!`)

      this.checkPeerTrust(sender, x3dh.identityKey)

      const ikA = await C.impDHPub(x3dh.identityKey)
      const ekA = await C.impDHPub(x3dh.ephemeralKey)
      const opkEntry = this.opks[x3dh.opkId]
      if (!opkEntry)
        throw new Error(`Missing or already burned OPK (${x3dh.opkId})`)

      const dhs = cat(
        await C.dh(this.spk.privateKey, ikA),
        await C.dh(this.ik.privateKey, ekA),
        await C.dh(this.spk.privateKey, ekA),
        await C.dh(opkEntry.privateKey, ekA)
      )

      delete this.opks[x3dh.opkId]
      this.log(`X3DH: Verified & burned local ${x3dh.opkId} for ${sender}.`, 45)

      const { rk: sk } = await C.kdfRK(new ArrayBuffer(32), dhs)
      const dhr = await C.impDHPub(rPub)
      const { rk, ck: CKr } = await C.kdfRK(
        sk,
        await C.dh(this.spk.privateKey, dhr)
      )

      const prevSent = this.sess[sender]?.totalSent || 0
      const prevRecv = this.sess[sender]?.totalRecv || 0

      this.sess[sender] = {
        DHs: this.spk,
        DHr: dhr,
        RK: rk,
        CKs: null,
        CKr,
        Ns: 0,
        Nr: 0,
        totalSent: prevSent,
        totalRecv: prevRecv,
        peerIkPub: x3dh.identityKey
      }

      if (Object.keys(this.opks).length < 10) {
        this.replenishOPKs(25).catch((e) => { this.log(e.message) })
      }
    }

    async getSafetyNumber (peer) {
      const peerIk =
        (this.sess[peer] && this.sess[peer].peerIkPub) || this.trustedKeys[peer]

      if (!peerIk) {
        return {
          ready: false,
          reason:
            'Send or receive a message with @' +
            peer +
            ' first to exchange Identity Keys.'
        }
      }

      const pair = [this.ikPubB64, peerIk].sort()
      const combined = new TextEncoder().encode(pair[0] + '|' + pair[1])
      const hashBuf = await crypto.subtle.digest('SHA-256', combined)
      const bytes = new Uint8Array(hashBuf)

      const blocks = []
      for (let i = 0; i < 30; i += 2) {
        const num = ((bytes[i] << 8) | bytes[i + 1]) % 100000
        blocks.push(String(num).padStart(5, '0'))
      }

      return {
        ready: true,
        peer,
        formatted:
          blocks.slice(0, 3).join(' ') +
          '\n' +
          blocks.slice(3, 6).join(' ') +
          '\n' +
          blocks.slice(6, 9).join(' ') +
          '\n' +
          blocks.slice(9, 12).join(' '),
        myIkFp: this.ikPubB64.slice(0, 16) + '…',
        peerIkFp: peerIk.slice(0, 16) + '…'
      }
    }

    rotateGroupSenderKeys (groupId) {
      delete this.senderKeys[groupId]
    }

    async ensureAndDistributeMySenderKey (group) {
      const gid = group.id
      const recipients = (group.members || []).filter(m => m && m !== this.u)
      if (!recipients.length) throw new Error('Group has no other members')

      this.senderKeys[gid] = this.senderKeys[gid] || {}
      let mySk = this.senderKeys[gid][this.u]

      if (!mySk) {
        const signKp = await C.genSign()
        mySk = {
          chainId: hex(crypto.getRandomValues(new Uint8Array(6))),
          iteration: 0,
          chainKey: b64(crypto.getRandomValues(new Uint8Array(32))),
          sigPubB64: await C.expPub(signKp.publicKey),
          sigPrivJwk: await C.expPriv(signKp.privateKey),
          distributedTo: []
        }
        this.senderKeys[gid][this.u] = mySk
      }

      const missingMembers = recipients.filter(
        m => !(mySk.distributedTo || []).includes(m)
      )

      if (missingMembers.length > 0) {
        const distPayload = {
          type: 'SENDER_KEY_DIST',
          group: {
            id: gid,
            name: group.name,
            epoch: group.epoch || 1,
            members: [...new Set([this.u, ...recipients])]
          },
          senderKey: {
            chainId: mySk.chainId,
            iteration: mySk.iteration,
            chainKey: mySk.chainKey,
            sigPubB64: mySk.sigPubB64
          }
        }

        await Promise.all(
          missingMembers.map(async member => {
            await this.send('', member, null, distPayload)
            mySk.distributedTo.push(member)
          })
        )
        this.log(`SenderKey distributed to ${missingMembers.length} member(s) for ${group.name}.`)
      }

      return mySk
    }

    sendGroup (group, text, img = null, msgId = null, silent = false) {
      const lockKey = `grp:${group.id}`
      const prev = this.sendLocks[lockKey] || Promise.resolve()
      const next = prev
        .catch(() => {})
        .then(() => this._sendGroupInternal(group, text, img, msgId, silent))
      this.sendLocks[lockKey] = next
      return next
    }

    async _sendGroupInternal (group, text, img = null, msgId = null, silent = false) {
      const recipients = (group.members || []).filter(m => m && m !== this.u)
      if (!recipients.length) throw new Error('Group has no other members')

      const mySk = await this.ensureAndDistributeMySenderKey(group)

      const { mk, ck } = await C.kdfCK(ub64(mySk.chainKey))
      mySk.chainKey = b64(ck)
      const iter = mySk.iteration++

      const ad = `${group.id}:${mySk.chainId}:${iter}`
      const encrypted = await C.enc(
        mk,
        {
          msgId: msgId || hex(crypto.getRandomValues(new Uint8Array(8))),
          from: this.u,
          text,
          img,
          ts: Date.now(),
          group: {
            id: group.id,
            name: group.name,
            epoch: group.epoch || 1,
            members: [...new Set([this.u, ...recipients])]
          }
        },
        ad
      )

      const signPriv = await C.impSignPriv(mySk.sigPrivJwk)
      const signature = await C.sign(
        signPriv,
        te.encode(`${ad}:${encrypted.iv}:${encrypted.ct}`)
      )

      const packet = {
        groupId: group.id,
        sender: this.u,
        chainId: mySk.chainId,
        iteration: iter,
        encrypted,
        signature
      }

      const res = await fetch('/api/group/send', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ recipients, packet, silent })
      })
      const data = await res.json()
      if (!res.ok) throw new Error(data.error || 'Group relay failed')

      await this.save()
      this.log(`SenderKey Msg #${iter} uploaded once -> fanned out to ${data.delivered} member(s).`)
      return {
        chainId: mySk.chainId,
        mkFp: fp(mk),
        n: iter,
        delivered: data.delivered,
        total: recipients.length
      }
    }

    async receiveGroupPacket (packet) {
      const { groupId, sender, chainId, iteration, encrypted, signature } = packet
      if (sender === this.u) return null

      const peerSk = this.senderKeys[groupId]?.[sender]
      if (!peerSk || peerSk.chainId !== chainId) {
        throw new Error(`Missing SenderKey from @${sender} for group`)
      }

      const ad = `${groupId}:${chainId}:${iteration}`
      const sigValid = await C.verify(
        await C.impSignPub(peerSk.sigPubB64),
        signature,
        te.encode(`${ad}:${encrypted.iv}:${encrypted.ct}`)
      )
      if (!sigValid) throw new Error(`Invalid group signature from @${sender}!`)

      peerSk.skipped = peerSk.skipped || {}
      let mk
      if (peerSk.skipped[iteration]) {
        mk = ub64(peerSk.skipped[iteration])
        delete peerSk.skipped[iteration]
      } else {
        if (iteration < peerSk.iteration) {
          throw new Error(`Duplicate/expired group packet #${iteration}`)
        }
        if (peerSk.iteration + 100 < iteration) {
          throw new Error('Too many skipped group messages')
        }
        let ckBuf = ub64(peerSk.chainKey)
        while (peerSk.iteration < iteration) {
          const step = await C.kdfCK(ckBuf)
          ckBuf = step.ck
          peerSk.skipped[peerSk.iteration] = b64(step.mk)
          peerSk.iteration++
        }
        const finalStep = await C.kdfCK(ckBuf)
        mk = finalStep.mk
        peerSk.chainKey = b64(finalStep.ck)
        peerSk.iteration++
      }

      const pt = await C.dec(mk, encrypted.iv, encrypted.ct, ad)
      if (pt.from !== sender) throw new Error('Group sender spoofing detected!')

      await this.save()
      this.log(`Decrypted SenderKey Msg #${iteration} from @${sender} (SK:${chainId})`)

      return {
        msgId: pt.msgId,
        from: sender,
        text: pt.text,
        img: pt.img,
        ts: pt.ts,
        group: pt.group,
        meta: `SK:${chainId} • MK:${fp(mk)} • #${iteration}`
      }
    }

    send (text, target, img = null, controlPayload = null, msgId = null, silent = false) {
      const prev = this.sendLocks[target] || Promise.resolve()
      const next = prev
        .catch(() => {})
        .then(() => this._sendInternal(text, target, img, controlPayload, msgId, silent))
      this.sendLocks[target] = next
      return next
    }

    async sendReceipt (target, msgIds, status, groupId = null) {
      if (!target || target === this.u || !msgIds?.length) return
      return this.send('', target, null, {
        type: 'RECEIPT',
        status,
        msgIds,
        groupId
      }).catch(() => {})
    }

    async _sendInternal (text, target, img = null, controlPayload = null, msgId = null, silent) {
      if (target === this.u) throw new Error('Cannot message yourself')

      if (this.sess[target]) {
        try {
          const checkRes = await fetch(`/api/bundle/${encodeURIComponent(target)}`)
          if (checkRes.ok) {
            const latest = await checkRes.json()
            if (latest.identityKey && latest.identityKey !== this.sess[target].peerIkPub) {
              this.log(`Peer @${target} rotated Identity Key. Resetting session...`)
              delete this.sess[target]
            }
          }
        } catch {}
      }

      const isNewSession = !this.sess[target]
      if (isNewSession) await this.x3dhOut(target)

      try {
        const s = this.sess[target]
        if (!s.CKs) {
          s.DHs = await C.genDH()
          const d = await C.kdfRK(s.RK, await C.dh(s.DHs.privateKey, s.DHr))
          s.RK = d.rk
          s.CKs = d.ck
          s.Ns = 0
          this.log(`Ratchet: DH Send Step -> RK:${fp(s.RK)}`, 75)
        }

        const { mk, ck } = await C.kdfCK(s.CKs)
        s.CKs = ck

        const rPub = await C.expPub(s.DHs.publicKey)
        const msgNum = s.Ns++
        const isControl = !!controlPayload
        if (!isControl) {
          s.totalSent = (s.totalSent || 0) + 1
        }

        const sealedHeader = await C.sealHeader(s.peerIkPub, {
          from: this.u,
          ratchetPub: rPub,
          n: msgNum,
          x3dh: s.x3dh || null
        })

        const bodyObj = isControl
          ? { from: this.u, control: controlPayload, ts: Date.now() }
          : {
              msgId: msgId || hex(crypto.getRandomValues(new Uint8Array(8))),
              from: this.u,
              text,
              img,
              ts: Date.now()
            }

        const encrypted = await C.enc(mk, bodyObj, rPub)

        const res = await fetch('/api/send', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            to: target,
            payload: { sealedHeader, encrypted },
            silent: isControl || silent
          })
        })
        if (!res.ok) {
          const err = await res.json()
          throw new Error(err.error || 'Relay rejected message')
        }

        await this.save()
        if (!isControl) {
          this.log(`Sealed Packet #${msgNum} queued on relay (sender hidden).`, 100)
        }
        return {
          rkFp: fp(s.RK),
          mkFp: fp(mk),
          n: msgNum,
          totalSent: s.totalSent || 0
        }
      } catch (err) {
        if (isNewSession) delete this.sess[target]
        throw err
      }
    }

    async skipMessageKeys (s, rPubB64, until) {
      if (s.Nr + 50 < until) throw new Error('Too many skipped messages')
      s.skipped = s.skipped || {}
      while (s.Nr < until) {
        const { mk, ck } = await C.kdfCK(s.CKr)
        s.CKr = ck
        s.skipped[`${rPubB64}:${s.Nr}`] = b64(mk)
        s.Nr++
      }
    }

    async receive (envelope) {
      if (envelope.type === 'GROUP_MSG' && envelope.blobId) {
        const res = await fetch(`/api/blob/${encodeURIComponent(envelope.blobId)}`)
        if (!res.ok) throw new Error('Group ciphertext blob expired or missing')
        const packet = await res.json()
        return this.receiveGroupPacket(packet)
      }

      if (envelope.type === 'SESSION_RESET' && envelope.from) {
        if (this.sess[envelope.from]) {
          delete this.sess[envelope.from]
          await this.save()
          this.log(`Session with @${envelope.from} reset after peer re-registration.`)
        }
        return { controlHandled: true }
      }

      const { sealedHeader, encrypted } = envelope
      let h
      try {
        h = await C.unsealHeader(this.ik.privateKey, sealedHeader)
      } catch {
        if (envelope.hintSender && envelope.hintSender !== this.u) {
          fetch('/api/send', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              to: envelope.hintSender,
              payload: { type: 'SESSION_RESET', from: this.u },
              silent: true
            })
          }).catch(() => {})
        }
        throw new Error('Sender used outdated Identity Key')
      }
      const sender = h.from

      try {
        if (
          h.x3dh &&
          (!this.sess[sender] ||
            this.sess[sender].peerIkPub !== h.x3dh.identityKey)
        ) {
          await this.x3dhIn(sender, h.x3dh, h.ratchetPub)
        } else if (!this.sess[sender]) {
          throw new Error('Missing X3DH handshake for unknown/reset session')
        }

        const s = this.sess[sender]
        s.x3dh = null
        s.skipped = s.skipped || {}

        const skipKeyId = `${h.ratchetPub}:${h.n}`
        let mk
        if (s.skipped[skipKeyId]) {
          mk = ub64(s.skipped[skipKeyId])
          delete s.skipped[skipKeyId]
        } else {
          const curDhr = s.DHr ? await C.expPub(s.DHr) : null
          if (curDhr !== h.ratchetPub) {
            s.DHr = await C.impDHPub(h.ratchetPub)
            const d = await C.kdfRK(s.RK, await C.dh(s.DHs.privateKey, s.DHr))
            s.RK = d.rk
            s.CKr = d.ck
            s.CKs = null
            s.Nr = 0
            this.log(`Ratchet: DH Recv Step <- RK:${fp(s.RK)}`, 70)
          }

          if (h.n > s.Nr) {
            await this.skipMessageKeys(s, h.ratchetPub, h.n)
          }

          const derived = await C.kdfCK(s.CKr)
          mk = derived.mk
          s.CKr = derived.ck
          s.Nr++
        }

        const pt = await C.dec(mk, encrypted.iv, encrypted.ct, h.ratchetPub)
        if (pt.from !== sender)
          throw new Error('Sealed sender spoofing detected!')
        if (pt.control) {
          await this.save()
          if (pt.control.type === 'SENDER_KEY_DIST') {
            const { group, senderKey } = pt.control
            this.senderKeys[group.id] = this.senderKeys[group.id] || {}
            this.senderKeys[group.id][sender] = {
              chainId: senderKey.chainId,
              iteration: senderKey.iteration,
              chainKey: senderKey.chainKey,
              sigPubB64: senderKey.sigPubB64,
              skipped: {}
            }
            await this.save()
            this.log(`Stored SenderKey (${senderKey.chainId}) from @${sender} for ${group.name}.`)
            return { controlHandled: true, groupMeta: group }
          }

          if (pt.control.type === 'RECEIPT') {
            this.hooks.onReceipt({
              from: sender,
              status: pt.control.status,
              msgIds: pt.control.msgIds,
              groupId: pt.control.groupId || null
            })
            return { controlHandled: true }
          }
        }

        s.totalRecv = (s.totalRecv || 0) + 1
        await this.save()
        this.log(
          `Unsealed & decrypted Msg #${h.n} from ${sender} (MK:${fp(mk)})`,
          100
        )

        return {
          msgId: pt.msgId,
          from: sender,
          text: pt.text,
          img: pt.img,
          ts: pt.ts,
          group: null,
          meta: `MK:${fp(mk)} | RK:${fp(s.RK)} | Msg#${h.n}`
        }
      } catch (err) {
        if (this.sess[sender]) {
          delete this.sess[sender]
          await this.save()
        }
        throw err
      }
    }

    async poll () {
      if (this.isPolling) return
      this.isPolling = true
      try {
        const res = await fetch(`/api/messages/${encodeURIComponent(this.u)}`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            auth: await this.makeAuth('POLL'),
            device: { deviceId: this.deviceId, name: this.deviceName }
          })
        })

        if (res.status === 403) {
          this.resetAccount()
          this.hooks.onRevoked()
          return
        }
        if (res.status === 404) {
          await this.syncBundleToServer()
          return
        }
        if (!res.ok) return

        const payload = await res.json()
        const envelopes = Array.isArray(payload) ? payload : (payload.messages || [])
        if (Array.isArray(payload.pendingLinks)) {
          for (const req of payload.pendingLinks) {
            this.hooks.onLinkRequest(req)
          }
        }
        const serverOpkCount = typeof payload.opkCount === 'number' ? payload.opkCount : Object.keys(this.opks).length

        if ((serverOpkCount < 10 || Object.keys(this.opks).length < 10) && !this._replenishingOpks) {
          this._replenishingOpks = true
          this.replenishOPKs(25).catch(() => {}).finally(() => {
            this._replenishingOpks = false
          })
        }

        for (const item of envelopes) {
          try {
            const msg = await this.receive(item.payload)
            if (msg && !msg.controlHandled) {
              this.hooks.onMessage(msg)
            } else if (msg?.groupMeta) {
              this.hooks.onMessage({ groupOnlyInit: true, group: msg.groupMeta })
            }
          } catch (err) {
            this.hooks.onError(`Decrypt/Unseal failed: ${err.message}`)
          }
        }
      } finally {
        this.isPolling = false
      }
    }

    resetAccount () {
      localStorage.removeItem(this.storageKey)
    }
  }

  window.SignalClient = SignalClient
})()
