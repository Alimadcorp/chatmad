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
      this.hooks = {
        onLog: hooks.onLog || (() => {}),
        onMessage: hooks.onMessage || (() => {}),
        onStateChange: hooks.onStateChange || (() => {}),
        onError: hooks.onError || (() => {})
      }
      this.sess = {}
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
        curve: 'P-256',
        ikPub: this.ikPubB64 || '',
        spkPub: this.spkPubB64 || '',
        opkCount: Object.keys(this.opks).length,
        sessions: Object.entries(this.sess).map(([peer, s]) => ({
          peer,
          rkFp: fp(s.RK),
          Ns: s.Ns,
          Nr: s.Nr,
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
      return { ts, sig }
    }

    async save () {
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
          x3dh: s.x3dh || null,
          peerIkPub: s.peerIkPub || null,
          skipped: s.skipped || {}
        }
      }

      const data = {
        opkCounter: this.opkCounter,
        trustedKeys: this.trustedKeys,
        ik: { pub: this.ikPubB64, priv: await C.expPriv(this.ik.privateKey) },
        sk: { pub: this.skPubB64, priv: await C.expPriv(this.sk.privateKey) },
        spk: {
          pub: this.spkPubB64,
          priv: await C.expPriv(this.spk.privateKey)
        },
        opks: opksSer,
        sess: sessSer
      }
      localStorage.setItem(this.storageKey, JSON.stringify(data))
      this.emitState()
    }

    async load () {
      const raw = localStorage.getItem(this.storageKey)
      if (!raw) return false
      const d = JSON.parse(raw)
      this.opkCounter = d.opkCounter || 0
      this.trustedKeys = d.trustedKeys || {}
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
      for (const [id, kp] of Object.entries(d.opks)) {
        this.opks[id] = {
          publicKey: await C.impDHPub(kp.pub),
          privateKey: await C.impDHPriv(kp.priv)
        }
      }

      this.sess = {}
      for (const [peer, s] of Object.entries(d.sess)) {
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
          x3dh: s.x3dh,
          peerIkPub: s.peerIkPub,
          skipped: s.skipped || {}
        }
      }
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

      this.sess[sender] = {
        DHs: this.spk,
        DHr: dhr,
        RK: rk,
        CKs: null,
        CKr,
        Ns: 0,
        Nr: 0,
        peerIkPub: x3dh.identityKey
      }

      if (Object.keys(this.opks).length < 5) {
        this.replenishOPKs(10).catch(() => {})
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

    send (text, target, img = null, groupMeta = null) {
      const prev = this.sendLocks[target] || Promise.resolve()
      const next = prev
        .catch(() => {})
        .then(() => this._sendInternal(text, target, img, groupMeta))
      this.sendLocks[target] = next
      return next
    }

    async sendGroup (group, text, img = null) {
      const recipients = (group.members || []).filter(m => m && m !== this.u)
      if (!recipients.length) throw new Error('Group has no other members')

      const groupMeta = {
        id: group.id,
        name: group.name,
        members: [...new Set([this.u, ...recipients])]
      }

      const results = await Promise.allSettled(
        recipients.map(member => this.send(text, member, img, groupMeta))
      )

      const succeeded = results.filter(r => r.status === 'fulfilled')
      const failed = recipients.filter((_, i) => results[i].status === 'rejected')

      if (!succeeded.length) {
        const firstErr = results[0]?.reason?.message || 'All group deliveries failed'
        throw new Error(firstErr)
      }

      return {
        delivered: succeeded.length,
        total: recipients.length,
        failed
      }
    }

    async _sendInternal (text, target, img = null, groupMeta = null) {
      if (target === this.u) throw new Error('Cannot message yourself')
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

        const sealedHeader = await C.sealHeader(s.peerIkPub, {
          from: this.u,
          ratchetPub: rPub,
          n: msgNum,
          x3dh: s.x3dh || null
        })

        const encrypted = await C.enc(
          mk,
          { from: this.u, text, img, ts: Date.now(), group: groupMeta },
          rPub
        )

        this.log(`Sending Sealed Packet #${msgNum} (MK:${fp(mk)})...`, 90)
        const res = await fetch('/api/send', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            to: target,
            payload: { sealedHeader, encrypted }
          })
        })
        if (!res.ok) {
          const err = await res.json()
          throw new Error(err.error || 'Relay rejected message')
        }

        await this.save()
        this.log(
          `Sealed Packet #${msgNum} queued on relay (sender hidden).`,
          100
        )
        return { rkFp: fp(s.RK), mkFp: fp(mk), n: msgNum }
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
      const { sealedHeader, encrypted } = envelope
      let h
      try {
        h = await C.unsealHeader(this.ik.privateKey, sealedHeader)
      } catch {
        throw new Error(
          'Header unseal failed (sender used outdated Identity Key)'
        )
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

        await this.save()
        this.log(
          `Unsealed & decrypted Msg #${h.n} from ${sender} (MK:${fp(mk)})`,
          100
        )

        return {
          from: sender,
          text: pt.text,
          img: pt.img,
          ts: pt.ts,
          group: pt.group || null,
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
          body: JSON.stringify({ auth: await this.makeAuth('POLL') })
        })

        if (res.status === 404) {
          await this.syncBundleToServer()
          return
        }
        if (!res.ok) return

        const envelopes = await res.json()
        for (const item of envelopes) {
          try {
            const msg = await this.receive(item.payload)
            this.hooks.onMessage(msg)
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
