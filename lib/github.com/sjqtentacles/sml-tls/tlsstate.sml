(* tlsstate.sml

   The TLS 1.3 handshake state machine (TlsClient / TlsServer) and the
   bundled `Tls` structure. Split out of tls.sml at the J1 join so it can
   load AFTER the parallel-track modules it integrates: TlsRecordProtect
   (A1, record AEAD), TlsCertVerify (A2, chain validation), TlsExtensions
   (A3, extension codecs), and P256 (A4, ECDHE/ECDSA). Those modules in
   turn depend on the early TLS structures (TlsRecord / TlsAlert /
   TlsHandshake / TlsKeySchedule) which remain in tls.sml. *)

(* Pieces shared by the client and the server: cipher-suite parameters,
   record encryption, and reassembly of records and handshake messages from
   arbitrarily split input. *)
structure TlsCommon =
struct
  (* Local fatal-alert signal, caught at each entry point and mapped to a
     terminal error state + an Alert record. *)
  exception Fatal of TlsAlert.alertDescription

  (* The key schedule is SHA-256 only, so TLS_AES_256_GCM_SHA384 cannot be
     negotiated: with it the transcript hash, HKDF and Finished would all
     have to use SHA-384. *)
  fun suiteSupported cs =
    cs = TlsHandshake.suiteTlsAes128GcmSha256 orelse
    cs = TlsHandshake.suiteTlsChaCha20Poly1305

  fun suiteAlg cs =
    if cs = TlsHandshake.suiteTlsChaCha20Poly1305 then Aead.ChaCha20Poly1305
    else if cs = TlsHandshake.suiteTlsAes256GcmSha384 then Aead.AesGcm256
    else Aead.AesGcm128

  fun suiteKeyIvLen cs =
    let val alg = suiteAlg cs in (Aead.keyLen alg, Aead.nonceLen alg) end

  fun mkProtect (cs, (key, iv)) =
    TlsRecordProtect.initWithAlg {key = key, iv = iv, alg = suiteAlg cs}

  (* The (key, iv) pair for a traffic secret under suite `cs`. *)
  fun trafficKeyIv (cs, secret) =
    let val (keyLen, ivLen) = suiteKeyIvLen cs in
      (Secret.fromString (TlsKeySchedule.trafficKey {secret = secret, keyLength = keyLen}),
       Secret.fromString (TlsKeySchedule.trafficIv {secret = secret, ivLength = ivLen}))
    end

  (* The next application-traffic secret after a KeyUpdate (RFC 8446 §7.2):
     application_traffic_secret_N+1 =
       HKDF-Expand-Label(application_traffic_secret_N, "traffic upd", "", Hash.length) *)
  fun nextAppSecret secret =
    TlsKeySchedule.hkdfExpandLabel
      {secret = secret, label = "traffic upd", context = "",
       length = TlsKeySchedule.hashLen}

  (* X25519 with the checks RFC 8446 §7.4.2 asks for: NONE when the peer's
     share is not 32 bytes, or when the result is all zero (a low-order
     peer share). *)
  fun x25519Dh (priv, peerPub) =
    if String.size peerPub <> 32 then NONE
    else
      let val s = X25519.dh priv peerPub in
        if Hmac.constantEq s TlsKeySchedule.zeros then NONE else SOME s
      end

  fun member (x : Word16.word, xs) = List.exists (fn y => y = x) xs

  fun findExt (exts : TlsHandshake.extension list, ty) =
    case List.find (fn {extType, ...} => extType = ty) exts of
        SOME {data, ...} => SOME data
      | NONE => NONE

  (* Seal one message into a TLSCiphertext record. *)
  fun sealRecord (prot, innerType, plaintext) =
    let
      val (body, prot') = TlsRecordProtect.protect
        {state = prot, innerType = innerType, plaintext = plaintext, pad = 0}
    in
      (TlsRecord.encodeCiphertext
         {contentType = TlsRecord.ApplicationData, encryptedRecord = body}, prot')
    end

  (* Seal one handshake message. One that is too long for a record goes into
     several, with nothing between them (RFC 8446 §5.1). *)
  fun sealHandshake (prot, msg) =
    let
      val maxFragment = 16384
      fun loop (rest, prot, records) =
        let
          val n = Int.min (Substring.size rest, maxFragment)
          val (r, prot') = sealRecord (prot, TlsRecord.Handshake,
            Substring.string (Substring.slice (rest, 0, SOME n)))
          val rest' = Substring.triml n rest
          val records' = r :: records
        in
          if Substring.isEmpty rest'
          then (String.concat (List.rev records'), prot')
          else loop (rest', prot', records')
        end
    in
      loop (Substring.full msg, prot, [])
    end

  (* A fatal Alert record: encrypted under `prot` when a write key exists,
     plaintext otherwise. Also returns the advanced write state. *)
  fun alertRecord (prot, desc) =
    let val body = TlsAlert.encode {level = TlsAlert.Fatal, description = desc} in
      case prot of
          NONE => (TlsRecord.encodePlaintext
                     {contentType = TlsRecord.Alert, fragment = body}, NONE)
        | SOME p =>
            let val (r, p') = sealRecord (p, TlsRecord.Alert, body) in (r, SOME p') end
    end

  (* What a received alert means. RFC 8446 §6.2: every alert except
     close_notify and user_canceled ends the connection, whatever its level. *)
  datatype alertEffect = Ignore | Closed | Failed of Word8.word

  fun alertEffect body =
    case TlsAlert.decode body of
        NONE => raise Fatal TlsAlert.DecodeError
      | SOME {description = TlsAlert.UserCancelled, ...} => Ignore
      | SOME {description = TlsAlert.CloseNotify, ...} => Closed
      | SOME {description, ...} => Failed (TlsAlert.alertDescriptionToByte description)

  (* A KeyUpdate body: true iff the peer asks us to update as well. *)
  fun keyUpdateRequested body =
    if String.size body <> 1 then raise Fatal TlsAlert.DecodeError
    else case Char.ord (String.sub (body, 0)) of
             0 => false
           | 1 => true
           | _ => raise Fatal TlsAlert.IllegalParameter

  (* An unencrypted change_cipher_spec is dropped, but only the one-byte 0x01
     and only before the peer's Finished (RFC 8446 §5). *)
  fun checkCcs (connected, body) =
    if not connected andalso body = "\001" then ()
    else raise Fatal TlsAlert.UnexpectedMessage

  (* RFC 8446 §5.1 / §5.2 length limits, checked on the header alone so an
     oversized record is refused before it is buffered. *)
  val maxPlaintextLen = 16384
  val maxCiphertextLen = 16384 + 256

  fun byteAt (s, i) = Char.ord (String.sub (s, i))

  (* The record at offset `pos`: NONE when more bytes are needed. *)
  fun nextRecord (buf, pos) =
    let val avail = String.size buf - pos in
      if avail < 1 then NONE
      else
        let
          val (ct, limit) =
            case byteAt (buf, pos) of
                20 => (TlsRecord.ChangeCipherSpec, maxPlaintextLen)
              | 21 => (TlsRecord.Alert, maxPlaintextLen)
              | 22 => (TlsRecord.Handshake, maxPlaintextLen)
              | 23 => (TlsRecord.ApplicationData, maxCiphertextLen)
              | _ => raise Fatal TlsAlert.UnexpectedMessage
        in
          if avail < 5 then NONE
          else
            let val n = byteAt (buf, pos + 3) * 256 + byteAt (buf, pos + 4) in
              if n > limit then raise Fatal TlsAlert.RecordOverflow
              else if avail < 5 + n then NONE
              else SOME (ct, String.substring (buf, pos + 5, n), pos + 5 + n)
            end
        end
    end

  (* Handshake bytes received but not yet consumed. Fragments are kept in
     reverse and joined once, when the `need` bytes of the next message (or
     of its header) are there. *)
  type hsBuf = {frags : string list, size : int, need : int}
  val hsEmpty : hsBuf = {frags = [], size = 0, need = 4}
  fun hsIsEmpty (b : hsBuf) = #size b = 0
  fun hsPut ({frags, size, need} : hsBuf, s) : hsBuf =
    {frags = s :: frags, size = size + String.size s, need = need}

  (* Largest handshake message accepted (a long certificate chain fits). *)
  val maxHandshakeMessage = 65536

  fun hsTake (b : hsBuf) =
    if #size b < #need b then (NONE, b)
    else
      let
        val s = String.concat (List.rev (#frags b))
        val n = byteAt (s, 1) * 65536 + byteAt (s, 2) * 256 + byteAt (s, 3)
      in
        if n > maxHandshakeMessage then raise Fatal TlsAlert.DecodeError
        else if String.size s < 4 + n then
          (NONE, {frags = [s], size = String.size s, need = 4 + n})
        else
          case TlsHandshake.decodeMessage s of
              NONE => raise Fatal TlsAlert.UnexpectedMessage  (* unknown type *)
            | SOME ({msgType, body}, rest) =>
                (SOME {msgType = msgType, body = body,
                       raw = String.substring (s, 0, 4 + n)},
                 {frags = [rest], size = String.size rest, need = 4})
      end
end

structure TlsClient :> TLS_CLIENT =
struct
  exception Tls of string

  type extension = {extType : Word16.word, data : string}

  type clientConfig = {
    x25519PrivateKey  : string,
    p256PrivateKey    : string option,
    clientRandom      : string,
    legacySessionId   : string,
    cipherSuites      : Word16.word list,
    extensions        : extension list,
    serverName        : string,
    trustStore        : string list,
    now               : int,
    sigAlgs           : Word16.word list
  }

  (* The opaque state carries everything the client learns during the
     handshake: config (trust store / hostname / clock for cert
     validation), private key, transcript-so-far, negotiated parameters,
     derived secrets, traffic keys, and the per-direction record-protection
     states (which own the AEAD sequence counters). *)
  type core = {
    config            : clientConfig,
    x25519PrivateKey  : Secret.secret,
    clientHello       : TlsHandshake.clientHello,
    transcript        : string,
    cipherSuite       : Word16.word option,
    dhe               : Secret.secret,
    negotiatedGroup   : Word16.word option,
    serverHello       : TlsHandshake.serverHello option,
    clientHsSecret    : Secret.secret option,
    serverHsSecret    : Secret.secret option,
    clientApSecret    : Secret.secret option,
    serverApSecret    : Secret.secret option,
    serverHandshakeKey : (Secret.secret * Secret.secret) option,
    clientHandshakeKey : (Secret.secret * Secret.secret) option,
    serverAppKey : (Secret.secret * Secret.secret) option,
    clientAppKey : (Secret.secret * Secret.secret) option,
    serverHsProtect   : TlsRecordProtect.state option,  (* read: server HS *)
    serverApProtect   : TlsRecordProtect.state option,  (* read: server app *)
    clientApProtect   : TlsRecordProtect.state option,  (* write: client app *)
    certVerified      : bool,
    errorAlert        : Word8.word option,
    connected         : bool
  }

  open TlsCommon

  (* The server message expected next (RFC 8446 Appendix A.1). Anything else
     is answered with unexpected_message, so a server cannot skip
     Certificate or CertificateVerify. *)
  datatype phase =
      WaitServerHello of {shareGroup : Word16.word,       (* group of our key_share *)
                          hrrSuite : Word16.word option}  (* suite the HRR selected *)
    | WaitEncryptedExtensions
      (* `certRequest`: the context of a CertificateRequest, if one came. *)
    | WaitCertificate of {certRequest : string option}
    | WaitCertificateVerify of {certRequest : string option, leaf : string}
    | WaitFinished of {certRequest : string option}
    | Connected

  (* `core` is what the handshake has established; the rest is how far the
     input has been read. *)
  type clientState = {
    core        : core,
    verifyChain : bool,
    phase       : phase,
    inBuf       : string,   (* an incomplete record *)
    hsBuf       : hsBuf     (* an incomplete handshake message *)
  }

  fun withCore ({core = _, verifyChain, phase, inBuf, hsBuf} : clientState, core)
      : clientState =
    {core = core, verifyChain = verifyChain, phase = phase, inBuf = inBuf,
     hsBuf = hsBuf}
  fun withPhase ({core, verifyChain, phase = _, inBuf, hsBuf} : clientState, phase)
      : clientState =
    {core = core, verifyChain = verifyChain, phase = phase, inBuf = inBuf,
     hsBuf = hsBuf}
  fun withInBuf ({core, verifyChain, phase, inBuf = _, hsBuf} : clientState, inBuf)
      : clientState =
    {core = core, verifyChain = verifyChain, phase = phase, inBuf = inBuf,
     hsBuf = hsBuf}
  fun withHsBuf ({core, verifyChain, phase, inBuf, hsBuf = _} : clientState, hsBuf)
      : clientState =
    {core = core, verifyChain = verifyChain, phase = phase, inBuf = inBuf,
     hsBuf = hsBuf}

  (* The signature schemes this client can check: rsa_pss_rsae_sha256 for
     CertificateVerify and certificates, rsa_pkcs1_sha256 / rsa_pkcs1_sha512
     for certificates only (RFC 8446 §4.2.3). Advertising any other scheme
     would invite a signature we must then refuse. *)
  val verifiableSigAlgs : Word16.word list =
    [TlsHandshake.sigRsaPssRsaSha256, 0wx0401, 0wx0601]

  fun offeredSigAlgs (cfg : clientConfig) =
    case #sigAlgs cfg of
        [] => verifiableSigAlgs
      | xs => List.filter (fn x => member (x, verifiableSigAlgs)) xs

  fun offeredSuites (cfg : clientConfig) =
    List.filter (fn cs => cs <> TlsHandshake.suiteTlsAes256GcmSha384)
                (#cipherSuites cfg)

  (* Build the key_share extension for X25519: the client's public key. *)
  fun keyShareExtension (privKey : string) : TlsHandshake.extension =
    let
      val pubKey = X25519.base privKey
      (* key_share ClientHello entry: 2-byte named group, 2-byte key length,
         key bytes. *)
      val entry = TlsHandshake.word16ToBytes TlsHandshake.groupX25519
        ^ TlsHandshake.word16ToBytes (Word16.fromInt (String.size pubKey))
        ^ pubKey
      (* The extension data is a 2-byte length-prefixed list of entries. *)
      val data = TlsHandshake.word16ToBytes (Word16.fromInt (String.size entry)) ^ entry
    in
      {extType = TlsHandshake.extKeyShare, data = data}
    end

  (* Build the supported_versions extension for a ClientHello: a 1-byte
     length prefix then a list of 2-byte versions, here just 0x0304 (TLS 1.3). *)
  fun supportedVersionsExtension () : TlsHandshake.extension =
    let
      val tls13 = 0wx0304
      val data = String.str (Char.chr 2) ^ TlsHandshake.word16ToBytes tls13
    in
      {extType = TlsHandshake.extSupportedVersions, data = data}
    end

  (* Build a supported_groups extension: 2-byte length, then list of 2-byte
     named groups. *)
  fun supportedGroupsExtension () : TlsHandshake.extension =
    let
      val groups = [TlsHandshake.groupX25519]
      val body = String.concat (List.map TlsHandshake.word16ToBytes groups)
      val data = TlsHandshake.word16ToBytes (Word16.fromInt (String.size body)) ^ body
    in
      {extType = TlsHandshake.extSupportedGroups, data = data}
    end

  (* Build a signature_algorithms extension: 2-byte length, then list of
     2-byte scheme codes. *)
  fun signatureAlgorithmsExtension (cfg : clientConfig) : TlsHandshake.extension =
    let
      val body = String.concat
        (List.map TlsHandshake.word16ToBytes (offeredSigAlgs cfg))
      val data = TlsHandshake.word16ToBytes (Word16.fromInt (String.size body)) ^ body
    in
      {extType = TlsHandshake.extSignatureAlgorithms, data = data}
    end

  (* Build the ClientHello key_share extension. We offer a single X25519
     key_share by default (the preferred group); when a P-256 key is also
     configured we still advertise secp256r1 in supported_groups but do NOT
     send a P-256 share up front. This is spec-legal (RFC 8446 §4.2.8: a
     client need not send a share for every advertised group) and lets the
     server force a P-256 retry via HelloRetryRequest. *)
  fun keyShareEntriesFor (group, cfg : clientConfig) : TlsExtensions.keyShareEntry =
    if group = TlsHandshake.groupX25519 then
      {group = TlsHandshake.groupX25519,
       keyExchange = X25519.base (#x25519PrivateKey cfg)}
    else (* secp256r1 *)
      (case #p256PrivateKey cfg of
           SOME pk => {group = TlsHandshake.groupSecp256r1,
                       keyExchange = P256.generatePublic pk}
         | NONE => raise Tls "keyShareEntriesFor: no P-256 key")

  fun keyShareExtensionMulti (cfg : clientConfig) : TlsHandshake.extension =
    {extType = TlsHandshake.extKeyShare,
     data = TlsExtensions.encodeKeyShareCH
              [keyShareEntriesFor (TlsHandshake.groupX25519, cfg)]}

  fun supportedGroupsExtensionMulti (cfg : clientConfig) : TlsHandshake.extension =
    let
      val groups =
        case #p256PrivateKey cfg of
            SOME _ => [TlsHandshake.groupX25519, TlsHandshake.groupSecp256r1]
          | NONE => [TlsHandshake.groupX25519]
    in
      {extType = TlsHandshake.extSupportedGroups,
       data = TlsExtensions.encodeSupportedGroups groups}
    end

  (* Build a ClientHello offering a single `keyShareGroup` key_share, while
     still advertising every supported group. `cookieOpt` is SOME when this
     is ClientHello2 in response to a HelloRetryRequest (the cookie is
     echoed verbatim, §4.2.2). *)
  fun buildClientHello (cfg : clientConfig, keyShareGroup, cookieOpt)
      : TlsHandshake.clientHello =
    let
      val keyShare =
        {extType = TlsHandshake.extKeyShare,
         data = TlsExtensions.encodeKeyShareCH
                  [keyShareEntriesFor (keyShareGroup, cfg)]}
      val supVer = supportedVersionsExtension ()
      val supGrp = supportedGroupsExtensionMulti cfg
      val sigAlg = signatureAlgorithmsExtension cfg
      val sni =
        if #serverName cfg = "" then []
        else [{extType = TlsHandshake.extServerName,
               data = TlsExtensions.encodeServerName (#serverName cfg)}
              : TlsHandshake.extension]
      val cookie =
        case cookieOpt of
            SOME c => [{extType = TlsHandshake.extCookie,
                        data = TlsExtensions.encodeCookie c}
                       : TlsHandshake.extension]
          | NONE => []
      val allExts =
        List.concat [#extensions cfg, [keyShare, supVer, supGrp, sigAlg],
                     sni, cookie]
    in
      {
        legacyVersion = 0wx0303,
        random = #clientRandom cfg,
        legacySessionId = #legacySessionId cfg,
        cipherSuites = offeredSuites cfg,
        legacyCompression = [0w0],
        extensions = allExts
      }
    end

  fun startWith (verify, cfg : clientConfig) : clientState * string =
    let
      val () =
        if List.exists suiteSupported (offeredSuites cfg) then ()
        else raise Tls "startHandshake: no supported cipher suite"
      val () =
        if member (TlsHandshake.sigRsaPssRsaSha256, offeredSigAlgs cfg) then ()
        else raise Tls "startHandshake: sigAlgs has no scheme usable for CertificateVerify"
      val ch = buildClientHello (cfg, TlsHandshake.groupX25519, NONE)
      val body = TlsHandshake.encodeClientHello ch
      val msg = TlsHandshake.encodeMessage
        {msgType = TlsHandshake.ClientHello, body = body}
      val record = TlsRecord.encodePlaintext
        {contentType = TlsRecord.Handshake, fragment = msg}
      val st = {
        config = cfg,
        x25519PrivateKey = Secret.fromString (#x25519PrivateKey cfg),
        clientHello = ch,
        transcript = msg,
        cipherSuite = NONE,
        dhe = Secret.empty,
        negotiatedGroup = NONE,
        serverHello = NONE,
        clientHsSecret = NONE,
        serverHsSecret = NONE,
        clientApSecret = NONE,
        serverApSecret = NONE,
        serverHandshakeKey = NONE,
        clientHandshakeKey = NONE,
        serverAppKey = NONE,
        clientAppKey = NONE,
        serverHsProtect = NONE,
        serverApProtect = NONE,
        clientApProtect = NONE,
        certVerified = false,
        errorAlert = NONE,
        connected = false
      } : core
    in
      ({core = st, verifyChain = verify,
        phase = WaitServerHello {shareGroup = TlsHandshake.groupX25519,
                                 hrrSuite = NONE},
        inBuf = "", hsBuf = hsEmpty}, record)
    end

  fun startHandshake cfg = startWith (true, cfg)
  fun startHandshakeInsecure cfg = startWith (false, cfg)

  (* An extension in a server message must answer one the client offered
     (unsupported_extension otherwise) and must be allowed in that message
     (illegal_parameter otherwise), RFC 8446 §4.2. *)
  fun checkExtensions (st : core, exts : TlsHandshake.extension list, ok) =
    List.app
      (fn {extType, ...} =>
         if ok extType then ()
         else if List.exists (fn {extType = t, ...} => t = extType)
                             (#extensions (#clientHello st))
         then raise Fatal TlsAlert.IllegalParameter
         else raise Fatal TlsAlert.UnsupportedExtension)
      exts

  (* The checks a ServerHello and a HelloRetryRequest share (§4.1.3/§4.1.4):
     legacy_version 0x0303, no compression, our legacy_session_id echoed, and
     a cipher suite we offered and support. *)
  fun checkHello (st : core, sh : TlsHandshake.serverHello) =
    if #legacyVersion sh = 0wx0303
       andalso #legacyCompression sh = 0w0
       andalso #legacySessionId sh = #legacySessionId (#clientHello st)
       andalso member (#cipherSuite sh, #cipherSuites (#clientHello st))
       andalso suiteSupported (#cipherSuite sh)
    then () else raise Fatal TlsAlert.IllegalParameter

  (* selected_version must be present and TLS 1.3 (§4.2.1). *)
  fun checkSelectedVersion (sh : TlsHandshake.serverHello) =
    case findExt (#extensions sh, TlsHandshake.extSupportedVersions) of
        SOME data =>
          (case TlsExtensions.decodeSelectedVersionSH data of
               SOME v => if v = 0wx0304 then ()
                         else raise Fatal TlsAlert.ProtocolVersion
             | NONE => raise Fatal TlsAlert.DecodeError)
      | NONE => raise Fatal TlsAlert.MissingExtension

  (* Extract the server's selected key_share (group + key) via A3's codec. *)
  fun serverKeyShareEntry (sh : TlsHandshake.serverHello) =
    case findExt (#extensions sh, TlsHandshake.extKeyShare) of
        NONE => NONE
      | SOME data => TlsExtensions.decodeKeyShareSH data

  (* Compute the ECDHE shared secret for the negotiated group. NONE on a
     malformed or low-order peer share. *)
  fun computeDhe (st : core, group, peerPub) =
    if group = TlsHandshake.groupX25519 then
      x25519Dh (Secret.toBytes (#x25519PrivateKey st), peerPub)
    else if group = TlsHandshake.groupSecp256r1 then
      (case #p256PrivateKey (#config st) of
           SOME pk => P256.ecdh {privateKey = pk, peerPublic = peerPub}
         | NONE => NONE)
    else NONE

  (* After receiving ServerHello: enforce negotiated parameters (version,
     cipher suite, group), check the downgrade sentinel, compute the ECDHE
     shared secret, and derive the handshake-traffic keys.  `shMsg` is the
     wire message, `shareGroup` the group of the key_share we sent, and
     `hrrSuite` the suite of a preceding HelloRetryRequest.  Protocol
     violations raise `Fatal alert`. *)
  fun processServerHello (st : core, sh : TlsHandshake.serverHello, shMsg,
                          shareGroup, hrrSuite) : core =
          let
            val () = checkHello (st, sh)
            val cs = #cipherSuite sh
            (* §4.1.4: the suite must be the one the HelloRetryRequest chose. *)
            val () =
              if hrrSuite = NONE orelse hrrSuite = SOME cs then ()
              else raise Fatal TlsAlert.IllegalParameter
            (* Downgrade-protection sentinel (§4.1.3): last 8 bytes of the
               ServerHello.random must not be the TLS 1.2 / 1.1 sentinels. *)
            val rnd = #random sh
            val () =
              if String.size rnd >= 8 then
                let val tail = String.substring (rnd, String.size rnd - 8, 8) in
                  if tail = TlsExtensions.downgradeSentinelTls12 orelse
                     tail = TlsExtensions.downgradeSentinelTls11
                  then raise Fatal TlsAlert.IllegalParameter else ()
                end
              else ()
            (* Enforce: selected_version (supported_versions SH) must be
               TLS 1.3 (0x0304). *)
            val () = checkSelectedVersion sh
            val () = checkExtensions (st, #extensions sh, fn t =>
              member (t, [TlsHandshake.extSupportedVersions, TlsHandshake.extKeyShare]))
            (* key_share: parse the server's selected group + peer key, and
               enforce that the group is the one we sent a share for. *)
            val (group, peerPub) =
              case serverKeyShareEntry sh of
                  NONE => raise Fatal TlsAlert.MissingExtension
                | SOME {group, keyExchange} =>
                    if group = shareGroup then (group, keyExchange)
                    else raise Fatal TlsAlert.IllegalParameter
            val dhe =
              case computeDhe (st, group, peerPub) of
                  SOME d => d
                | NONE => raise Fatal TlsAlert.IllegalParameter
            val transcript = #transcript st ^ shMsg
            val sched = TlsKeySchedule.schedule {
              dhe = dhe,
              handshakeTranscript = transcript,
              applicationTranscript = ""
            }
            (* Materialize each derived secret/key/iv into ONE mutable,
               reference-shared Secret. The same Secret object is stored in
               the state field AND handed to the record-protection state, so a
               single in-place wipe at teardown erases both views. *)
            val cHsSec = Secret.fromString (#clientHandshakeSecret sched)
            val sHsSec = Secret.fromString (#serverHandshakeSecret sched)
            val sHsKiv = trafficKeyIv (cs, #serverHandshakeSecret sched)
            val cHsKiv = trafficKeyIv (cs, #clientHandshakeSecret sched)
          in
            { config = #config st,
              x25519PrivateKey = #x25519PrivateKey st,
              clientHello = #clientHello st,
              transcript = transcript,
              cipherSuite = SOME cs,
              dhe = Secret.fromString dhe,
              negotiatedGroup = SOME group,
              serverHello = SOME sh,
              clientHsSecret = SOME cHsSec,
              serverHsSecret = SOME sHsSec,
              clientApSecret = NONE,
              serverApSecret = NONE,
              serverHandshakeKey = SOME sHsKiv,
              clientHandshakeKey = SOME cHsKiv,
              serverAppKey = NONE,
              clientAppKey = NONE,
              serverHsProtect = SOME (mkProtect (cs, sHsKiv)),
              serverApProtect = NONE,
              clientApProtect = NONE,
              certVerified = false,
              errorAlert = NONE,
              connected = false }
          end

  (* Process an incoming HelloRetryRequest (RFC 8446 §4.1.4): validate the
     server's `selected_group`, apply the synthetic-message transcript
     substitution (§4.4.1: ClientHello1 is replaced by
       message_hash || 00 00 Hash.length || Hash(ClientHello1)),
     then resend ClientHello2 with the requested key_share and the echoed
     cookie. Returns the new state, the requested group and the CH2 record
     to send. *)
  fun processHelloRetryRequest (st : core, sh : TlsHandshake.serverHello, hrrMsg)
      : core * Word16.word * string list =
          let
            (* A second HelloRetryRequest is illegal (§4.1.4). After the
               first HRR the transcript begins with the synthetic
               message_hash message (handshake type 254). *)
            val () =
              if String.size (#transcript st) > 0 andalso
                 String.sub (#transcript st, 0) = Char.chr 254
              then raise Fatal TlsAlert.UnexpectedMessage else ()
            val () = checkHello (st, sh)
            (* selected_version must be TLS 1.3. *)
            val () = checkSelectedVersion sh
            (* cookie is the one extension a server may send unasked (§4.2). *)
            val () = checkExtensions (st, #extensions sh, fn t =>
              member (t, [TlsHandshake.extSupportedVersions, TlsHandshake.extKeyShare,
                          TlsHandshake.extCookie]))
            (* The HRR key_share carries only the server's selected_group. *)
            val group =
              case findExt (#extensions sh, TlsHandshake.extKeyShare) of
                  NONE => raise Fatal TlsAlert.MissingExtension
                | SOME data =>
                    (case TlsExtensions.decodeKeyShareHRR data of
                         SOME g => g
                       | NONE => raise Fatal TlsAlert.DecodeError)
            (* The selected group must be one the client advertised but did
               NOT already send a key_share for. The client only ever sends
               an X25519 share up front, so a HRR selecting X25519 (which we
               already offered) is illegal (§4.1.4). A secp256r1 retry is
               valid only when a P-256 key is configured. *)
            val () =
              if group = TlsHandshake.groupSecp256r1 andalso
                 Option.isSome (#p256PrivateKey (#config st))
              then ()
              else raise Fatal TlsAlert.IllegalParameter
            (* Echo the cookie verbatim if the server sent one. *)
            val cookieOpt =
              case findExt (#extensions sh, TlsHandshake.extCookie) of
                  NONE => NONE
                | SOME data =>
                    (case TlsExtensions.decodeCookie data of
                         SOME c => SOME c
                       | NONE => raise Fatal TlsAlert.DecodeError)
            (* Synthetic-message transcript substitution (§4.4.1). *)
            val ch1Msg = #transcript st
            val synthetic = TlsHandshake.encodeMessage
              {msgType = TlsHandshake.MessageHash,
               body = Sha256.digest ch1Msg}
            val ch2 = buildClientHello (#config st, group, cookieOpt)
            val ch2Body = TlsHandshake.encodeClientHello ch2
            val ch2Msg = TlsHandshake.encodeMessage
              {msgType = TlsHandshake.ClientHello, body = ch2Body}
            val newTranscript = synthetic ^ hrrMsg ^ ch2Msg
            val record = TlsRecord.encodePlaintext
              {contentType = TlsRecord.Handshake, fragment = ch2Msg}
            val st' = {
              config = #config st,
              x25519PrivateKey = #x25519PrivateKey st,
              clientHello = ch2,
              transcript = newTranscript,
              cipherSuite = NONE,
              dhe = Secret.empty,
              negotiatedGroup = SOME group,
              serverHello = NONE,
              clientHsSecret = NONE,
              serverHsSecret = NONE,
              clientApSecret = NONE,
              serverApSecret = NONE,
              serverHandshakeKey = NONE,
              clientHandshakeKey = NONE,
              serverAppKey = NONE,
              clientAppKey = NONE,
              serverHsProtect = NONE,
              serverApProtect = NONE,
              clientApProtect = NONE,
              certVerified = false,
              errorAlert = NONE,
              connected = false
            } : core
          in
            (st', group, [record])
          end

  (* Transition the client into a terminal error state carrying `code`. *)
  fun setError (st : core, code) : core =
    { config = #config st, x25519PrivateKey = #x25519PrivateKey st,
      clientHello = #clientHello st, transcript = #transcript st,
      cipherSuite = #cipherSuite st, dhe = #dhe st,
      negotiatedGroup = #negotiatedGroup st, serverHello = #serverHello st,
      clientHsSecret = #clientHsSecret st, serverHsSecret = #serverHsSecret st,
      clientApSecret = #clientApSecret st, serverApSecret = #serverApSecret st,
      serverHandshakeKey = #serverHandshakeKey st,
      clientHandshakeKey = #clientHandshakeKey st,
      serverAppKey = #serverAppKey st, clientAppKey = #clientAppKey st,
      serverHsProtect = #serverHsProtect st, serverApProtect = #serverApProtect st,
      clientApProtect = #clientApProtect st, certVerified = #certVerified st,
      errorAlert = SOME code, connected = #connected st }

  (* Update the record-protection states. *)
  fun withProtect (st : core, {serverHs, serverAp, clientAp}) : core =
    { config = #config st, x25519PrivateKey = #x25519PrivateKey st,
      clientHello = #clientHello st, transcript = #transcript st,
      cipherSuite = #cipherSuite st, dhe = #dhe st,
      negotiatedGroup = #negotiatedGroup st, serverHello = #serverHello st,
      clientHsSecret = #clientHsSecret st, serverHsSecret = #serverHsSecret st,
      clientApSecret = #clientApSecret st, serverApSecret = #serverApSecret st,
      serverHandshakeKey = #serverHandshakeKey st,
      clientHandshakeKey = #clientHandshakeKey st,
      serverAppKey = #serverAppKey st, clientAppKey = #clientAppKey st,
      serverHsProtect = serverHs, serverApProtect = serverAp,
      clientApProtect = clientAp, certVerified = #certVerified st,
      errorAlert = #errorAlert st, connected = #connected st }

  fun withClientApProtect (st : core, prot) =
    withProtect (st, {serverHs = #serverHsProtect st,
                      serverAp = #serverApProtect st, clientAp = prot})

  (* Record a handshake message in the transcript. *)
  fun withTranscript (st : core, transcript, certVerified) : core =
    { config = #config st, x25519PrivateKey = #x25519PrivateKey st,
      clientHello = #clientHello st, transcript = transcript,
      cipherSuite = #cipherSuite st, dhe = #dhe st,
      negotiatedGroup = #negotiatedGroup st, serverHello = #serverHello st,
      clientHsSecret = #clientHsSecret st, serverHsSecret = #serverHsSecret st,
      clientApSecret = #clientApSecret st, serverApSecret = #serverApSecret st,
      serverHandshakeKey = #serverHandshakeKey st,
      clientHandshakeKey = #clientHandshakeKey st,
      serverAppKey = #serverAppKey st, clientAppKey = #clientAppKey st,
      serverHsProtect = #serverHsProtect st, serverApProtect = #serverApProtect st,
      clientApProtect = #clientApProtect st, certVerified = certVerified,
      errorAlert = #errorAlert st, connected = #connected st }

  (* End the connection with a fatal alert, sent under the current write key:
     none before the ServerHello, then the client handshake key (unused until
     our Finished, so its sequence number is 0), then the application key. *)
  fun fail (st : clientState, desc) : clientState * string =
    let
      val c = #core st
      val prot =
        if #connected c then #clientApProtect c
        else case (#cipherSuite c, #clientHandshakeKey c) of
                 (SOME cs, SOME kiv) => SOME (mkProtect (cs, kiv))
               | _ => NONE
      val (record, prot') = alertRecord (prot, desc)
      val c' = if #connected c then withClientApProtect (c, prot') else c
    in
      (withCore (st, setError (c', TlsAlert.alertDescriptionToByte desc)), record)
    end

  (* Verify the server certificate chain at the Certificate step. *)
  fun verifyServerCert (st : core, chain) =
    let
      val cfg = #config st
      val result =
        TlsCertVerify.verifyChain
          {chain = chain, trust = #trustStore cfg,
           hostname = #serverName cfg, now = #now cfg,
           sigAlgs = offeredSigAlgs cfg}
        handle _ => TlsCertVerify.Invalid TlsAlert.BadCertificate
    in
      case result of
          TlsCertVerify.Valid => ()
        | TlsCertVerify.Invalid desc => raise Fatal desc
    end

  (* Check the CertificateVerify signature over the transcript through
     Certificate, with the leaf certificate's RSA key. *)
  fun checkCertVerify (st : core, leaf, body) =
    case TlsHandshake.decodeCertificateVerify body of
        NONE => raise Fatal TlsAlert.DecodeError
      | SOME {sigAlg, sigBytes} =>
          let
            (* The scheme must be one we offered; the PKCS#1 v1.5 schemes are
               offered for certificates only (§4.2.3). *)
            val () =
              if sigAlg = TlsHandshake.sigRsaPssRsaSha256 then ()
              else raise Fatal TlsAlert.IllegalParameter
            val pub =
              case (X509.rsaPublicKey (X509.parse leaf) handle _ => NONE) of
                  SOME p => p
                | NONE => raise Fatal TlsAlert.BadCertificate
          in
            if TlsKeySchedule.verifyServerCertVerify
                 {pub = pub, sigAlg = sigAlg, transcript = #transcript st,
                  sgn = sigBytes}
            then () else raise Fatal TlsAlert.DecryptError
          end

  (* The context of a CertificateRequest (§4.3.2): 1-byte context (empty
     during the handshake), then extensions with signature_algorithms. *)
  fun checkCertificateRequest body =
    if body = "" then raise Fatal TlsAlert.DecodeError
    else if byteAt (body, 0) <> 0 then raise Fatal TlsAlert.IllegalParameter
    else case TlsHandshake.decodeExtensions (String.extract (body, 1, NONE)) of
             NONE => raise Fatal TlsAlert.DecodeError
           | SOME exts =>
               if Option.isSome (findExt (exts, TlsHandshake.extSignatureAlgorithms))
               then "" else raise Fatal TlsAlert.MissingExtension

  (* The server Finished: verify its MAC, derive the application-traffic
     keys, and build our own last flight (an empty Certificate first if the
     server asked for one, §4.4.2) under the client handshake key. *)
  fun processFinished (st : core, certRequest, body, raw) : core * string =
    let
      val cs = Option.valOf (#cipherSuite st)
      val serverHsSecret = Secret.toBytes (Option.valOf (#serverHsSecret st))
      val clientHsSecret = Secret.toBytes (Option.valOf (#clientHsSecret st))
      val expected = TlsKeySchedule.finishedVerifyData
        {finishedKey = TlsKeySchedule.finishedKey {secret = serverHsSecret},
         transcript = #transcript st}
      val () = if Hmac.constantEq expected body then ()
               else raise Fatal TlsAlert.DecryptError
      val transcript = #transcript st ^ raw
      (* Application-traffic keys from the transcript through the server
         Finished. *)
      val sched = TlsKeySchedule.schedule {
        dhe = Secret.toBytes (#dhe st),
        handshakeTranscript = "",
        applicationTranscript = transcript
      }
      val sApKiv = trafficKeyIv (cs, #serverAppSecret sched)
      val cApKiv = trafficKeyIv (cs, #clientAppSecret sched)
      val certMsg =
        case certRequest of
            NONE => ""
          | SOME ctx => TlsHandshake.encodeMessage
              {msgType = TlsHandshake.Certificate,
               body = TlsHandshake.encodeCertificate
                 {certificateRequestContext = ctx, certificateList = []}}
      val cfVerify = TlsKeySchedule.finishedVerifyData
        {finishedKey = TlsKeySchedule.finishedKey {secret = clientHsSecret},
         transcript = transcript ^ certMsg}
      val out = certMsg ^ TlsHandshake.encodeMessage
        {msgType = TlsHandshake.Finished,
         body = TlsHandshake.encodeFinished {verifyData = cfVerify}}
      val (record, _) =
        sealRecord (mkProtect (cs, Option.valOf (#clientHandshakeKey st)),
                    TlsRecord.Handshake, out)
    in
      ({ config = #config st, x25519PrivateKey = #x25519PrivateKey st,
         clientHello = #clientHello st, transcript = transcript ^ out,
         cipherSuite = #cipherSuite st, dhe = #dhe st,
         negotiatedGroup = #negotiatedGroup st, serverHello = #serverHello st,
         clientHsSecret = #clientHsSecret st, serverHsSecret = #serverHsSecret st,
         clientApSecret = SOME (Secret.fromString (#clientAppSecret sched)),
         serverApSecret = SOME (Secret.fromString (#serverAppSecret sched)),
         serverHandshakeKey = #serverHandshakeKey st,
         clientHandshakeKey = #clientHandshakeKey st,
         serverAppKey = SOME sApKiv, clientAppKey = SOME cApKiv,
         serverHsProtect = #serverHsProtect st,
         serverApProtect = SOME (mkProtect (cs, sApKiv)),
         clientApProtect = SOME (mkProtect (cs, cApKiv)),
         certVerified = #certVerified st, errorAlert = NONE,
         connected = true } : core,
       record)
    end

  (* Rekey the server-app read side after an incoming KeyUpdate. *)
  fun rekeyServerRead (st : core) : core =
    let
      val cs = Option.valOf (#cipherSuite st)
      val next = nextAppSecret (Secret.toBytes (Option.valOf (#serverApSecret st)))
      val kiv = trafficKeyIv (cs, next)
    in
      { config = #config st, x25519PrivateKey = #x25519PrivateKey st,
        clientHello = #clientHello st, transcript = #transcript st,
        cipherSuite = #cipherSuite st, dhe = #dhe st,
        negotiatedGroup = #negotiatedGroup st, serverHello = #serverHello st,
        clientHsSecret = #clientHsSecret st, serverHsSecret = #serverHsSecret st,
        clientApSecret = #clientApSecret st,
        serverApSecret = SOME (Secret.fromString next),
        serverHandshakeKey = #serverHandshakeKey st,
        clientHandshakeKey = #clientHandshakeKey st,
        serverAppKey = SOME kiv, clientAppKey = #clientAppKey st,
        serverHsProtect = #serverHsProtect st,
        serverApProtect = SOME (mkProtect (cs, kiv)),
        clientApProtect = #clientApProtect st, certVerified = #certVerified st,
        errorAlert = #errorAlert st, connected = #connected st }
    end

  (* Send KeyUpdate(update_not_requested) under the CURRENT client-app key,
     then rekey the client-app write side (RFC 8446 §4.6.3 / §7.2). *)
  fun updateWriteKey (st : core) : core * string =
    case (#cipherSuite st, #clientApSecret st, #clientApProtect st) of
        (SOME cs, SOME secret, SOME prot) =>
          let
            val kuMsg = TlsHandshake.encodeMessage
              {msgType = TlsHandshake.KeyUpdate, body = String.str (Char.chr 0)}
            val (record, _) = sealRecord (prot, TlsRecord.Handshake, kuMsg)
            val next = nextAppSecret (Secret.toBytes secret)
            val kiv = trafficKeyIv (cs, next)
          in
            ({ config = #config st, x25519PrivateKey = #x25519PrivateKey st,
               clientHello = #clientHello st, transcript = #transcript st,
               cipherSuite = #cipherSuite st, dhe = #dhe st,
               negotiatedGroup = #negotiatedGroup st, serverHello = #serverHello st,
               clientHsSecret = #clientHsSecret st, serverHsSecret = #serverHsSecret st,
               clientApSecret = SOME (Secret.fromString next),
               serverApSecret = #serverApSecret st,
               serverHandshakeKey = #serverHandshakeKey st,
               clientHandshakeKey = #clientHandshakeKey st,
               serverAppKey = #serverAppKey st, clientAppKey = SOME kiv,
               serverHsProtect = #serverHsProtect st,
               serverApProtect = #serverApProtect st,
               clientApProtect = SOME (mkProtect (cs, kiv)),
               certVerified = #certVerified st, errorAlert = #errorAlert st,
               connected = #connected st } : core,
             record)
          end
      | _ => raise Tls "requestKeyUpdate: not connected"

  (* Handle one handshake message in the current phase. *)
  fun handleMessage (st : clientState, {msgType, body, raw}) : clientState * string list =
    let
      val c = #core st
      fun advance (certVerified, phase) =
        (withPhase (withCore (st, withTranscript (c, #transcript c ^ raw, certVerified)),
                    phase), [])
      (* A message after which the keys change must end its record (§5.1). *)
      fun endsRecord () =
        if hsIsEmpty (#hsBuf st) then () else raise Fatal TlsAlert.UnexpectedMessage
      fun certificate certRequest =
        case TlsHandshake.decodeCertificate body of
            NONE => raise Fatal TlsAlert.DecodeError
          | SOME {certificateRequestContext, certificateList} =>
              (if certificateRequestContext = "" then ()
               else raise Fatal TlsAlert.IllegalParameter;
               case List.map #certData certificateList of
                   [] => raise Fatal TlsAlert.DecodeError  (* §4.4.2.4 *)
                 | chain as leaf :: _ =>
                     (if #verifyChain st then verifyServerCert (c, chain) else ();
                      advance (false, WaitCertificateVerify
                                        {certRequest = certRequest, leaf = leaf})))
    in
      case (#phase st, msgType) of
          (WaitServerHello {shareGroup, hrrSuite}, TlsHandshake.ServerHello) =>
            (case TlsHandshake.decodeServerHello body of
                 NONE => raise Fatal TlsAlert.DecodeError
               | SOME sh =>
                   if #random sh = TlsHandshake.helloRetryRequestRandom then
                     let
                       val (c', group, out) = processHelloRetryRequest (c, sh, raw)
                     in
                       (withPhase (withCore (st, c'),
                          WaitServerHello {shareGroup = group,
                                           hrrSuite = SOME (#cipherSuite sh)}), out)
                     end
                   else
                     (endsRecord ();
                      (withPhase (withCore (st, processServerHello
                                    (c, sh, raw, shareGroup, hrrSuite)),
                                  WaitEncryptedExtensions), [])))
        | (WaitEncryptedExtensions, TlsHandshake.EncryptedExtensions) =>
            (case TlsHandshake.decodeEncryptedExtensions body of
                 NONE => raise Fatal TlsAlert.DecodeError
               | SOME exts =>
                   (* §4.2: these belong to other messages. early_data is here
                      because this client never sends any. *)
                   (checkExtensions (c, exts, fn t =>
                      List.exists (fn {extType, ...} => extType = t)
                                  (#extensions (#clientHello c))
                      andalso not (member (t,
                        [TlsHandshake.extKeyShare, TlsHandshake.extPreSharedKey,
                         TlsHandshake.extSupportedVersions, TlsHandshake.extCookie,
                         TlsHandshake.extPskKeyExchangeModes,
                         TlsHandshake.extSignatureAlgorithms,
                         TlsHandshake.extEarlyData])));
                    advance (false, WaitCertificate {certRequest = NONE})))
        | (WaitCertificate {certRequest = NONE}, TlsHandshake.CertificateRequest) =>
            advance (false, WaitCertificate
                              {certRequest = SOME (checkCertificateRequest body)})
        | (WaitCertificate {certRequest}, TlsHandshake.Certificate) =>
            certificate certRequest
        | (WaitCertificateVerify {certRequest, leaf}, TlsHandshake.CertificateVerify) =>
            (checkCertVerify (c, leaf, body);
             advance (true, WaitFinished {certRequest = certRequest}))
        | (WaitFinished {certRequest}, TlsHandshake.Finished) =>
            let
              val () = endsRecord ()
              val (c', record) = processFinished (c, certRequest, body, raw)
            in
              (withPhase (withCore (st, c'), Connected), [record])
            end
        | (Connected, TlsHandshake.NewSessionTicket) =>
            (case TlsHandshake.decodeNewSessionTicket body of
                 NONE => raise Fatal TlsAlert.DecodeError
               | SOME _ => (st, []))
        | (Connected, TlsHandshake.KeyUpdate) =>
            let
              val () = endsRecord ()
              val requested = keyUpdateRequested body
              val c' = rekeyServerRead c
            in
              if requested then
                let val (c'', record) = updateWriteKey c'
                in (withCore (st, c''), [record]) end
              else (withCore (st, c'), [])
            end
        | _ => raise Fatal TlsAlert.UnexpectedMessage
    end

  (* Add handshake bytes and handle every message they complete. *)
  fun feedHandshake (st : clientState, bytes) : clientState * string list =
    let
      fun drain (st : clientState, outs) =
        case hsTake (#hsBuf st) of
            (NONE, b) => (withHsBuf (st, b), outs)
          | (SOME m, b) =>
              let val (st', out) = handleMessage (withHsBuf (st, b), m)
              in drain (st', outs @ out) end
    in
      if bytes = "" then raise Fatal TlsAlert.UnexpectedMessage  (* §5.1 *)
      else drain (withHsBuf (st, hsPut (#hsBuf st, bytes)), [])
    end

  (* A received alert: a fatal one ends the connection, with its code as
     `error` and nothing sent back. *)
  fun handleAlert (st : clientState, body) =
    let fun stop code = (withCore (st, setError (#core st, code)), []) in
      case alertEffect body of
          Ignore => (st, [])
        | Closed => if #connected (#core st) then (st, []) else stop 0w0
        | Failed code => stop code
    end

  (* Handle one record. Application data is decrypted and dropped, since
     `step` returns only bytes to send. *)
  fun handleRecord (st : clientState, ct, frag) : clientState * string list =
    let
      val c = #core st
      val reading =
        if #connected c then #serverApProtect c else #serverHsProtect c
    in
      case (ct, reading) of
          (TlsRecord.ChangeCipherSpec, _) =>
            (checkCcs (#connected c, frag); (st, []))
        | (TlsRecord.Handshake, NONE) => feedHandshake (st, frag)
        | (TlsRecord.Alert, _) =>
            if #connected c then raise Fatal TlsAlert.UnexpectedMessage
            else handleAlert (st, frag)
        | (TlsRecord.ApplicationData, SOME prot) =>
            (case TlsRecordProtect.unprotect {state = prot, record = frag} of
                 NONE => raise Fatal TlsAlert.BadRecordMac
               | SOME (inner, pt, prot') =>
                   let
                     val st = withCore (st, withProtect (c,
                       if #connected c
                       then {serverHs = #serverHsProtect c, serverAp = SOME prot',
                             clientAp = #clientApProtect c}
                       else {serverHs = SOME prot', serverAp = #serverApProtect c,
                             clientAp = #clientApProtect c}))
                   in
                     case inner of
                         TlsRecord.Handshake => feedHandshake (st, pt)
                       | TlsRecord.Alert => handleAlert (st, pt)
                       | TlsRecord.ApplicationData =>
                           (* not before Finished, nor inside a fragmented
                              handshake message (§5.1) *)
                           if #connected c andalso hsIsEmpty (#hsBuf st)
                           then (st, [])
                           else raise Fatal TlsAlert.UnexpectedMessage
                       | _ => raise Fatal TlsAlert.UnexpectedMessage
                   end)
        | _ => raise Fatal TlsAlert.UnexpectedMessage
    end

  datatype progress =
      NeedMore
    | Step of clientState * string list * int
    | Stop of TlsAlert.alertDescription

  fun step (st : clientState, input : string) : clientState * string list =
    let
      (* A bare ServerHello handshake message, without its record header, is
         accepted too: 2 is not a record type. *)
      val input =
        case (#phase st, #inBuf st, input <> "" andalso byteAt (input, 0) = 2) of
            (WaitServerHello _, "", true) =>
              (case TlsHandshake.decodeMessage input of
                   SOME (_, rest) =>
                     let val n = String.size input - String.size rest in
                       if n > maxPlaintextLen then input
                       else TlsRecord.encodePlaintext
                              {contentType = TlsRecord.Handshake,
                               fragment = String.substring (input, 0, n)} ^ rest
                     end
                 | NONE => input)
          | _ => input
      val buf = #inBuf st ^ input
      fun loop (st : clientState, pos, outs) =
        if Option.isSome (#errorAlert (#core st)) then (st, List.rev outs)
        else
          case ((case nextRecord (buf, pos) of
                     NONE => NeedMore
                   | SOME (ct, frag, pos') =>
                       let val (st', out) = handleRecord (st, ct, frag)
                       in Step (st', out, pos') end)
                handle Fatal desc => Stop desc
                     (* Backstop: no malformed peer input may escape `step` as
                        an uncaught exception. *)
                     | _ => Stop TlsAlert.DecodeError) of
              NeedMore =>
                (withInBuf (st, String.extract (buf, pos, NONE)), List.rev outs)
            | Step (st', out, pos') => loop (st', pos', List.revAppend (out, outs))
            | Stop desc =>
                let val (st', record) = fail (st, desc)
                in (st', List.rev (record :: outs)) end
    in
      loop (st, 0, [])
    end

  (* Send application data under the client application-traffic key,
     threading the AEAD sequence counter through `clientApProtect`. *)
  fun sendApplicationData (st : clientState, data : string) : clientState * string =
    case #clientApProtect (#core st) of
        SOME prot =>
          let val (record, prot') = sealRecord (prot, TlsRecord.ApplicationData, data)
          in (withCore (st, withClientApProtect (#core st, SOME prot')), record) end
      | NONE => raise Tls "sendApplicationData: not connected"

  (* Request a key update (RFC 8446 §4.6.3 / §7.2). *)
  fun requestKeyUpdate (st : clientState) : clientState * string =
    let val (c, record) = updateWriteKey (#core st) in (withCore (st, c), record) end

  fun error (st : clientState) : Word8.word option = #errorAlert (#core st)

  fun negotiatedCipherSuite (st : clientState) = #cipherSuite (#core st)
  local
    fun kivBytes NONE = NONE
      | kivBytes (SOME (k, iv)) = SOME (Secret.toBytes k, Secret.toBytes iv)
  in
    fun serverHandshakeKey (st : clientState) = kivBytes (#serverHandshakeKey (#core st))
    fun clientHandshakeKey (st : clientState) = kivBytes (#clientHandshakeKey (#core st))
    fun serverAppKey (st : clientState) = kivBytes (#serverAppKey (#core st))
    fun clientAppKey (st : clientState) = kivBytes (#clientAppKey (#core st))
  end
  fun transcript (st : clientState) = #transcript (#core st)
  fun isConnected (st : clientState) = #connected (#core st)

  fun certVerified (st : clientState) = #certVerified (#core st)

  (* ---- Track 1b: secure zeroing of client key material ---- *)
  (* Wipe every secret buffer the state holds IN PLACE (mutating the live,
     reference-shared Word8Array), then return the SAME state. Because the
     buffers are shared, the wipe is observable through every alias of the
     state -- including the original handle the caller passed in -- not just
     the returned value. This is the real in-place erasure the old
     rebind-to-zeros could not provide. *)
  local
    fun wOpt NONE = () | wOpt (SOME s) = Secret.wipe s
    fun wKey NONE = () | wKey (SOME (k, iv)) = (Secret.wipe k; Secret.wipe iv)
    (* Wipe the old record-protect state's key/iv buffers in place before we
       drop the reference (the `zProt` gap: the old key bytes used to leak). *)
    fun wProt NONE = () | wProt (SOME st) =
      (Secret.wipe (TlsRecordProtect.keySecret st);
       Secret.wipe (TlsRecordProtect.ivSecret st))
  in
    fun zeroize (st : clientState) : clientState =
      ( Secret.wipe (#x25519PrivateKey (#core st))
      ; Secret.wipe (#dhe (#core st))
      ; wOpt (#clientHsSecret (#core st))
      ; wOpt (#serverHsSecret (#core st))
      ; wOpt (#clientApSecret (#core st))
      ; wOpt (#serverApSecret (#core st))
      ; wKey (#serverHandshakeKey (#core st))
      ; wKey (#clientHandshakeKey (#core st))
      ; wKey (#serverAppKey (#core st))
      ; wKey (#clientAppKey (#core st))
      ; wProt (#serverHsProtect (#core st))
      ; wProt (#serverApProtect (#core st))
      ; wProt (#clientApProtect (#core st))
      ; st )
  end

  fun secretsForTest (st : clientState) : string list =
    let
      fun ofKey NONE = [] | ofKey (SOME (k, iv)) = [Secret.toBytes k, Secret.toBytes iv]
      fun ofOpt NONE = [] | ofOpt (SOME s) = [Secret.toBytes s]
    in
      [Secret.toBytes (#x25519PrivateKey (#core st)), Secret.toBytes (#dhe (#core st))]
      @ ofOpt (#clientHsSecret (#core st)) @ ofOpt (#serverHsSecret (#core st))
      @ ofOpt (#clientApSecret (#core st)) @ ofOpt (#serverApSecret (#core st))
      @ ofKey (#serverHandshakeKey (#core st)) @ ofKey (#clientHandshakeKey (#core st))
      @ ofKey (#serverAppKey (#core st)) @ ofKey (#clientAppKey (#core st))
    end

  (* The client's long-term key material lives in `clientConfig` (the X25519
     and optional P-256 private keys), not the per-connection state, so it is
     wiped separately. Config fields are caller-provided immutable strings, so
     this returns a config with those fields rebound to zeros (best-effort,
     same immutability caveat as the server `zeroizeConfig`). *)
  fun zeroizeConfig (cfg : clientConfig) : clientConfig =
    { x25519PrivateKey = SecureZero.zeroString (#x25519PrivateKey cfg),
      p256PrivateKey =
        (case #p256PrivateKey cfg of
             NONE => NONE
           | SOME s => SOME (SecureZero.zeroString s)),
      clientRandom = #clientRandom cfg,
      legacySessionId = #legacySessionId cfg,
      cipherSuites = #cipherSuites cfg,
      extensions = #extensions cfg,
      serverName = #serverName cfg,
      trustStore = #trustStore cfg,
      now = #now cfg,
      sigAlgs = #sigAlgs cfg }
end

structure TlsServer :> TLS_SERVER =
struct
  exception Tls of string

  type extension = {extType : Word16.word, data : string}

  type serverConfig = {
    x25519PrivateKey  : string,
    p256PrivateKey    : string option,
    serverRandom      : string,
    cipherSuite       : Word16.word,
    legacySessionId   : string,
    extensions        : extension list,
    certChain         : string list,
    rsaPrivateKeyDer  : string,
    sigAlg            : Word16.word,
    now               : int,
    sigAlgs           : Word16.word list
  }

  type core = {
    x25519PrivateKey  : Secret.secret,
    serverRandom      : string,
    cipherSuite       : Word16.word option,
    legacySessionId   : string,
    extensions        : TlsHandshake.extension list,
    transcript        : string,
    dhe               : Secret.secret,
    clientHello       : TlsHandshake.clientHello option,
    serverHello       : TlsHandshake.serverHello option,
    clientHsSecret    : Secret.secret option,
    serverHsSecret    : Secret.secret option,
    clientApSecret    : Secret.secret option,
    serverApSecret    : Secret.secret option,
    serverHandshakeKey : (Secret.secret * Secret.secret) option,
    clientHandshakeKey : (Secret.secret * Secret.secret) option,
    serverAppKey : (Secret.secret * Secret.secret) option,
    clientAppKey : (Secret.secret * Secret.secret) option,
    clientHsProtect   : TlsRecordProtect.state option,  (* read: client HS *)
    clientApProtect   : TlsRecordProtect.state option,  (* read: client app *)
    serverApProtect   : TlsRecordProtect.state option,  (* write: server app *)
    errorAlert        : Word8.word option,
    connected         : bool
  }

  open TlsCommon

  (* `core` is what the handshake has established; the rest is how far the
     input has been read, and the resumption secrets. *)
  type serverState = {
    core    : core,
    inBuf   : string,                 (* an incomplete record *)
    hsBuf   : hsBuf,                  (* an incomplete handshake message *)
    skipped : int option,             (* bytes of rejected 0-RTT data skipped;
                                         NONE once none may follow *)
    psk     : Secret.secret option,   (* the PSK this handshake accepted *)
    resumptionSecret : Secret.secret option  (* resumption_master_secret *)
  }

  fun withCore ({core = _, inBuf, hsBuf, skipped, psk, resumptionSecret} : serverState,
                core) : serverState =
    {core = core, inBuf = inBuf, hsBuf = hsBuf, skipped = skipped, psk = psk,
     resumptionSecret = resumptionSecret}
  fun withInput ({core, psk, resumptionSecret, ...} : serverState,
                 {inBuf, hsBuf, skipped}) : serverState =
    {core = core, inBuf = inBuf, hsBuf = hsBuf, skipped = skipped, psk = psk,
     resumptionSecret = resumptionSecret}
  fun withHsBuf (st : serverState, hsBuf) =
    withInput (st, {inBuf = #inBuf st, hsBuf = hsBuf, skipped = #skipped st})
  fun withInBuf (st : serverState, inBuf) =
    withInput (st, {inBuf = inBuf, hsBuf = #hsBuf st, skipped = #skipped st})
  fun withSkipped (st : serverState, skipped) =
    withInput (st, {inBuf = #inBuf st, hsBuf = #hsBuf st, skipped = skipped})

  (* ---- PSK resumption ticket store (Track 1c) ----
     An in-memory list from a ticket's opaque identity bytes to the
     resumption PSK derived from the issuing connection, newest first.
     Populated by produceNewSessionTicket and consulted by
     produceServerHello. A process-wide ref models a single server's session
     cache; it outlives the connections, so only `clearTicketStore` empties
     it.

     A ticket is good from the time it was issued until its lifetime ends,
     and only for a server presenting the certificate chain it was issued
     under. `limits` is NONE for entries seeded by tests. *)
  type ticket = {
    id     : string,
    psk    : Secret.secret,
    limits : {certChain : string list, issued : LargeInt.int,
              expires : LargeInt.int} option
  }
  val ticketStore : ticket list ref = ref []

  (* The oldest tickets are dropped beyond this many. *)
  val maxTickets = 1024
  (* §4.6.1: a ticket may not be used for more than 7 days. *)
  val maxTicketLifetime : LargeInt.int = 604800

  fun wipeTickets ts = List.app (fn {psk, ...} : ticket => Secret.wipe psk) ts

  (* Wipe every stored PSK buffer in place, then drop the entries. *)
  fun clearTicketStore () = (wipeTickets (!ticketStore); ticketStore := [])

  fun findTicket id = List.find (fn t : ticket => #id t = id) (!ticketStore)

  fun lookupTicket id = Option.map (Secret.toBytes o #psk) (findTicket id)

  fun storeTicket (t : ticket) =
    let
      val (old, kept) = List.partition (fn t' : ticket => #id t' = #id t) (!ticketStore)
      val ts = t :: kept
      val excess = List.length ts > maxTickets
    in
      wipeTickets old;
      if excess then wipeTickets (List.drop (ts, maxTickets)) else ();
      ticketStore := (if excess then List.take (ts, maxTickets) else ts)
    end

  (* The PSK of a ticket this server may resume from now. *)
  fun usableTicket (cfg : serverConfig, id) =
    case findTicket id of
        NONE => NONE
      | SOME {psk, limits, ...} =>
          let
            val now = Int.toLarge (#now cfg)
            val ok =
              case limits of
                  NONE => true
                | SOME {certChain, issued, expires} =>
                    certChain = #certChain cfg
                    andalso issued <= now andalso now < expires
          in
            if ok then SOME (Secret.toBytes psk) else NONE
          end

  fun setError (st : core, code) : core =
    { x25519PrivateKey = #x25519PrivateKey st, serverRandom = #serverRandom st,
      cipherSuite = #cipherSuite st, legacySessionId = #legacySessionId st,
      extensions = #extensions st, transcript = #transcript st, dhe = #dhe st,
      clientHello = #clientHello st, serverHello = #serverHello st,
      clientHsSecret = #clientHsSecret st, serverHsSecret = #serverHsSecret st,
      clientApSecret = #clientApSecret st, serverApSecret = #serverApSecret st,
      serverHandshakeKey = #serverHandshakeKey st,
      clientHandshakeKey = #clientHandshakeKey st,
      serverAppKey = #serverAppKey st, clientAppKey = #clientAppKey st,
      clientHsProtect = #clientHsProtect st, clientApProtect = #clientApProtect st,
      serverApProtect = #serverApProtect st,
      errorAlert = SOME code, connected = #connected st }

  (* Update the record-protection states. *)
  fun withProtect (st : core, {clientHs, clientAp, serverAp}) : core =
    { x25519PrivateKey = #x25519PrivateKey st, serverRandom = #serverRandom st,
      cipherSuite = #cipherSuite st, legacySessionId = #legacySessionId st,
      extensions = #extensions st, transcript = #transcript st, dhe = #dhe st,
      clientHello = #clientHello st, serverHello = #serverHello st,
      clientHsSecret = #clientHsSecret st, serverHsSecret = #serverHsSecret st,
      clientApSecret = #clientApSecret st, serverApSecret = #serverApSecret st,
      serverHandshakeKey = #serverHandshakeKey st,
      clientHandshakeKey = #clientHandshakeKey st,
      serverAppKey = #serverAppKey st, clientAppKey = #clientAppKey st,
      clientHsProtect = clientHs, clientApProtect = clientAp,
      serverApProtect = serverAp, errorAlert = #errorAlert st,
      connected = #connected st }

  fun withServerApProtect (st : core, prot) =
    withProtect (st, {clientHs = #clientHsProtect st,
                      clientAp = #clientApProtect st, serverAp = prot})

  (* End the connection with a fatal alert, sent under the current write key:
     none before the ServerHello, then the server handshake key (unused until
     the server flight, so its sequence number is 0), then the application
     key. *)
  fun fail (st : serverState, desc) : serverState * string =
    let
      val c = #core st
      val prot =
        case (#serverApProtect c, #cipherSuite c, #serverHandshakeKey c) of
            (SOME p, _, _) => SOME p
          | (NONE, SOME cs, SOME kiv) => SOME (mkProtect (cs, kiv))
          | _ => NONE
      val (record, prot') = alertRecord (prot, desc)
      val c' = if Option.isSome (#serverApProtect c)
               then withServerApProtect (c, prot') else c
    in
      (withCore (st, setError (c', TlsAlert.alertDescriptionToByte desc)), record)
    end

  (* Run one server-side step. A state already in error stays there and sends
     nothing; a failure becomes an alert, internal_error when it is not the
     peer's doing (a key that does not decode, say). *)
  fun guarded (st : serverState, f) : serverState * string =
    if Option.isSome (#errorAlert (#core st)) then (st, "")
    else f ()
         handle Fatal desc => fail (st, desc)
              | Tls msg => raise Tls msg   (* called out of order *)
              | _ => fail (st, TlsAlert.InternalError)

  fun receiveClientHello (chBody : string) : serverState =
          let
            (* NONE when it does not decode: produceServerHello and
               produceHelloRetryRequest answer that with decode_error. *)
            val ch = TlsHandshake.decodeClientHello chBody
            val chMsg = TlsHandshake.encodeMessage
              {msgType = TlsHandshake.ClientHello, body = chBody}
          in
            {core = { x25519PrivateKey = Secret.empty,
              serverRandom = "",
              cipherSuite = NONE,
              legacySessionId = "",
              extensions = [],
              transcript = chMsg,
              dhe = Secret.empty,
              clientHello = ch,
              serverHello = NONE,
              clientHsSecret = NONE,
              serverHsSecret = NONE,
              clientApSecret = NONE,
              serverApSecret = NONE,
              serverHandshakeKey = NONE,
              clientHandshakeKey = NONE,
              serverAppKey = NONE,
              clientAppKey = NONE,
              clientHsProtect = NONE,
              clientApProtect = NONE,
              serverApProtect = NONE,
              errorAlert = NONE,
              connected = false } : core,
             inBuf = "", hsBuf = hsEmpty, skipped = SOME 0, psk = NONE,
             resumptionSecret = NONE}
          end

  fun supportedVersionsServerExt () : TlsHandshake.extension =
    let
      val data = TlsHandshake.word16ToBytes 0wx0304
    in
      {extType = TlsHandshake.extSupportedVersions, data = data}
    end

  (* The groups this server supports, in preference order. X25519 is always
     available; secp256r1 only when a P-256 key is configured (A4). *)
  fun serverGroups (cfg : serverConfig) =
    case #p256PrivateKey cfg of
        SOME _ => [TlsHandshake.groupX25519, TlsHandshake.groupSecp256r1]
      | NONE => [TlsHandshake.groupX25519]

  (* Compute (serverPublicKeyShare, dhe) for the negotiated group. *)
  fun serverShareAndDhe (cfg : serverConfig, group, peerPub) =
    let
      fun need (SOME d) = d
        | need NONE = raise Fatal TlsAlert.IllegalParameter
    in
      if group = TlsHandshake.groupX25519 then
        (X25519.base (#x25519PrivateKey cfg),
         need (x25519Dh (#x25519PrivateKey cfg, peerPub)))
      else (* secp256r1 *)
        case #p256PrivateKey cfg of
            NONE => raise Fatal TlsAlert.HandshakeFailure
          | SOME pk =>
              (P256.generatePublic pk,
               need (P256.ecdh {privateKey = pk, peerPublic = peerPub}))
    end

  (* Build the server's ServerHello key_share extension for the chosen
     group + public key. *)
  fun serverKeyShareExt (group, pub) : TlsHandshake.extension =
    {extType = TlsHandshake.extKeyShare,
     data = TlsExtensions.encodeKeyShareSH {group = group, keyExchange = pub}}

  (* ---- PSK resumption selection (Track 1c, RFC 8446 §4.2.11) ----
     Examine a ClientHello for pre_shared_key + psk_key_exchange_modes. The
     server only does psk_dhe_ke (it always negotiates an (EC)DHE share),
     so psk_key_exchange_modes MUST advertise mode 1. The first offered
     identity we can resume from is the candidate; its binder MAC is then
     verified over the truncated transcript (§4.2.11.2): everything up to and
     excluding the binder list, which ends the last ClientHello received.
     After a HelloRetryRequest that includes the synthetic message_hash and
     the HelloRetryRequest.

     Returns:
       NONE                       -- no usable PSK offered (reject: full 1-RTT)
       SOME (index, psk)          -- accept PSK at `index` with secret `psk`
     Raises Fatal for a malformed offer or a binder that does not verify. *)
  fun selectPsk (cfg, ch : TlsHandshake.clientHello, transcript)
      : (int * string) option =
    case findExt (#extensions ch, TlsHandshake.extPreSharedKey) of
        NONE => NONE
      | SOME pskData =>
          let
            (* It must be the last extension, so that the binder list is the
               tail of the ClientHello. *)
            val () =
              if #extType (List.last (#extensions ch)) = TlsHandshake.extPreSharedKey
              then () else raise Fatal TlsAlert.IllegalParameter
            val modes =
              case findExt (#extensions ch, TlsHandshake.extPskKeyExchangeModes) of
                  NONE => raise Fatal TlsAlert.MissingExtension   (* §4.2.9 *)
                | SOME d =>
                    (case TlsExtensions.decodePskKeyExchangeModes d of
                         SOME ms => ms
                       | NONE => raise Fatal TlsAlert.DecodeError)
            val (ids, binders) =
              case TlsExtensions.decodeOfferedPsks pskData of
                  SOME offer => offer
                | NONE => raise Fatal TlsAlert.DecodeError
            val () =
              if List.length ids = List.length binders then ()
              else raise Fatal TlsAlert.IllegalParameter
            fun pick (i, {identity, ...} :: rest, b :: bs) =
                  (case usableTicket (cfg, identity) of
                       SOME psk => SOME (i, psk, b)
                     | NONE => pick (i + 1, rest, bs))
              | pick _ = NONE
          in
            if not (List.exists (fn m => m = TlsExtensions.pskModeDheKe) modes)
            then NONE
            else
              case pick (0, ids, binders) of
                  NONE => NONE
                | SOME (idx, psk, clientBinder) =>
                    let
                      val binderStructLen =
                        2 + TlsExtensions.binderListLength binders
                      val expected = TlsKeySchedule.pskBinder
                        {psk = psk,
                         transcript = String.substring
                           (transcript, 0, String.size transcript - binderStructLen)}
                    in
                      if Hmac.constantEq expected clientBinder then SOME (idx, psk)
                      else raise Fatal TlsAlert.IllegalParameter
                    end
          end

  (* The ClientHello checks that do not depend on the key exchange
     (RFC 8446 §4.1.2, §4.2.1): null compression only, TLS 1.3 offered, and
     our cipher suite offered. *)
  fun checkClientHello (ch : TlsHandshake.clientHello, cfg : serverConfig) =
    let
      val () =
        if #legacyCompression ch = [0w0] then ()
        else raise Fatal TlsAlert.IllegalParameter
      val versions =
        case findExt (#extensions ch, TlsHandshake.extSupportedVersions) of
            NONE => raise Fatal TlsAlert.ProtocolVersion   (* TLS 1.2 or older *)
          | SOME d =>
              (case TlsExtensions.decodeSupportedVersionsCH d of
                   SOME vs => vs
                 | NONE => raise Fatal TlsAlert.DecodeError)
      val () =
        if Option.isSome (TlsExtensions.negotiateVersion versions) then ()
        else raise Fatal TlsAlert.ProtocolVersion
    in
      if suiteSupported (#cipherSuite cfg)
         andalso member (#cipherSuite cfg, #cipherSuites ch) then ()
      else raise Fatal TlsAlert.HandshakeFailure
    end

  (* What a handshake authenticated by certificate needs besides (§9.2):
     signature_algorithms, listing the scheme we sign with. *)
  fun checkSigAlg (ch : TlsHandshake.clientHello, cfg : serverConfig) =
    case findExt (#extensions ch, TlsHandshake.extSignatureAlgorithms) of
        NONE => raise Fatal TlsAlert.MissingExtension
      | SOME d =>
          (case TlsExtensions.decodeSignatureAlgorithms d of
               NONE => raise Fatal TlsAlert.DecodeError
             | SOME algs =>
                 if member (#sigAlg cfg, algs) then ()
                 else raise Fatal TlsAlert.HandshakeFailure)

  fun theClientHello (st : core) =
    case #clientHello st of
        NONE => raise Fatal TlsAlert.DecodeError   (* it did not decode *)
      | SOME ch => ch

  (* Emit a HelloRetryRequest (RFC 8446 §4.1.4) forcing the client to retry
     with a key_share for `group`, optionally carrying a `cookie`. Applies
     the §4.4.1 synthetic-message transcript substitution: ClientHello1 is
     replaced by message_hash || 00 00 Hash.length || Hash(ClientHello1). *)
  fun produceHelloRetryRequest (st0 : serverState, cfg : serverConfig,
                                {group, cookie} : {group : Word16.word,
                                                   cookie : string})
      : serverState * string =
   guarded (st0, fn () =>
    let
      val st = #core st0
      val ch = theClientHello st
      val () = checkClientHello (ch, cfg)
      val supVer = supportedVersionsServerExt ()
      val keyShare = {extType = TlsHandshake.extKeyShare,
                      data = TlsExtensions.encodeKeyShareHRR group}
      val cookieExt =
        if cookie = "" then []
        else [{extType = TlsHandshake.extCookie,
               data = TlsExtensions.encodeCookie cookie} : TlsHandshake.extension]
      val hrr = {
        legacyVersion = 0wx0303,
        random = TlsHandshake.helloRetryRequestRandom,
        legacySessionId = #legacySessionId ch,
        cipherSuite = #cipherSuite cfg,
        legacyCompression = 0w0,
        extensions = List.concat [[keyShare, supVer], cookieExt]
      } : TlsHandshake.serverHello
      val hrrBody = TlsHandshake.encodeServerHello hrr
      val hrrMsg = TlsHandshake.encodeMessage
        {msgType = TlsHandshake.ServerHello, body = hrrBody}
      (* Synthetic-message substitution: the transcript so far is exactly
         ClientHello1's wire message. *)
      val ch1Msg = #transcript st
      val synthetic = TlsHandshake.encodeMessage
        {msgType = TlsHandshake.MessageHash, body = Sha256.digest ch1Msg}
      val record = TlsRecord.encodePlaintext
        {contentType = TlsRecord.Handshake, fragment = hrrMsg}
      val st' = { x25519PrivateKey = #x25519PrivateKey st,
        serverRandom = #serverRandom st, cipherSuite = #cipherSuite st,
        legacySessionId = #legacySessionId st, extensions = #extensions st,
        transcript = synthetic ^ hrrMsg, dhe = #dhe st,
        clientHello = #clientHello st, serverHello = #serverHello st,
        clientHsSecret = #clientHsSecret st, serverHsSecret = #serverHsSecret st,
        clientApSecret = #clientApSecret st, serverApSecret = #serverApSecret st,
        serverHandshakeKey = #serverHandshakeKey st,
        clientHandshakeKey = #clientHandshakeKey st,
        serverAppKey = #serverAppKey st, clientAppKey = #clientAppKey st,
        clientHsProtect = #clientHsProtect st, clientApProtect = #clientApProtect st,
        serverApProtect = #serverApProtect st, errorAlert = #errorAlert st,
        connected = #connected st } : core
    in
      (withCore (st0, st'), record)
    end)

  (* Process ClientHello2 after a HelloRetryRequest: append it to the
     (already synthetic-substituted) transcript and adopt it as the active
     ClientHello. `ch2Body` is the ClientHello body (no handshake header). *)
  fun receiveSecondClientHello (st0 : serverState, ch2Body : string)
      : serverState =
          let
            val ch2 = TlsHandshake.decodeClientHello ch2Body
            val st = #core st0
            val ch2Msg = TlsHandshake.encodeMessage
              {msgType = TlsHandshake.ClientHello, body = ch2Body}
          in
            withCore (st0, { x25519PrivateKey = #x25519PrivateKey st,
              serverRandom = #serverRandom st, cipherSuite = #cipherSuite st,
              legacySessionId = #legacySessionId st, extensions = #extensions st,
              transcript = #transcript st ^ ch2Msg, dhe = #dhe st,
              clientHello = ch2, serverHello = #serverHello st,
              clientHsSecret = #clientHsSecret st, serverHsSecret = #serverHsSecret st,
              clientApSecret = #clientApSecret st, serverApSecret = #serverApSecret st,
              serverHandshakeKey = #serverHandshakeKey st,
              clientHandshakeKey = #clientHandshakeKey st,
              serverAppKey = #serverAppKey st, clientAppKey = #clientAppKey st,
              clientHsProtect = #clientHsProtect st, clientApProtect = #clientApProtect st,
              serverApProtect = #serverApProtect st, errorAlert = #errorAlert st,
              connected = #connected st } : core)
          end

  fun produceServerHello (st0 : serverState, cfg : serverConfig) : serverState * string =
   guarded (st0, fn () =>
    let
      val st = #core st0
      val ch = theClientHello st
      val () = checkClientHello (ch, cfg)
      (* PSK resumption decision. The transcript ends with the ClientHello
         exactly as received. *)
      val pskSel = selectPsk (cfg, ch, #transcript st)
      val () = if Option.isSome pskSel then () else checkSigAlg (ch, cfg)
      (* Negotiate the key-share group from the client's offered shares. The
         client must send both key_share and supported_groups (§9.2). *)
      val shares =
        case (findExt (#extensions ch, TlsHandshake.extKeyShare),
              findExt (#extensions ch, TlsHandshake.extSupportedGroups)) of
            (SOME d, SOME _) =>
              (case TlsExtensions.decodeKeyShareCH d of
                   SOME xs => xs
                 | NONE => raise Fatal TlsAlert.DecodeError)
          | _ => raise Fatal TlsAlert.MissingExtension
      val group =
        case TlsExtensions.negotiateGroup
               {clientShares = shares, serverGroups = serverGroups cfg} of
            SOME g => g
          | NONE => raise Fatal TlsAlert.HandshakeFailure
      val peerPub =
        case List.find (fn {group = g, ...} => g = group) shares of
            SOME {keyExchange, ...} => keyExchange
          | NONE => raise Fatal TlsAlert.HandshakeFailure
      val (serverPub, dhe) = serverShareAndDhe (cfg, group, peerPub)
      val keyShare = serverKeyShareExt (group, serverPub)
      val supVer = supportedVersionsServerExt ()
      (* On PSK accept, echo selected_identity (§4.2.11). The pre_shared_key
         extension MUST be last in the ServerHello. *)
      val pskExtSH =
        case pskSel of
            SOME (idx, _) =>
              [{extType = TlsHandshake.extPreSharedKey,
                data = TlsExtensions.encodeSelectedIdentity (Word16.fromInt idx)}
               : TlsHandshake.extension]
          | NONE => []
      val exts = List.concat [#extensions cfg, [keyShare, supVer], pskExtSH]
      val sh = {
        legacyVersion = 0wx0303,
        random = #serverRandom cfg,
        legacySessionId = #legacySessionId ch,
        cipherSuite = #cipherSuite cfg,
        legacyCompression = 0w0,
        extensions = exts
      } : TlsHandshake.serverHello
      val shBody = TlsHandshake.encodeServerHello sh
      val shMsg = TlsHandshake.encodeMessage
        {msgType = TlsHandshake.ServerHello, body = shBody}
      val transcript = #transcript st ^ shMsg
      (* PSK resumption seeds the Early-Secret with the resumption PSK
         (psk_dhe_ke); a full handshake uses a zero PSK. *)
      val psk = case pskSel of SOME (_, p) => p | NONE => TlsKeySchedule.zeros
      val sched = TlsKeySchedule.schedulePsk {
        psk = psk, dhe = dhe,
        handshakeTranscript = transcript, applicationTranscript = ""}
      val cs = #cipherSuite cfg
      val cHsSec = Secret.fromString (#clientHandshakeSecret sched)
      val sHsSec = Secret.fromString (#serverHandshakeSecret sched)
      val sHsKiv = trafficKeyIv (cs, #serverHandshakeSecret sched)
      val cHsKiv = trafficKeyIv (cs, #clientHandshakeSecret sched)
      val record = TlsRecord.encodePlaintext
        {contentType = TlsRecord.Handshake, fragment = shMsg}
      val st' = {
        x25519PrivateKey = Secret.fromString (#x25519PrivateKey cfg),
        serverRandom = #serverRandom cfg,
        cipherSuite = SOME cs,
        legacySessionId = #legacySessionId ch,
        extensions = #extensions cfg,
        transcript = transcript,
        dhe = Secret.fromString dhe,
        clientHello = #clientHello st,
        serverHello = SOME sh,
        clientHsSecret = SOME cHsSec,
        serverHsSecret = SOME sHsSec,
        clientApSecret = NONE,
        serverApSecret = NONE,
        serverHandshakeKey = SOME sHsKiv,
        clientHandshakeKey = SOME cHsKiv,
        serverAppKey = NONE,
        clientAppKey = NONE,
        clientHsProtect = SOME (mkProtect (cs, cHsKiv)),
        clientApProtect = NONE,
        serverApProtect = NONE,
        errorAlert = NONE,
        connected = false
      } : core
    in
      ({core = st', inBuf = "", hsBuf = hsEmpty, skipped = #skipped st0,
        psk = Option.map (Secret.fromString o #2) pskSel,
        resumptionSecret = NONE}, record)
    end)

  (* Encode the inner EncryptedExtensions, Certificate, CertificateVerify and
     server Finished, then AEAD-protect each in its own record (or several,
     when it is too long for one) under the server handshake-traffic key
     (write seq 0,1,2,...).  Derives the application-traffic keys from the transcript through the server
     Finished and stores them for the post-handshake phase. *)
  fun produceServerFlight (st0 : serverState, cfg : serverConfig)
      : serverState * string =
   guarded (st0, fn () =>
    let
      val st = #core st0
      val (cs, serverHsSecret, clientHsSecret, sHsKiv) =
        case (#cipherSuite st, #serverHsSecret st, #clientHsSecret st,
              #serverHandshakeKey st) of
            (SOME cs, SOME s, SOME c, SOME kiv) =>
              (cs, Secret.toBytes s, Secret.toBytes c, kiv)
          | _ => raise Tls "produceServerFlight: no ServerHello yet"
      (* EncryptedExtensions: empty extension block for this minimal server. *)
      val eeBody = TlsHandshake.encodeEncryptedExtensions []
      val eeMsg = TlsHandshake.encodeMessage
        {msgType = TlsHandshake.EncryptedExtensions, body = eeBody}
      (* Certificate and CertificateVerify (RFC 8446 §4.4.2, §4.4.3): the
         configured chain, each entry with no extensions, and an RSA-PSS
         signature over the transcript hash THROUGH the Certificate message.
         A handshake authenticated by a PSK has neither (§2.2). *)
      fun authMsgs () =
        let
          val () =
            if null (#certChain cfg) orelse #rsaPrivateKeyDer cfg = ""
            then raise Fatal TlsAlert.InternalError else ()
          val certMsg = TlsHandshake.encodeMessage
            {msgType = TlsHandshake.Certificate,
             body = TlsHandshake.encodeCertificate
               {certificateRequestContext = "",
                certificateList = List.map
                  (fn der => {certData = der, extensions = []}) (#certChain cfg)}}
          val sigBytes = TlsKeySchedule.signServerCertVerify
            {priv = Rsa.decodePkcs8Der (#rsaPrivateKeyDer cfg),
             sigAlg = #sigAlg cfg, transcript = #transcript st ^ eeMsg ^ certMsg}
          val cvMsg = TlsHandshake.encodeMessage
            {msgType = TlsHandshake.CertificateVerify,
             body = TlsHandshake.encodeCertificateVerify
               {sigAlg = #sigAlg cfg, sigBytes = sigBytes}}
        in
          [certMsg, cvMsg]
        end
      val msgs = eeMsg :: (if Option.isSome (#psk st0) then [] else authMsgs ())
      val tBeforeFin = String.concat (#transcript st :: msgs)
      fun finished (secret, transcript) = TlsHandshake.encodeMessage
        {msgType = TlsHandshake.Finished,
         body = TlsHandshake.encodeFinished
           {verifyData = TlsKeySchedule.finishedVerifyData
              {finishedKey = TlsKeySchedule.finishedKey {secret = secret},
               transcript = transcript}}}
      val sfMsg = finished (serverHsSecret, tBeforeFin)
      val transcript' = tBeforeFin ^ sfMsg
      (* Application-traffic keys from the transcript through server Finished;
         seeded with the resumption PSK when resuming. *)
      val sched = TlsKeySchedule.schedulePsk {
        psk = case #psk st0 of SOME p => Secret.toBytes p
                             | NONE => TlsKeySchedule.zeros,
        dhe = Secret.toBytes (#dhe st),
        handshakeTranscript = "",
        applicationTranscript = transcript'}
      val sApKiv = trafficKeyIv (cs, #serverAppSecret sched)
      val cApKiv = trafficKeyIv (cs, #clientAppSecret sched)
      (* The resumption master secret covers the transcript through the client
         Finished (§7.1). No client certificate is requested, so that message
         is already determined here. *)
      val rms = TlsKeySchedule.resumptionMasterSecret
        {masterSecret = #masterSecret sched,
         transcript = transcript' ^ finished (clientHsSecret, transcript')}
      (* Protect each handshake message on its own under the server HS
         key, threading the write seq. *)
      val (records, _) =
        List.foldl
          (fn (msg, (rs, prot)) =>
             let val (r, prot') = sealHandshake (prot, msg)
             in (r :: rs, prot') end)
          ([], mkProtect (cs, sHsKiv)) (msgs @ [sfMsg])
      val st' = {
        x25519PrivateKey = #x25519PrivateKey st,
        serverRandom = #serverRandom st,
        cipherSuite = #cipherSuite st,
        legacySessionId = #legacySessionId st,
        extensions = #extensions st,
        transcript = transcript',
        dhe = #dhe st,
        clientHello = #clientHello st,
        serverHello = #serverHello st,
        clientHsSecret = #clientHsSecret st,
        serverHsSecret = #serverHsSecret st,
        clientApSecret = SOME (Secret.fromString (#clientAppSecret sched)),
        serverApSecret = SOME (Secret.fromString (#serverAppSecret sched)),
        serverHandshakeKey = #serverHandshakeKey st,
        clientHandshakeKey = #clientHandshakeKey st,
        serverAppKey = SOME sApKiv,
        clientAppKey = SOME cApKiv,
        clientHsProtect = #clientHsProtect st,
        clientApProtect = SOME (mkProtect (cs, cApKiv)),
        serverApProtect = SOME (mkProtect (cs, sApKiv)),
        errorAlert = NONE,
        connected = false
      } : core
    in
      ({core = st', inBuf = #inBuf st0, hsBuf = #hsBuf st0,
        skipped = #skipped st0, psk = #psk st0,
        resumptionSecret = SOME (Secret.fromString rms)},
       String.concat (List.rev records))
    end)

  (* Issue a NewSessionTicket, AEAD-protected under the server
     application-traffic key (post-handshake).  `nstBody` is the already
     encoded NewSessionTicket handshake-message body. The resumption PSK
       HKDF-Expand-Label(resumption_master_secret, "resumption", ticketNonce)
     is registered in the ticket store, keyed by the ticket's opaque identity
     bytes (RFC 8446 §4.6.1 / §7.1). *)
  fun produceNewSessionTicket (st : serverState, cfg : serverConfig,
                               nstBody : string) : serverState * string =
    case (#serverApProtect (#core st), #resumptionSecret st,
          TlsHandshake.decodeNewSessionTicket nstBody) of
        (SOME prot, SOME rms, SOME {ticket, ticketNonce, ticketLifetime, ...}) =>
          let
            val (record, prot') = sealHandshake (prot, TlsHandshake.encodeMessage
                {msgType = TlsHandshake.NewSessionTicket, body = nstBody})
            val now = Int.toLarge (#now cfg)
            val lifetime = LargeInt.min (Word32.toLargeInt ticketLifetime,
                                         maxTicketLifetime)
            val () = storeTicket
              {id = ticket,
               psk = Secret.fromString (TlsKeySchedule.resumptionPsk
                 {resumptionMasterSecret = Secret.toBytes rms,
                  ticketNonce = ticketNonce}),
               limits = SOME {certChain = #certChain cfg, issued = now,
                              expires = now + lifetime}}
          in
            (withCore (st, withServerApProtect (#core st, SOME prot')), record)
          end
      | (SOME _, SOME _, NONE) =>
          raise Tls "produceNewSessionTicket: malformed NewSessionTicket body"
      | _ => raise Tls "produceNewSessionTicket: no server app key"

  (* Rekey the client-app read side after an incoming KeyUpdate (§7.2). *)
  fun rekeyClientRead (st : core) : core =
    let
      val cs = Option.valOf (#cipherSuite st)
      val next = nextAppSecret (Secret.toBytes (Option.valOf (#clientApSecret st)))
      val kiv = trafficKeyIv (cs, next)
    in
      { x25519PrivateKey = #x25519PrivateKey st, serverRandom = #serverRandom st,
        cipherSuite = #cipherSuite st, legacySessionId = #legacySessionId st,
        extensions = #extensions st, transcript = #transcript st, dhe = #dhe st,
        clientHello = #clientHello st, serverHello = #serverHello st,
        clientHsSecret = #clientHsSecret st, serverHsSecret = #serverHsSecret st,
        clientApSecret = SOME (Secret.fromString next),
        serverApSecret = #serverApSecret st,
        serverHandshakeKey = #serverHandshakeKey st,
        clientHandshakeKey = #clientHandshakeKey st,
        serverAppKey = #serverAppKey st, clientAppKey = SOME kiv,
        clientHsProtect = #clientHsProtect st,
        clientApProtect = SOME (mkProtect (cs, kiv)),
        serverApProtect = #serverApProtect st, errorAlert = #errorAlert st,
        connected = #connected st }
    end

  (* Answer a KeyUpdate that asked for one: send
     KeyUpdate(update_not_requested) under the CURRENT server-app key, then
     rekey the server-app write side (§4.6.3). *)
  fun updateWriteKey (st : core) : core * string =
    let
      val cs = Option.valOf (#cipherSuite st)
      val (record, _) = sealRecord (Option.valOf (#serverApProtect st),
        TlsRecord.Handshake, TlsHandshake.encodeMessage
          {msgType = TlsHandshake.KeyUpdate, body = String.str (Char.chr 0)})
      val next = nextAppSecret (Secret.toBytes (Option.valOf (#serverApSecret st)))
      val kiv = trafficKeyIv (cs, next)
    in
      ({ x25519PrivateKey = #x25519PrivateKey st, serverRandom = #serverRandom st,
         cipherSuite = #cipherSuite st, legacySessionId = #legacySessionId st,
         extensions = #extensions st, transcript = #transcript st, dhe = #dhe st,
         clientHello = #clientHello st, serverHello = #serverHello st,
         clientHsSecret = #clientHsSecret st, serverHsSecret = #serverHsSecret st,
         clientApSecret = #clientApSecret st,
         serverApSecret = SOME (Secret.fromString next),
         serverHandshakeKey = #serverHandshakeKey st,
         clientHandshakeKey = #clientHandshakeKey st,
         serverAppKey = SOME kiv, clientAppKey = #clientAppKey st,
         clientHsProtect = #clientHsProtect st,
         clientApProtect = #clientApProtect st,
         serverApProtect = SOME (mkProtect (cs, kiv)),
         errorAlert = #errorAlert st, connected = #connected st } : core,
       record)
    end

  (* Mark the server connected, after receiving the client Finished `raw`. *)
  fun markConnected (st : core, raw) : core =
    { x25519PrivateKey = #x25519PrivateKey st, serverRandom = #serverRandom st,
      cipherSuite = #cipherSuite st, legacySessionId = #legacySessionId st,
      extensions = #extensions st, transcript = #transcript st ^ raw, dhe = #dhe st,
      clientHello = #clientHello st, serverHello = #serverHello st,
      clientHsSecret = #clientHsSecret st, serverHsSecret = #serverHsSecret st,
      clientApSecret = #clientApSecret st, serverApSecret = #serverApSecret st,
      serverHandshakeKey = #serverHandshakeKey st,
      clientHandshakeKey = #clientHandshakeKey st,
      serverAppKey = #serverAppKey st, clientAppKey = #clientAppKey st,
      clientHsProtect = #clientHsProtect st, clientApProtect = #clientApProtect st,
      serverApProtect = #serverApProtect st, errorAlert = #errorAlert st,
      connected = true }

  (* True iff the client's ClientHello offered the early_data extension
     (RFC 8446 §4.2.10). This server never accepts early_data, with or
     without a PSK: the EncryptedExtensions omit early_data and the
     undecryptable 0-RTT records are skipped (§2.3 / §4.2.10). *)
  fun clientOfferedEarlyData (st : core) =
    case #clientHello st of
        SOME ch =>
          List.exists (fn {extType, ...} => extType = TlsHandshake.extEarlyData)
                      (#extensions ch)
      | NONE => false

  (* DoS bound on how many bytes of rejected early data we skip (§4.2.10:
     a server ignores early data up to max_early_data_size). One record. *)
  val maxEarlyDataReject = 16384

  (* Handle one handshake message from the client: its Finished during the
     handshake (after an EndOfEarlyData, §4.5, which is skipped), KeyUpdate
     once connected. *)
  fun handleMessage (st : serverState, {msgType, body, raw}) : serverState * string list =
    let
      val c = #core st
      (* A message after which the keys change must end its record (§5.1). *)
      fun endsRecord () =
        if hsIsEmpty (#hsBuf st) then () else raise Fatal TlsAlert.UnexpectedMessage
    in
      case (#connected c, msgType) of
          (false, TlsHandshake.EndOfEarlyData) =>
            if clientOfferedEarlyData c then (st, [])
            else raise Fatal TlsAlert.UnexpectedMessage
        | (false, TlsHandshake.Finished) =>
            let
              val () = endsRecord ()
              (* Only after our own flight is the transcript complete. *)
              val () = if Option.isSome (#serverApProtect c) then ()
                       else raise Fatal TlsAlert.UnexpectedMessage
              val cfKey = TlsKeySchedule.finishedKey
                {secret = Secret.toBytes (Option.valOf (#clientHsSecret c))}
              val expected = TlsKeySchedule.finishedVerifyData
                {finishedKey = cfKey, transcript = #transcript c}
            in
              if Hmac.constantEq expected body
              then (withCore (st, markConnected (c, raw)), [])
              else raise Fatal TlsAlert.DecryptError
            end
        | (true, TlsHandshake.KeyUpdate) =>
            let
              val () = endsRecord ()
              val requested = keyUpdateRequested body
              val c' = rekeyClientRead c
            in
              if requested then
                let val (c'', record) = updateWriteKey c'
                in (withCore (st, c''), [record]) end
              else (withCore (st, c'), [])
            end
        | _ => raise Fatal TlsAlert.UnexpectedMessage
    end

  (* Add handshake bytes and handle every message they complete. *)
  fun feedHandshake (st : serverState, bytes) : serverState * string list =
    let
      fun drain (st : serverState, outs) =
        case hsTake (#hsBuf st) of
            (NONE, b) => (withHsBuf (st, b), outs)
          | (SOME m, b) =>
              let val (st', out) = handleMessage (withHsBuf (st, b), m)
              in drain (st', outs @ out) end
    in
      if bytes = "" then raise Fatal TlsAlert.UnexpectedMessage  (* §5.1 *)
      else drain (withHsBuf (st, hsPut (#hsBuf st, bytes)), [])
    end

  (* A received alert: a fatal one ends the connection, with its code as
     `error` and nothing sent back. *)
  fun handleAlert (st : serverState, body) =
    let fun stop code = (withCore (st, setError (#core st, code)), []) in
      case alertEffect body of
          Ignore => (st, [])
        | Closed => if #connected (#core st) then (st, []) else stop 0w0
        | Failed code => stop code
    end

  (* Handle one record: under the client HS key during the handshake, under
     the client app key once connected (application data is decrypted and
     dropped, since `step` returns only bytes to send).

     When the client offered (rejected) 0-RTT early_data, its Finished may be
     preceded by application_data records that the server cannot decrypt
     (they are under the client_early_traffic key). Those are skipped without
     advancing the read sequence, until the first record that does decrypt. *)
  fun handleRecord (st : serverState, ct, frag) : serverState * string list =
    let
      val c = #core st
      val reading =
        if #connected c then #clientApProtect c else #clientHsProtect c
    in
      case (ct, reading) of
          (TlsRecord.ChangeCipherSpec, _) =>
            (checkCcs (#connected c, frag); (st, []))
        | (TlsRecord.Alert, _) =>
            if #connected c then raise Fatal TlsAlert.UnexpectedMessage
            else handleAlert (st, frag)
        | (TlsRecord.ApplicationData, SOME prot) =>
            (case TlsRecordProtect.unprotect {state = prot, record = frag} of
                 NONE =>
                   (case (#connected c, clientOfferedEarlyData c, #skipped st) of
                        (false, true, SOME n) =>
                          let val n' = n + String.size frag in
                            if n' > maxEarlyDataReject
                            then raise Fatal TlsAlert.UnexpectedMessage
                            else (withSkipped (st, SOME n'), [])
                          end
                      | _ => raise Fatal TlsAlert.BadRecordMac)
               | SOME (inner, pt, prot') =>
                   let
                     val c' = withProtect (c,
                       if #connected c
                       then {clientHs = #clientHsProtect c, clientAp = SOME prot',
                             serverAp = #serverApProtect c}
                       else {clientHs = SOME prot', clientAp = #clientApProtect c,
                             serverAp = #serverApProtect c})
                     val st = withSkipped (withCore (st, c'), NONE)
                   in
                     case inner of
                         TlsRecord.Handshake => feedHandshake (st, pt)
                       | TlsRecord.Alert => handleAlert (st, pt)
                       | TlsRecord.ApplicationData =>
                           if #connected c andalso hsIsEmpty (#hsBuf st)
                           then (st, [])
                           else raise Fatal TlsAlert.UnexpectedMessage
                       | _ => raise Fatal TlsAlert.UnexpectedMessage
                   end)
        | _ => raise Fatal TlsAlert.UnexpectedMessage
    end

  datatype progress =
      NeedMore
    | Step of serverState * string list * int
    | Stop of TlsAlert.alertDescription

  fun step (st : serverState, input : string) : serverState * string list =
    let
      val buf = #inBuf st ^ input
      fun loop (st : serverState, pos, outs) =
        if Option.isSome (#errorAlert (#core st)) then (st, List.rev outs)
        else
          case ((case nextRecord (buf, pos) of
                     NONE => NeedMore
                   | SOME (ct, frag, pos') =>
                       let val (st', out) = handleRecord (st, ct, frag)
                       in Step (st', out, pos') end)
                handle Fatal desc => Stop desc
                     (* Backstop: never let malformed peer input crash `step`. *)
                     | _ => Stop TlsAlert.DecodeError) of
              NeedMore =>
                (withInBuf (st, String.extract (buf, pos, NONE)), List.rev outs)
            | Step (st', out, pos') => loop (st', pos', List.revAppend (out, outs))
            | Stop desc =>
                let val (st', record) = fail (st, desc)
                in (st', List.rev (record :: outs)) end
    in
      loop (st, 0, [])
    end

  fun error (st : serverState) : Word8.word option = #errorAlert (#core st)

  fun negotiatedCipherSuite (st : serverState) = #cipherSuite (#core st)
  local
    fun kivBytes NONE = NONE
      | kivBytes (SOME (k, iv)) = SOME (Secret.toBytes k, Secret.toBytes iv)
  in
    fun serverHandshakeKey (st : serverState) = kivBytes (#serverHandshakeKey (#core st))
    fun clientHandshakeKey (st : serverState) = kivBytes (#clientHandshakeKey (#core st))
    fun serverAppKey (st : serverState) = kivBytes (#serverAppKey (#core st))
    fun clientAppKey (st : serverState) = kivBytes (#clientAppKey (#core st))
  end
  fun transcript (st : serverState) = #transcript (#core st)
  fun isConnected (st : serverState) = #connected (#core st)

  (* ---- Track 1b: secure zeroing of server key material ---- *)
  (* In-place wipe of every reference-shared secret buffer the state holds,
     plus the old TlsRecordProtect key/iv buffers, then return the SAME state.
     The PSK ticket store belongs to the server, not to this connection, and
     is left alone (see clearTicketStore). Observable through every alias (see
     the client `zeroize` for the rationale). *)
  local
    fun wOpt NONE = () | wOpt (SOME s) = Secret.wipe s
    fun wKey NONE = () | wKey (SOME (k, iv)) = (Secret.wipe k; Secret.wipe iv)
    fun wProt NONE = () | wProt (SOME st) =
      (Secret.wipe (TlsRecordProtect.keySecret st);
       Secret.wipe (TlsRecordProtect.ivSecret st))
  in
    fun zeroize (st : serverState) : serverState =
      ( Secret.wipe (#x25519PrivateKey (#core st))
      ; Secret.wipe (#dhe (#core st))
      ; wOpt (#clientHsSecret (#core st))
      ; wOpt (#serverHsSecret (#core st))
      ; wOpt (#clientApSecret (#core st))
      ; wOpt (#serverApSecret (#core st))
      ; wKey (#serverHandshakeKey (#core st))
      ; wKey (#clientHandshakeKey (#core st))
      ; wKey (#serverAppKey (#core st))
      ; wKey (#clientAppKey (#core st))
      ; wProt (#clientHsProtect (#core st))
      ; wProt (#clientApProtect (#core st))
      ; wProt (#serverApProtect (#core st))
      ; wOpt (#psk st)
      ; wOpt (#resumptionSecret st)
      ; st )
  end

  fun zeroizeConfig (cfg : serverConfig) : serverConfig =
    { x25519PrivateKey = SecureZero.zeroString (#x25519PrivateKey cfg),
      p256PrivateKey =
        (case #p256PrivateKey cfg of
             NONE => NONE
           | SOME s => SOME (SecureZero.zeroString s)),
      serverRandom = #serverRandom cfg,
      cipherSuite = #cipherSuite cfg,
      legacySessionId = #legacySessionId cfg,
      extensions = #extensions cfg,
      certChain = #certChain cfg,
      rsaPrivateKeyDer = SecureZero.zeroString (#rsaPrivateKeyDer cfg),
      sigAlg = #sigAlg cfg,
      now = #now cfg,
      sigAlgs = #sigAlgs cfg }

  fun secretsForTest (st : serverState) : string list =
    let
      fun ofKey NONE = [] | ofKey (SOME (k, iv)) = [Secret.toBytes k, Secret.toBytes iv]
      fun ofOpt NONE = [] | ofOpt (SOME s) = [Secret.toBytes s]
    in
      [Secret.toBytes (#x25519PrivateKey (#core st)), Secret.toBytes (#dhe (#core st))]
      @ ofOpt (#clientHsSecret (#core st)) @ ofOpt (#serverHsSecret (#core st))
      @ ofOpt (#clientApSecret (#core st)) @ ofOpt (#serverApSecret (#core st))
      @ ofKey (#serverHandshakeKey (#core st)) @ ofKey (#clientHandshakeKey (#core st))
      @ ofKey (#serverAppKey (#core st)) @ ofKey (#clientAppKey (#core st))
      @ ofOpt (#psk st) @ ofOpt (#resumptionSecret st)
    end

  (* Test-only hooks into the PSK ticket store, so the zeroize suite can seed
     a resumption PSK and observe it wiped at teardown. *)
  fun storeTicketForTest (id, psk) =
    storeTicket {id = id, psk = Secret.fromString psk, limits = NONE}
  fun ticketStoreSecretsForTest () =
    List.map (fn {psk, ...} : ticket => Secret.toBytes psk) (!ticketStore)
end

structure Tls :> TLS =
struct
  structure TlsRecord      = TlsRecord
  structure TlsAlert       = TlsAlert
  structure TlsHandshake   = TlsHandshake
  structure TlsKeySchedule = TlsKeySchedule
  structure TlsClient      = TlsClient
  structure TlsServer      = TlsServer
end
