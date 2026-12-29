(* test.sml -- sml-tls-tool.
 *
 * This is an IMPURE, quarantined harness repo (real sockets, subprocesses,
 * AFL stdin) -- see README.md. Its only genuinely pure, deterministic
 * surface is the transport-adjacent code it owns: byte<->vector conversion
 * (ByteVec), BoGo command-line flag parsing (BogoArgs), record framing
 * (RecordFramer) and the handshake pump (HandshakePump), run here client
 * against server in memory. The TLS protocol logic itself is tested in the
 * pure sml-tls core. *)

structure Tests =
struct
  open Harness

  fun runByteVec () =
    let
      val () = section "ByteVec: round-trip"
      val () = check "empty string round-trips"
        (ByteVec.fromVec (ByteVec.toVec "") = "")
      val () = check "ASCII string round-trips"
        (ByteVec.fromVec (ByteVec.toVec "hello, TLS") = "hello, TLS")
      (* All 256 byte values in one string, exercising both directions. *)
      val allBytes = String.implode (List.tabulate (256, Char.chr))
      val () = check "all 256 byte values round-trip"
        (ByteVec.fromVec (ByteVec.toVec allBytes) = allBytes)

      val () = section "ByteVec: explicit encoding"
      val () = checkInt "toVec length matches string size"
        (5, Word8Vector.length (ByteVec.toVec "abcde"))
      val () = check "toVec \"AB\" = [0x41, 0x42]"
        (ByteVec.toVec "AB" = Word8Vector.fromList [0wx41, 0wx42])
      val () = check "toVec of NUL/high byte"
        (ByteVec.toVec "\000\255" = Word8Vector.fromList [0wx00, 0wxFF])
      val () = check "fromVec [0x41, 0x42] = \"AB\""
        (ByteVec.fromVec (Word8Vector.fromList [0wx41, 0wx42]) = "AB")
      val () = check "fromVec empty vector = empty string"
        (ByteVec.fromVec (Word8Vector.fromList []) = "")
    in () end

  fun runParseVersion () =
    let
      val () = section "BogoArgs.parseVersion"
      val () = check "TLS1.3 -> 0x0304"
        (BogoArgs.parseVersion "TLS1.3" = 0wx0304)
      val () = check "TLS1.2 -> 0x0303"
        (BogoArgs.parseVersion "TLS1.2" = 0wx0303)
      val () = check "TLS1.1 -> 0x0302"
        (BogoArgs.parseVersion "TLS1.1" = 0wx0302)
      val () = check "TLS1 -> 0x0301"
        (BogoArgs.parseVersion "TLS1" = 0wx0301)
      val () = checkRaises "unknown version string raises BadArg"
        (fn () => BogoArgs.parseVersion "SSL3.0")
      val () = checkRaises "empty version string raises BadArg"
        (fn () => BogoArgs.parseVersion "")
    in () end

  fun runParseArgs () =
    let
      val () = section "BogoArgs.parseArgs: defaults"
      val d = BogoArgs.parseArgs []
      val () = check "default role is Client"
        (#role d = BogoArgs.Client)
      val () = checkInt "default port is 0" (0, #port d)
      val () = check "default minVersion is NONE" (#minVersion d = NONE)
      val () = check "default expectHandshakeSuccess is false"
        (not (#expectHandshakeSuccess d))
      val () = check "default rest is []" (#rest d = [])

      val () = section "BogoArgs.parseArgs: role"
      val () = check "-server sets role Server"
        (#role (BogoArgs.parseArgs ["-server"]) = BogoArgs.Server)
      val () = check "-client sets role Client"
        (#role (BogoArgs.parseArgs ["-client"]) = BogoArgs.Client)
      val () = check "later role flag wins over earlier"
        (#role (BogoArgs.parseArgs ["-server", "-client"]) = BogoArgs.Client)

      val () = section "BogoArgs.parseArgs: -port"
      val () = checkInt "-port 4433 sets port"
        (4433, #port (BogoArgs.parseArgs ["-port", "4433"]))
      val () = checkInt "-port 0 is accepted"
        (0, #port (BogoArgs.parseArgs ["-port", "0"]))
      val () = checkInt "-port 65535 is accepted"
        (65535, #port (BogoArgs.parseArgs ["-port", "65535"]))
      val () = List.app
        (fn p => checkRaises ("-port " ^ p ^ " raises BadArg")
           (fn () => BogoArgs.parseArgs ["-port", p]))
        ["65536", "2147483647", "2147483648", "99999999999", "44x3", " 443", "+443", "~1", ""]
      val () = check "parsePort" (List.map BogoArgs.parsePort ["443", "0", "65536", "44x3", ""]
        = [SOME 443, SOME 0, NONE, NONE, NONE])
      val () = checkRaises "-port negative raises BadArg"
        (fn () => BogoArgs.parseArgs ["-port", "-1"])
      val () = checkRaises "-port non-numeric raises BadArg"
        (fn () => BogoArgs.parseArgs ["-port", "not-a-port"])

      val () = section "BogoArgs.parseArgs: versions"
      val v1 = BogoArgs.parseArgs ["-min-version", "TLS1.2", "-max-version", "TLS1.3"]
      val () = check "-min-version wires to parseVersion"
        (#minVersion v1 = SOME 0wx0303)
      val () = check "-max-version wires to parseVersion"
        (#maxVersion v1 = SOME 0wx0304)
      val () = checkRaises "-min-version with a bad version string raises BadArg"
        (fn () => BogoArgs.parseArgs ["-min-version", "bogus"])

      val () = section "BogoArgs.parseArgs: expectations"
      val () = check "-expect-handshake-success sets the flag"
        (#expectHandshakeSuccess (BogoArgs.parseArgs ["-expect-handshake-success"]))
      val v2 = BogoArgs.parseArgs ["-expect-.*-error", "alert=40"]
      val () = check "-expect-.*-error is not a flag, so it is stashed"
        (#rest v2 = ["alert=40", "-expect-.*-error"])
      val v3 = BogoArgs.parseArgs ["-expect-msg", "hello"]
      val () = check "-expect-msg captures its value"
        (#expectMsg v3 = SOME "hello")

      val () = section "BogoArgs.parseArgs: unrecognised flags"
      val v4 = BogoArgs.parseArgs ["-cipher", "TLS_AES_128_GCM_SHA256"]
      val () = check "unknown flag and its value are both stashed into rest"
        (#rest v4 = ["TLS_AES_128_GCM_SHA256", "-cipher"])
      val () = check "a bare unknown flag alone is stashed"
        (#rest (BogoArgs.parseArgs ["-shim-writes-first"]) = ["-shim-writes-first"])

      val () = section "BogoArgs.parseArgs: a realistic full BoGo invocation"
      val full = BogoArgs.parseArgs
        ["-server", "-port", "34567", "-min-version", "TLS1.3",
         "-max-version", "TLS1.3", "-expect-handshake-success",
         "-cipher", "TLS_AES_128_GCM_SHA256"]
      val () = check "role" (#role full = BogoArgs.Server)
      val () = checkInt "port" (34567, #port full)
      val () = check "minVersion" (#minVersion full = SOME 0wx0304)
      val () = check "maxVersion" (#maxVersion full = SOME 0wx0304)
      val () = check "expectHandshakeSuccess" (#expectHandshakeSuccess full)
      val () = check "unrecognised -cipher + value stashed, in encounter order reversed"
        (#rest full = ["TLS_AES_128_GCM_SHA256", "-cipher"])
    in () end

  fun raisesBadArg args =
    (ignore (BogoArgs.parseArgs args); false) handle BogoArgs.BadArg _ => true | _ => false

  fun runMissingValues () =
    let
      val () = section "BogoArgs.parseArgs: flags with no value"
      val () = check "-port last" (raisesBadArg ["-server", "-port"])
      val () = check "-min-version last" (raisesBadArg ["-min-version"])
      val () = check "-max-version last" (raisesBadArg ["-max-version"])
      val () = check "-expect-msg last" (raisesBadArg ["-port", "1", "-expect-msg"])
      val () = check "an unknown flag last is still stashed"
        (#rest (BogoArgs.parseArgs ["-server", "-async"]) = ["-async"])
    in () end

  fun runUnsupported () =
    let
      val () = section "BogoArgs.unsupported"
      fun flags args = BogoArgs.unsupported (BogoArgs.parseArgs args)
      val () = check "no flags" (flags [] = [])
      val () = check "every recognised flag"
        (flags ["-server", "-client", "-port", "1", "-min-version", "TLS1.3",
                "-max-version", "TLS1.3", "-expect-handshake-success",
                "-expect-msg", "m", "-shim-id", "7"] = [])
      val () = check "unknown flags and values in order"
        (flags ["-client", "-advertise-alpn", "x", "-port", "1", "-async"]
         = ["-advertise-alpn", "x", "-async"])
      val () = check "-shim-id between unknown flags"
        (flags ["-async", "-shim-id", "7", "-ipv6"] = ["-async", "-ipv6"])
      val () = check "-is-handshaker-supported"
        (flags ["-is-handshaker-supported"] = ["-is-handshaker-supported"])
      val () = check "-shim-id with no value" (flags ["-shim-id"] = ["-shim-id"])
    in () end

  fun runShimId () =
    let
      val () = section "BogoArgs.shimIdPreamble"
      fun preamble args = BogoArgs.shimIdPreamble (BogoArgs.parseArgs args)
      fun bad v = (ignore (preamble ["-shim-id", v]); false)
                  handle BogoArgs.BadArg _ => true | _ => false
      val () = check "no -shim-id, nothing to write" (preamble ["-server"] = "")
      val () = check "258 is 02 01 00 00 00 00 00 00"
        (preamble ["-server", "-port", "9", "-shim-id", "258", "-async"]
         = "\002\001\000\000\000\000\000\000")
      val () = check "0" (preamble ["-shim-id", "0"] = "\000\000\000\000\000\000\000\000")
      val () = check "2^64 - 1"
        (preamble ["-shim-id", "18446744073709551615"]
         = "\255\255\255\255\255\255\255\255")
      val () = check "2^64 raises BadArg" (bad "18446744073709551616")
      val () = check "trailing garbage raises BadArg" (bad "7x")
    in () end

  fun runFramer () =
    let
      val () = section "RecordFramer"
      fun feedAll chunks =
        let fun go ([], fr, out) = (out, fr)
              | go (c :: cs, fr, out) =
                  let val (rs, fr') = RecordFramer.feed (fr, c)
                  in go (cs, fr', out @ rs) end
        in #1 (go (chunks, RecordFramer.empty, [])) end
      val a = "\022\003\003\000\003abc" and b = "\023\003\003\000\000"
      val () = checkStringList "one whole record" ([a], feedAll [a])
      val () = checkStringList "two records in one chunk" ([a, b], feedAll [a ^ b])
      val () = checkStringList "one octet at a time"
        ([a, b], feedAll (List.map String.str (String.explode (a ^ b))))
      val () = checkStringList "an unfinished record is held back"
        ([a], feedAll [a ^ String.substring (a, 0, 7)])
      val () = checkStringList "nothing in, nothing out" ([], feedAll [""])
      fun body n = "\023\003\003" ^ String.str (Char.chr (n div 256))
                   ^ String.str (Char.chr (n mod 256)) ^ CharVector.tabulate (n, fn _ => #"x")
      val () = check "a 16640-octet body is accepted" (feedAll [body 16640] = [body 16640])
      val () = checkRaises "a 16641-octet body is rejected" (fn () => feedAll [body 16641])
    in () end

  (* ---- both ends of a handshake, in memory ---- *)

  val key = CharVector.tabulate (32, fn _ => #"\000")
  val random = CharVector.tabulate (32, Char.chr)

  val clientConfig : TlsClient.clientConfig =
    { x25519PrivateKey = key, p256PrivateKey = NONE, clientRandom = random
    , legacySessionId = "", cipherSuites = [TlsHandshake.suiteTlsAes128GcmSha256]
    , extensions = [], serverName = "localhost"
    , trustStore = [TestCredentials.certificateDer], now = 1800000000, sigAlgs = [] }
  fun serverConfig certChain : TlsServer.serverConfig =
    { x25519PrivateKey = key, p256PrivateKey = NONE, serverRandom = random
    , cipherSuite = TlsHandshake.suiteTlsAes128GcmSha256, legacySessionId = ""
    , extensions = [], certChain = certChain
    , rsaPrivateKeyDer = TestCredentials.privateKeyDer
    , sigAlg = TlsHandshake.sigRsaPssRsaSha256, now = 0, sigAlgs = [] }

  fun chunks n s =
    if String.size s <= n then [s]
    else String.substring (s, 0, n) :: chunks n (String.extract (s, n, NONE))

  fun show HandshakePump.NeedMore = "NeedMore"
    | show HandshakePump.Done = "Done"
    | show (HandshakePump.Failed why) = "Failed " ^ why

  (* Feed chunks until the side stops asking for more. *)
  fun feedAll feed (side, cs) =
    let
      fun go ([], side, out, last) = (side, String.concat out, last)
        | go (c :: rest, side, out, _) =
            case feed (side, c) of
                (side, toSend, HandshakePump.NeedMore) =>
                  go (rest, side, out @ toSend, HandshakePump.NeedMore)
              | (side, toSend, last) => (side, String.concat (out @ toSend), last)
    in go (cs, side, [], HandshakePump.NeedMore) end

  (* Run a whole handshake with every stream cut into [n]-octet chunks. *)
  val chain = [TestCredentials.certificateDer]
  fun handshakeFrom (client, hello) (certChain, n) =
    let
      val (server, flight, s1) =
        feedAll HandshakePump.feedServer
          (HandshakePump.startServer (serverConfig certChain), chunks n hello)
      val (_, finished, c1) =
        feedAll HandshakePump.feedClient (client, chunks n flight)
      val (_, _, s2) = feedAll HandshakePump.feedServer (server, chunks n finished)
    in [show s1, show c1, show s2] end
  fun handshake args = handshakeFrom (HandshakePump.startClient clientConfig) args

  fun runPump () =
    let
      val () = section "HandshakePump"
      val both = ["NeedMore", "Done", "Done"]
      val () = checkStringList "both sides connect, whole flights" (both, handshake (chain, 65536))
      val () = checkStringList "one octet at a time" (both, handshake (chain, 1))
      val () = checkStringList "3-octet chunks" (both, handshake (chain, 3))
      val () = checkStringList "100-octet chunks" (both, handshake (chain, 100))

      val (client, hello) = HandshakePump.startClient clientConfig
      val start = HandshakePump.startServer (serverConfig chain)
      val (server, flight, _) = feedAll HandshakePump.feedServer (start, [hello])
      val records = #1 (RecordFramer.feed (RecordFramer.empty, flight))
      val () = checkInt "the server answers with ServerHello and four more records"
        (5, List.length records)
      fun client' cs = show (#3 (feedAll HandshakePump.feedClient (client, cs)))
      val () = checkString "one record at a time" ("Done", client' records)
      val () = checkString "records after the server Finished are left alone"
        ("Done", client' [flight ^ "\023\003\003\000\020aaaaaaaaaaaaaaaaaaaa"])
      val () = checkString "a corrupted flight fails with bad_record_mac"
        ("Failed client error alert=14",
         client' [hd records, "\023\003\003\000\020aaaaaaaaaaaaaaaaaaaa"])

      (* a HelloRetryRequest for secp256r1, then ChangeCipherSpec *)
      val retry = TlsRecord.encodePlaintext
        { contentType = TlsRecord.Handshake
        , fragment = TlsHandshake.encodeMessage
            { msgType = TlsHandshake.ServerHello
            , body = TlsHandshake.encodeServerHello
                { legacyVersion = 0wx0303, random = TlsHandshake.helloRetryRequestRandom
                , legacySessionId = "", cipherSuite = TlsHandshake.suiteTlsAes128GcmSha256
                , legacyCompression = 0w0
                , extensions =
                    [ {extType = TlsHandshake.extSupportedVersions, data = "\003\004"}
                    , {extType = TlsHandshake.extKeyShare, data = "\000\023"} ] } } }
      val changeCipherSpec = "\020\003\003\000\001\001"
      val (p256Client, _) = HandshakePump.startClient
        { x25519PrivateKey = key, p256PrivateKey = SOME (CharVector.tabulate (32, fn _ => #"\001"))
        , clientRandom = random, legacySessionId = ""
        , cipherSuites = [TlsHandshake.suiteTlsAes128GcmSha256], extensions = []
        , serverName = "localhost", trustStore = chain, now = 1800000000
        , sigAlgs = [TlsHandshake.sigRsaPssRsaSha256] }
      fun retried cs =
        let val (_, out, last) = feedAll HandshakePump.feedClient (p256Client, cs)
        in show last ^ (if String.isPrefix "\022\003" out then ", ClientHello2 sent" else "") end
      val () = checkString "HelloRetryRequest and ChangeCipherSpec in one chunk"
        ("NeedMore, ClientHello2 sent", retried [retry ^ changeCipherSpec])
      val () = checkString "HelloRetryRequest and ChangeCipherSpec apart"
        ("NeedMore, ClientHello2 sent", retried [retry, changeCipherSpec])

      fun server' (s, cs) = show (#3 (feedAll HandshakePump.feedServer (s, cs)))
      val () = checkString "a bad client Finished fails with bad_record_mac"
        ("Failed server error alert=14",
         server' (server, ["\023\003\003\000\020aaaaaaaaaaaaaaaaaaaa"]))
      val () = checkString "part of a ClientHello waits for the rest"
        ("NeedMore", server' (start, [String.substring (hello, 0, 3)]))
      val () = checkString "a first record that is not a ClientHello fails"
        ("Failed malformed ClientHello", server' (start, ["\022\003\003\000\002hi"]))
      val () = checkString "an oversized record fails"
        ("Failed record too long", server' (start, ["\022\003\003\255\255"]))
      val ccs = "\020\003\003\000\001\001"
      val () = checkString "endless records before Finished hit the byte limit"
        ("Failed too many bytes before the handshake completed",
         server' (server, List.tabulate (1100, fn _ =>
           String.concat (List.tabulate (200, fn _ => ccs)))))
    in () end

  fun runCertificates () =
    let
      val () = section "Certificates"
      fun file name =
        let
          val ins = BinIO.openIn ("test/credentials/" ^ name)
          val s = ByteVec.fromVec (BinIO.inputAll ins)
          val () = BinIO.closeIn ins
        in s end
      fun fromPem name = List.map #der (Pem.decode (file name))
      val () = checkStringList "the built-in certificate is test/credentials/cert.*"
        ([file "cert.der", file "cert.der"], TestCredentials.certificateDer :: fromPem "cert.pem")
      val () = checkStringList "the built-in key is test/credentials/key.pem"
        ([TestCredentials.privateKeyDer], fromPem "key.pem")

      fun with' {trust, name} : TlsClient.clientConfig =
        { x25519PrivateKey = key, p256PrivateKey = NONE, clientRandom = random
        , legacySessionId = "", cipherSuites = [TlsHandshake.suiteTlsAes128GcmSha256]
        , extensions = [], serverName = name, trustStore = trust
        , now = 1800000000, sigAlgs = [] }
      fun client start cfg = List.nth (handshakeFrom (start (with' cfg)) (chain, 65536), 1)
      val () = checkString "no trusted certificate: unknown_ca"
        ("Failed client error alert=30",
         client HandshakePump.startClient {trust = [], name = "localhost"})
      val () = checkString "another name: unrecognized_name"
        ("Failed client error alert=70",
         client HandshakePump.startClient {trust = chain, name = "example.com"})
      val () = checkString "the insecure client accepts both"
        ("Done", client HandshakePump.startClientInsecure {trust = [], name = "example.com"})

      (* A server that cannot answer says so at once, with an alert. *)
      val (_, hello) = HandshakePump.startClient clientConfig
      val (_, out, last) = feedAll HandshakePump.feedServer
        (HandshakePump.startServer (serverConfig []), [hello])
      val () = checkString "a server without a certificate fails with internal_error"
        ("Failed server error alert=50", show last)
      val () = checkBool "and sends more than its ServerHello"
        (true, List.length (#1 (RecordFramer.feed (RecordFramer.empty, out))) = 2)
    in () end

  fun run () =
    ( runByteVec ()
    ; runParseVersion ()
    ; runParseArgs ()
    ; runMissingValues ()
    ; runUnsupported ()
    ; runShimId ()
    ; runFramer ()
    ; runPump ()
    ; runCertificates ()
    ; Harness.run ()
    )
end
