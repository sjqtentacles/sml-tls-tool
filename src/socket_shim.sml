(* socket_shim.sml

   IMPURE / quarantined TCP driver around the pure sml-tls library.

   Philosophy mirrors sml-httpc-tool: keep ALL protocol logic in the pure
   core (sml-tls). This file only owns byte transport: open a socket,
   feed received bytes to `TlsClient.step` / `TlsServer.step` (through the
   pure HandshakePump), send back the bytes the state machine returns. No
   protocol decisions here. *)

structure SocketShim :> SOCKET_SHIM =
struct
  exception Shim of string

  (* string <-> Word8Vector for the socket API; see bytevec.sig. *)
  val toVec = ByteVec.toVec
  val fromVec = ByteVec.fromVec

  fun resolve host =
    case NetHostDB.getByName host of
        SOME e => NetHostDB.addr e
      | NONE => raise Shim ("cannot resolve host: " ^ host)

  (* Read a whole file as a 1-char-per-byte string (for DER trust anchors). *)
  fun readFileBytes path =
    let
      val ins = BinIO.openIn path
      val v = BinIO.inputAll ins
      val () = BinIO.closeIn ins
    in
      CharVector.tabulate (Word8Vector.length v, fn i =>
        Char.chr (Word8.toInt (Word8Vector.sub (v, i))))
    end

  (* Optional differential config from the environment:
       TLS_TRUST_DER  path to a DER-encoded trust anchor (added to trustStore)
       TLS_SNI        SNI host_name / RFC 6125 match name override *)
  fun envTrustStore () =
    case OS.Process.getEnv "TLS_TRUST_DER" of
        NONE => []
      | SOME p => [readFileBytes p handle _ => raise Shim ("cannot read " ^ p)]

  (* Send all of `s`; one sendVec may take only part of it. *)
  fun sendBytes (sock, s) =
    let
      fun loop slice =
        if Word8VectorSlice.length slice = 0 then ()
        else loop (Word8VectorSlice.subslice (slice, Socket.sendVec (sock, slice), NONE))
    in loop (Word8VectorSlice.full (toVec s)) end

  (* Receive chunks and give them to `feed` (HandshakePump.feedClient or
     feedServer), sending back what it returns, until the handshake is done.
     Raises Shim when it fails or the peer closes first. *)
  fun pump {sock, feed, state, dbg} =
    let
      val chunk = Socket.recvVec (sock, 65536)
      val n = Word8Vector.length chunk
    in
      if n = 0 then raise Shim "peer closed before handshake completed"
      else
        let
          val (state', toSend, progress) = feed (state, fromVec chunk)
        in
          dbg ("step: recv=" ^ Int.toString n
               ^ " toSend=" ^ Int.toString (List.length toSend));
          case progress of
              HandshakePump.Failed why =>
                (* The peer may be gone already; report why, not that. *)
                (List.app (fn b => sendBytes (sock, b)) toSend handle _ => ();
                 raise Shim why)
            | HandshakePump.Done =>
                (List.app (fn b => sendBytes (sock, b)) toSend; dbg "CONNECTED")
            | HandshakePump.NeedMore =>
                (List.app (fn b => sendBytes (sock, b)) toSend;
                 pump {sock = sock, feed = feed, state = state', dbg = dbg})
        end
    end

  fun debugLine s =
    if OS.Process.getEnv "TLS_DEBUG" <> NONE
    then TextIO.output (TextIO.stdErr, s ^ "\n") else ()

  fun connectTo (host, port) =
    let
      val addr = INetSock.toAddr (resolve host, port)
      val sock = INetSock.TCP.socket ()
      val () = Socket.connect (sock, addr)
        handle e => (Socket.close sock; raise Shim ("connect failed: " ^ exnMessage e))
    in sock end

  (* Run `drive` on `sock` and close it either way. *)
  fun closing (sock, drive) =
    (drive () handle e => (Socket.close sock; raise e); Socket.close sock)

  (* The client handshake on a connected socket; `preamble` is sent first. *)
  fun runClient (sock, preamble)
                {host, port = _ : int, x25519PrivateKey, clientRandom,
                 legacySessionId, cipherSuites} =
    let
      val cfg : TlsClient.clientConfig = {
        x25519PrivateKey = x25519PrivateKey,
        p256PrivateKey   = NONE,
        clientRandom     = clientRandom,
        legacySessionId  = legacySessionId,
        cipherSuites     = cipherSuites,
        extensions       = [],
        serverName       = (case OS.Process.getEnv "TLS_SNI" of
                                SOME s => s | NONE => host),
        trustStore       = envTrustStore (),
        (* Parse TLS_NOW via IntInf + fixed 32-bit bound: an oversized value
           yields the default 0 rather than raising Overflow under MLton's
           32-bit int (Poly/ML's 63-bit int would accept it) -- identical on
           both compilers. *)
        now              = (case Option.mapPartial IntInf.fromString
                                   (OS.Process.getEnv "TLS_NOW") of
                                SOME n => if n >= ~2147483648 andalso n <= 2147483647
                                          then IntInf.toInt n else 0
                              | NONE => 0),
        sigAlgs          = [TlsHandshake.sigRsaPssRsaSha256]
      }
      val (client, hello) = HandshakePump.startClient cfg
        handle e => raise Shim ("startHandshake: " ^ exnMessage e)
    in
      sendBytes (sock, preamble ^ hello);
      pump {sock = sock, feed = HandshakePump.feedClient, state = client,
            dbg = debugLine}
    end

  (* The server handshake on a connected socket; `preamble` is sent first. *)
  fun runServer (sock, preamble)
                {port = _ : int, x25519PrivateKey, serverRandom, cipherSuite} =
    let
      val cfg : TlsServer.serverConfig = {
        x25519PrivateKey = x25519PrivateKey,
        p256PrivateKey   = NONE,
        serverRandom     = serverRandom,
        cipherSuite      = cipherSuite,
        legacySessionId  = "",
        extensions       = [],
        certChain        = [],
        rsaPrivateKeyDer = "",
        sigAlg           = TlsHandshake.sigRsaPssRsaSha256,
        now              = 0,
        sigAlgs          = []
      }
    in
      sendBytes (sock, preamble);
      pump {sock = sock, feed = HandshakePump.feedServer,
            state = HandshakePump.startServer cfg, dbg = debugLine}
    end

  fun clientHandshakeWith preamble args =
    let val sock = connectTo (#host args, #port args)
    in closing (sock, fn () => runClient (sock, preamble) args) end

  fun clientHandshake args = clientHandshakeWith "" args

  fun serverHandshake args =
    let
      val listen = INetSock.TCP.socket ()
      val () = Socket.bind (listen, INetSock.any (#port args))
      val () = Socket.listen (listen, 1)
      val (sock, _) = Socket.accept listen
        handle e => (Socket.close listen; raise Shim ("accept: " ^ exnMessage e))
      val () = Socket.close listen
    in closing (sock, fn () => runServer (sock, "") args) end

  fun serverHandshakeDialing {host, preamble} args =
    let val sock = connectTo (host, #port args)
    in closing (sock, fn () => runServer (sock, preamble) args) end
end
