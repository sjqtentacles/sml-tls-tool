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
    in fromVec v end

  (* Optional differential config from the environment:
       TLS_TRUST_DER  path to the DER-encoded trust anchor
       TLS_INSECURE   1: do not check the server's certificate
       TLS_NOW        unix time to check validity at, instead of the clock
       TLS_SNI        SNI host_name / RFC 6125 match name override *)
  datatype trust = Check of string list | Insecure
  fun envTrust () =
    case (OS.Process.getEnv "TLS_TRUST_DER", OS.Process.getEnv "TLS_INSECURE") of
        (SOME p, NONE) =>
          Check [readFileBytes p handle _ => raise Shim ("cannot read " ^ p)]
      | (NONE, SOME "1") => Insecure
      | (NONE, NONE) =>
          raise Shim "no trusted certificate: set TLS_TRUST_DER to a DER file, \
                     \or TLS_INSECURE=1 to accept any server"
      | (SOME _, SOME _) => raise Shim "set only one of TLS_TRUST_DER and TLS_INSECURE"
      | (NONE, SOME _) => raise Shim "TLS_INSECURE can only be 1"

  (* The time for the validity check. IntInf and a fixed 32-bit bound, so that
     both compilers do the same: a time that does not fit gives 0, at which no
     certificate is valid. *)
  fun envNow () =
    let
      val n = case OS.Process.getEnv "TLS_NOW" of
                  SOME s => Option.getOpt (IntInf.fromString s, 0)
                | NONE => Time.toSeconds (Time.now ())
    in if n >= ~2147483648 andalso n <= 2147483647 then IntInf.toInt n else 0 end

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
      val trust = envTrust ()
      val cfg : TlsClient.clientConfig = {
        x25519PrivateKey = x25519PrivateKey,
        p256PrivateKey   = NONE,
        clientRandom     = clientRandom,
        legacySessionId  = legacySessionId,
        cipherSuites     = cipherSuites,
        extensions       = [],
        serverName       = (case OS.Process.getEnv "TLS_SNI" of
                                SOME s => s | NONE => host),
        trustStore       = (case trust of Check anchors => anchors | Insecure => []),
        now              = envNow (),
        (* all that the library can verify *)
        sigAlgs          = []
      }
      val start =
        case trust of
            Check _ => HandshakePump.startClient
          | Insecure =>
              (TextIO.output (TextIO.stdErr, "WARNING: TLS_INSECURE=1: the server's \
                                             \certificate is NOT checked\n");
               HandshakePump.startClientInsecure)
      val (client, hello) = start cfg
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
        certChain        = [TestCredentials.certificateDer],
        rsaPrivateKeyDer = TestCredentials.privateKeyDer,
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
