structure HandshakePump :> HANDSHAKE_PUMP =
struct
  datatype progress = NeedMore | Done | Failed of string

  (* Most bytes either side accepts before the handshake completes. *)
  val maxBytes = 1048576

  fun alertText w = "alert=" ^ Word8.toString w

  (* Feed [bytes] to [framer] and hand the complete records to [k]. *)
  fun framed (framer, received, bytes, fail, k) =
    if String.size bytes > maxBytes - received
    then fail "too many bytes before the handshake completed"
    else
      (case SOME (RecordFramer.feed (framer, bytes))
            handle RecordFramer.Framer _ => NONE of
           NONE => fail "record too long"
         | SOME (records, framer') =>
             k (records, framer', received + String.size bytes))

  (* ---- client ---- *)

  type client = { state : TlsClient.clientState
                , framer : RecordFramer.t, received : int }

  fun started (st, hello) =
    ({state = st, framer = RecordFramer.empty, received = 0}, hello)
  fun startClient cfg = started (TlsClient.startHandshake cfg)
  fun startClientInsecure cfg = started (TlsClient.startHandshakeInsecure cfg)

  fun feedClient (c : client, bytes) =
    let
      fun fail why = (c, [], Failed why)
      fun go (records, framer, received) =
        let
          fun client state = {state = state, framer = framer, received = received}
          fun loop ([], state, out) = (client state, out, NeedMore)
            | loop (r :: rest, state, out) =
                let
                  val (state', toSend) = TlsClient.step (state, r)
                  val out = out @ toSend
                in
                  case TlsClient.error state' of
                      SOME w => (client state', out, Failed ("client error " ^ alertText w))
                    | NONE =>
                        if TlsClient.isConnected state' then (client state', out, Done)
                        else loop (rest, state', out)
                end
        in loop (records, #state c, []) end
    in framed (#framer c, #received c, bytes, fail, go) end

  (* ---- server ---- *)

  datatype phase =
      AwaitHello of TlsServer.serverConfig
    | AwaitFinished of TlsServer.serverState

  type server = { phase : phase, framer : RecordFramer.t, received : int }

  fun startServer cfg =
    {phase = AwaitHello cfg, framer = RecordFramer.empty, received = 0}

  exception Hello of string

  (* The ClientHello record in; ServerHello and the encrypted flight out, or an
     alert and a state in error. *)
  fun answerHello (cfg, record) =
    let
      val frag =
        case TlsRecord.decodePlaintext record of
            NONE => raise Hello "malformed record from client"
          | SOME (r, _) => #fragment r
      val body =
        case TlsHandshake.decodeMessage frag of
            NONE => raise Hello "malformed ClientHello"
          | SOME ({msgType = TlsHandshake.ClientHello, body}, "") => body
          | _ => raise Hello "expected ClientHello"
      val (st1, hello) =
        TlsServer.produceServerHello (TlsServer.receiveClientHello body, cfg)
      val (st2, flight) = TlsServer.produceServerFlight (st1, cfg)
    in (SOME st2, List.filter (fn s => s <> "") [hello, flight]) end

  fun feedServer (s : server, bytes) =
    let
      fun fail why = (s, [], Failed why)
      fun go (records, framer, received) =
        let
          fun server phase = {phase = phase, framer = framer, received = received}
          fun loop ([], phase, out) = (server phase, out, NeedMore)
            | loop (r :: rest, phase as AwaitHello cfg, out) =
                (case (answerHello (cfg, r), "")
                      handle Hello why => ((NONE, []), why)
                           | e => ((NONE, []), "ClientHello: " ^ exnMessage e) of
                     ((SOME st, toSend), _) =>
                       (case TlsServer.error st of
                            SOME w => (server (AwaitFinished st), out @ toSend,
                                       Failed ("server error " ^ alertText w))
                          | NONE => loop (rest, AwaitFinished st, out @ toSend))
                   | ((NONE, _), why) => (server phase, out, Failed why))
            | loop (r :: rest, AwaitFinished st, out) =
                let
                  val (st', toSend) = TlsServer.step (st, r)
                  val out = out @ toSend
                  val s' = server (AwaitFinished st')
                in
                  if TlsServer.isConnected st' then (s', out, Done)
                  else
                    case TlsServer.error st' of
                        SOME w => (s', out, Failed ("server error " ^ alertText w))
                      | NONE => loop (rest, AwaitFinished st', out)
                end
        in loop (records, #phase s, []) end
    in framed (#framer s, #received s, bytes, fail, go) end
end
