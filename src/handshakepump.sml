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

  (* ---- client ----

     [state] is the client before the server's encrypted flight, and [flight]
     the records of that flight received so far. TlsClient.step does not carry
     a partial flight from one call to the next, so each new record re-runs it
     from [state] over the whole flight. *)
  type client = { state : TlsClient.clientState, flight : string
                , framer : RecordFramer.t, received : int }

  fun startClient cfg =
    let val (st, hello) = TlsClient.startHandshake cfg
    in ({state = st, flight = "", framer = RecordFramer.empty, received = 0}, hello)
    end

  (* A handshake message longer than one record leaves its record full: 16384
     octets, the inner type and the tag. Until the rest of it arrives, [step]
     calls the cut-off message a decode error. *)
  val decodeError = TlsAlert.alertDescriptionToByte TlsAlert.DecodeError
  fun fullRecord record = String.size record >= 5 + 16384 + 1 + 16

  (* A server may send one right after a HelloRetryRequest. It means nothing in
     TLS 1.3 (RFC 8446 5), and [step] skips it only inside the flight. *)
  fun isChangeCipherSpec record = String.isPrefix "\020" record

  fun feedClient (c : client, bytes) =
    let
      fun client (state, flight, framer, received) =
        {state = state, flight = flight, framer = framer, received = received}
      fun fail why = (c, [], Failed why)
      fun go (records, framer, received) =
        let
          fun loop ([], state, flight, out) =
                (client (state, flight, framer, received), out, NeedMore)
            | loop (r :: rest, state, flight, out) =
                if isChangeCipherSpec r
                   andalso not (Option.isSome (TlsClient.serverHandshakeKey state))
                then loop (rest, state, flight, out)
                else
                let
                  val inFlight = Option.isSome (TlsClient.serverHandshakeKey state)
                  val input = if inFlight then flight ^ r else r
                  val (state', toSend) = TlsClient.step (state, input)
                in
                  if TlsClient.isConnected state' then
                    (client (state', "", framer, received), out @ toSend, Done)
                  else
                    case TlsClient.error state' of
                        SOME w =>
                          if inFlight andalso w = decodeError
                             andalso (not (List.null rest) orelse fullRecord r)
                          then loop (rest, state, input, out)
                          else (client (state', "", framer, received), out @ toSend,
                                Failed ("client error " ^ alertText w))
                      | NONE =>
                          if inFlight then loop (rest, state, input, out @ toSend)
                          else loop (rest, state', "", out @ toSend)
                end
        in loop (records, #state c, #flight c, []) end
    in framed (#framer c, #received c, bytes, fail, go) end

  (* ---- server ---- *)

  datatype phase =
      AwaitHello of TlsServer.serverConfig
    | AwaitFinished of TlsServer.serverState

  type server = { phase : phase, framer : RecordFramer.t, received : int }

  fun startServer cfg =
    {phase = AwaitHello cfg, framer = RecordFramer.empty, received = 0}

  exception Hello of string

  (* The ClientHello record in; ServerHello and the encrypted flight out. *)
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
    in (SOME st2, [hello, flight]) end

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
                       loop (rest, AwaitFinished st, out @ toSend)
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
