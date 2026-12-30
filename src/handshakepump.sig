(* handshakepump.sig

   Pure driving of a TlsClient or TlsServer handshake from received bytes that
   may be cut anywhere. SocketShim moves the bytes; this module turns them into
   whole records, calls the state machine and reports how far it got. It owns
   no protocol logic. *)

signature HANDSHAKE_PUMP =
sig
  datatype progress =
      NeedMore            (* send the output, then receive and feed again *)
    | Done                (* send the output; the handshake is complete *)
    | Failed of string    (* send the output (an alert, if any), then give up *)

  type client
  (* The new client and the ClientHello record to send. May raise whatever
     TlsClient.startHandshake raises. *)
  val startClient : TlsClient.clientConfig -> client * string
  (* The same without checking the server's certificate chain or name. *)
  val startClientInsecure : TlsClient.clientConfig -> client * string
  val feedClient : client * string -> client * string list * progress

  type server
  (* A server waiting for its ClientHello. *)
  val startServer : TlsServer.serverConfig -> server
  val feedServer : server * string -> server * string list * progress
end
