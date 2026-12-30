(* socket_shim.sig

   IMPURE / quarantined: real TCP sockets. This is the differential-testing
   transport for the pure sml-tls library; it owns NO protocol logic, only
   byte transport. Drives `TlsClient.step` / `TlsServer.step` over a real
   TCP connection.

   This is the foundation for all differential testing against real TLS
   endpoints (openssl s_server/s_client, tlsfuzzer, BoGo). *)

signature SOCKET_SHIM =
sig
  exception Shim of string

  (* Drive a TlsClient handshake against a remote TLS server at
     `host:port`. Sends the ClientHello produced by `startHandshake`,
     then pumps bytes between the socket and `TlsClient.step` until
     either the client reaches `Connected` or the peer closes.

     The server's certificate is checked against the DER certificate in the file
     that the environment variable TLS_TRUST_DER names. Without that variable
     nothing is sent and `Shim` is raised, unless TLS_INSECURE=1 asks for no
     check; a warning on stderr then says so.

     Returns when the client reaches `Connected`, raises `Shim` on any
     transport or protocol failure. *)
  val clientHandshake :
    { host : string, port : int,
      x25519PrivateKey : string,
      clientRandom : string,
      legacySessionId : string,
      cipherSuites : Word16.word list } -> unit

  (* As clientHandshake, but send `preamble` before the first TLS byte. *)
  val clientHandshakeWith :
    string ->
    { host : string, port : int,
      x25519PrivateKey : string,
      clientRandom : string,
      legacySessionId : string,
      cipherSuites : Word16.word list } -> unit

  (* Listen on `port`, accept one connection, and drive a TlsServer
     handshake against the connecting peer. Uses the supplied server
     config (key, random, cipher suite) and the certificate of TestCredentials.
     Returns when the server reaches
     `Connected`; raises `Shim` on a fatal alert, on a malformed record, or
     when the peer closes first. *)
  val serverHandshake :
    { port : int,
      x25519PrivateKey : string,
      serverRandom : string,
      cipherSuite : Word16.word } -> unit

  (* As serverHandshake, but reach the peer by connecting to `host:port`, and
     send `preamble` before the first TLS byte. This is how a BoGo shim plays
     the server: the runner owns the listening socket in both roles. *)
  val serverHandshakeDialing :
    { host : string, preamble : string } ->
    { port : int,
      x25519PrivateKey : string,
      serverRandom : string,
      cipherSuite : Word16.word } -> unit
end
