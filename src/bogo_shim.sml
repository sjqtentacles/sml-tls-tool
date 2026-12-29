(* bogo_shim.sml

   BoGo (BoringSSL) test-runner shim for sml-tls.

   BoGo is a Go program that drives TLS implementations through a shim.
   The shim is a binary the runner spawns with `-shim-path`. The runner
   sends commands to the shim's stdin and reads responses from stdout:

     - The shim is invoked with command-line args describing the test:
         -server / -client   role
         -port N              TCP port to connect to (loopback), in both roles
         -shim-id N           sent as 8 little-endian bytes before any TLS
         -expect-handshake-success   expected outcome
         -min-version / -max-version  TLS version bounds
         -cipher ...          cipher selection
         -is-handshaker-supported    asks for "Yes" or "No" on stdout
         ... many more; we recognise a starter subset, and exit 89 when any
         other flag is given, which tells the runner that the test needs
         something this shim does not implement.
     - The shim performs the TLS handshake over a real TCP socket (the
       runner wires a loopback port).
     - On success, the shim exits 0; on failure, exits non-zero. A test
       that wants a failure is judged by the runner, from the exit status
       and stderr: no flag tells the shim to expect one.

   PORTING.md: https://boringssl.googlesource.com/boringssl/+/master/ssl/test/PORTING.md

   Status: starter subset. We implement the basic 1-RTT handshake test
   path (client and server) and parse a small subset of flags. This
   compiles NOW; actual handshake success is the J2 gate. *)

structure BogoShim :> BOGO_SHIM =
struct
  (* Flag parsing is pure and lives in BogoArgs (see bogoargs.sig); this
     structure only drives the handshake and the stdio/exit-code contract. *)
  open BogoArgs

  (* ---- handshake driver ----

     The runner listens on the loopback port it assigns, and the shim
     connects to that port in both TLS roles, writing its -shim-id first. The actual TLS handshake runs through the pure sml-tls
     state machine via SocketShim. *)
  fun doHandshake (a : args) =
    let
      val preamble = shimIdPreamble a
      val key = String.implode (List.tabulate (32, fn _ => #"\000"))
      val rnd = String.implode (List.tabulate (32, fn i => Char.chr (i mod 256)))
    in
      case #role a of
          Client =>
            SocketShim.clientHandshakeWith preamble
              {host = "127.0.0.1", port = #port a,
               x25519PrivateKey = key, clientRandom = rnd,
               legacySessionId = "",
               cipherSuites = [TlsHandshake.suiteTlsAes128GcmSha256]}
        | Server =>
            SocketShim.serverHandshakeDialing
              {host = "127.0.0.1", preamble = preamble}
              {port = #port a, x25519PrivateKey = key, serverRandom = rnd,
               cipherSuite = TlsHandshake.suiteTlsAes128GcmSha256}
    end

  (* The runner's exit status for "not implemented". *)
  val unimplemented : Word8.word = 0w89

  fun main () =
    let
      val args = CommandLine.arguments ()
      val a = parseArgs args handle BadArg m =>
                (TextIO.output (TextIO.stdErr, "bogo-shim: " ^ m ^ "\n");
                 OS.Process.exit OS.Process.failure)
    in
      (case unsupported a of
           [] => doHandshake a
         | ["-is-handshaker-supported"] => print "No\n"
         | flags =>
             (TextIO.output (TextIO.stdErr,
                "bogo-shim: unsupported: " ^ String.concatWith " " flags ^ "\n");
              Posix.Process.exit unimplemented);
       OS.Process.exit OS.Process.success)
      handle e =>
        (TextIO.output (TextIO.stdErr,
           "bogo-shim: " ^ (case e of SocketShim.Shim m => m | _ => exnMessage e)
           ^ "\n");
         OS.Process.exit OS.Process.failure)
    end
end
