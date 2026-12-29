(* bogoargs.sig

   Pure parsing of the BoGo (BoringSSL test-runner) shim command-line flags.
   BoGo invokes the shim binary with flags like `-server -port 1234
   -expect-handshake-success`; this module owns only that parsing, no I/O.
   See PORTING.md: https://boringssl.googlesource.com/boringssl/+/master/ssl/test/PORTING.md *)

signature BOGO_ARGS =
sig
  exception BadArg of string

  datatype role = Client | Server

  type args = {
    role : role,
    port : int,
    minVersion : Word16.word option,
    maxVersion : Word16.word option,
    expectHandshakeSuccess : bool,
    expectMsg : string option,
    rest : string list          (* unrecognised flags, in reverse order *)
  }

  val defaultArgs : args

  (* Parse a full argv (as from CommandLine.arguments ()) into an args
     record. Raises BadArg on a -port that parsePort rejects, an unknown
     -*-version, or a -port, -*-version or -expect-msg with no value after it. An
     unrecognised flag (and any following bare token) is not an error -- it
     is stashed into `rest`, since BoGo passes many flags this shim does not
     yet act on; see `unsupported`. *)
  val parseArgs : string list -> args

  (* A TCP port: digits only, 0 to 65535. NONE for anything else. *)
  val parsePort : string -> int option

  (* The octets a shim must write before its first TLS byte: the value of
     `-shim-id`, a 64-bit unsigned integer, in little-endian order. "" when
     the flag was not given. Raises BadArg when the value is not one. *)
  val shimIdPreamble : args -> string

  (* The stashed flags and values in the order given, without `-shim-id` and
     its value. When this is not empty the test needs something the shim does
     not do, and running it would give a meaningless result. *)
  val unsupported : args -> string list

  (* Map a BoGo version string ("TLS1".."TLS1.3") to the two-byte TLS
     version word. Raises BadArg on an unrecognised string. *)
  val parseVersion : string -> Word16.word
end
