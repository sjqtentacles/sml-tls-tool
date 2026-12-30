(* testcredentials.sig

   The self-signed certificate for "localhost", and its RSA key, that this
   tool's own server presents. The same bytes are in test/credentials/.

   The key is public: it is in this repository. A client that trusts this
   certificate can be fooled by anyone, so trust it only in local tests. *)

signature TEST_CREDENTIALS =
sig
  val certificateDer : string
  val privateKeyDer : string    (* PKCS#8 *)
end
