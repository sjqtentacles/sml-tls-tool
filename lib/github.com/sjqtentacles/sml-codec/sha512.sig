(* sha512.sig

   SHA-512 (RFC 6234 / FIPS 180-4). Operates on byte strings; returns the
   64-byte digest as raw bytes or as 128 lowercase hex characters. *)

signature SHA512 =
sig
  val digest    : string -> string   (* raw 64-byte digest *)
  val hexDigest : string -> string   (* 128-char lowercase hex *)

  (* The low 8 bytes of the length field in the padding of an n-byte message:
     8 * n, big-endian. Exposed so that lengths of 2^28 bytes and more can be
     tested without hashing that much. *)
  val lengthField : int -> string
end
