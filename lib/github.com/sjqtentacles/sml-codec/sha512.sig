(* sha512.sig

   SHA-512 (RFC 6234 / FIPS 180-4). Operates on byte strings; returns the
   64-byte digest as raw bytes or as 128 lowercase hex characters, in one call
   or incrementally (see hash.sig for `init`, `update`, `final` and the
   byte-vector entry points). *)

signature SHA512 =
sig
  (* digest    : string -> string   raw 64-byte digest
     hexDigest : string -> string   128-char lowercase hex
     blockSize = 128, digestSize = 64 *)
  include HASH

  (* The low 8 bytes of the length field in the padding of an n-byte message:
     8 * n, big-endian. It is produced by the same code that `final` pads
     with, and is exposed so that lengths of 2^28 bytes and more can be
     tested without hashing that much. *)
  val lengthField : int -> string
end
