(* sha256.sig

   SHA-256 (RFC 6234 / FIPS 180-4). Operates on byte strings; returns the
   32-byte digest as raw bytes or as 64 lowercase hex characters, in one call
   or incrementally (see hash.sig for `init`, `update`, `final` and the
   byte-vector entry points). *)

signature SHA256 =
sig
  (* digest    : string -> string   raw 32-byte digest
     hexDigest : string -> string   64-char lowercase hex
     blockSize = 64, digestSize = 32 *)
  include HASH
end
