(* sha1.sig

   SHA-1 (RFC 3174 / FIPS 180-1). Operates on byte strings; returns the
   20-byte digest as raw bytes or as 40 lowercase hex characters, in one call
   or incrementally (see hash.sig for `init`, `update`, `final` and the
   byte-vector entry points). *)

signature SHA1 =
sig
  (* digest    : string -> string   raw 20-byte digest
     hexDigest : string -> string   40-character lowercase hex digest
     blockSize = 64, digestSize = 20 *)
  include HASH
end
