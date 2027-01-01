(* hash.sig

   The interface shared by every hash in this library (Sha1, Sha224, Sha256,
   Sha384, Sha512, Sha512_224, Sha512_256), so that code such as HMAC can be
   written once as a functor over HASH.

   A message can be hashed in one call (`digest`) or fed in pieces:

     final (update (update (init, "ab"), "c")) = digest "abc"

   A `ctx` is an immutable value. `update` returns a new context and leaves
   its argument usable, so a context holding a common prefix can be kept and
   continued in several directions. *)

signature HASH =
sig
  (* Hash state: chaining value, at most one partial block, bytes so far. *)
  type ctx
  (* The context of the empty message. *)
  val init   : ctx
  (* Append bytes. `update (c, "")` is `c`. *)
  val update : ctx * string -> ctx
  (* Same, for a slice of a byte vector. *)
  val updateBytes : ctx * Word8VectorSlice.slice -> ctx
  (* Raw digest of everything fed so far; the context stays usable. *)
  val final  : ctx -> string

  (* Raw digest of a whole message: `final (update (init, s))`. *)
  val digest      : string -> string
  (* Same, from and to byte vectors. *)
  val digestBytes : Word8Vector.vector -> Word8Vector.vector
  (* Digest as lowercase hex, two characters per byte. *)
  val hexDigest   : string -> string

  (* Bytes per compression block (64, or 128 for the SHA-512 family). *)
  val blockSize  : int
  (* Bytes in a digest. *)
  val digestSize : int
end
