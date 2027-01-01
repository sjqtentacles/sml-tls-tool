(* hmac.sig

   HMAC (RFC 2104) over SHA-1, SHA-256 and SHA-512. Operates on byte strings;
   returns the raw MAC or its lowercase hex form. These are the `HmacSha1`,
   `HmacSha256` and `HmacSha512` instances of `HmacFn` (below) under their
   original names; use the instances for `truncated`, or `HmacFn` for another
   hash.

   This file holds three signatures: HMAC_HASH and HMAC_FN for the functor,
   then HMAC. They share one file (and hmac.sml holds the functor, its
   instances and `Hmac`) so that a build which lists this library's files one
   by one needs no new entry. *)


(* Generic HMAC (RFC 2104) over any hash function that works on byte strings.
   `HmacFn` turns a hash description into a MAC, so a sibling library can add
   HMAC over SHA-224/384, RIPEMD-160, BLAKE2b and so on without editing this
   one (`Sha384` stands for a hash supplied by the caller; none is vendored
   here):

     structure HmacSha384 = HmacFn (struct
       val digest     = Sha384.digest
       val blockSize  = 128
       val digestSize = 48
     end) *)

signature HMAC_HASH =
sig
  (* The hash: message bytes -> raw digest bytes. *)
  val digest     : string -> string
  (* Input block size in bytes, the B of RFC 2104 (64 for SHA-1 and SHA-256,
     128 for SHA-512). *)
  val blockSize  : int
  (* Digest size in bytes, the L of RFC 2104. Both sizes are trusted, not
     checked: they must be the hash's real sizes, with digestSize <=
     blockSize, or `mac` and `truncated` raise Basis exceptions. *)
  val digestSize : int
end

signature HMAC_FN =
sig
  (* Raised by `truncated` for a length outside 1..digestSize. The same
     exception for every instance (it is `HmacCommon.InvalidLength`). *)
  exception InvalidLength of string

  val blockSize  : int
  val digestSize : int

  (* mac key message -> raw MAC of digestSize bytes. *)
  val mac    : string -> string -> string
  (* Lowercase hex of `mac`. *)
  val macHex : string -> string -> string

  (* keyed key -> a MAC function for that key. The key is hashed/padded and
     both pad blocks are built once, when `keyed key` is evaluated, so
     `val f = keyed key` followed by many `f message` calls does that work
     once. `keyed key message = mac key message` for every input. *)
  val keyed : string -> string -> string

  (* truncated n key message -> the leftmost n bytes of `mac key message`
     (RFC 2104 section 5). Raises InvalidLength unless 1 <= n <= digestSize.
     RFC 2104 recommends n of at least half the digest size and at least 10
     bytes; that is advice to the caller and is not enforced. *)
  val truncated : int -> string -> string -> string

  (* True iff `tag` is exactly `mac key message`, compared with
     `HmacCommon.constantEq`. A tag of any other length is false, so a
     truncated tag does not verify. *)
  val verify : {key : string, message : string, tag : string} -> bool
end

signature HMAC =
sig
  (* hmacSha1 key message -> raw 20-byte MAC *)
  val hmacSha1      : string -> string -> string
  val hmacSha1Hex   : string -> string -> string

  (* hmacSha256 key message -> raw 32-byte MAC *)
  val hmacSha256    : string -> string -> string
  val hmacSha256Hex : string -> string -> string

  (* hmacSha512 key message -> raw 64-byte MAC *)
  val hmacSha512    : string -> string -> string
  val hmacSha512Hex : string -> string -> string

  (* keyedSha256 key -> a MAC function for that key, with the key block and
     both pads prepared once. `keyedSha256 key message = hmacSha256 key
     message`; bind `val f = keyedSha256 key` when one key signs many
     messages (PBKDF2 does). *)
  val keyedSha1   : string -> string -> string
  val keyedSha256 : string -> string -> string
  val keyedSha512 : string -> string -> string

  (* True iff `tag` is the full raw MAC of `message` under `key`, compared
     with `constantEq`. A tag of the wrong length, a truncated one included,
     is false. *)
  val verifySha1   : {key : string, message : string, tag : string} -> bool
  val verifySha256 : {key : string, message : string, tag : string} -> bool
  val verifySha512 : {key : string, message : string, tag : string} -> bool

  (* Equality of two byte strings that is meant to take the same time
     wherever the first difference is. Returns false at once for differing
     lengths, so the length is not hidden. For equal lengths every byte is
     read and the differences are OR-ed together with no early exit; this is
     best effort, since neither compiler promises to keep the code free of
     data-dependent timing. *)
  val constantEq : string -> string -> bool
end
