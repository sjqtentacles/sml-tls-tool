(* aes.sig — AES block cipher (FIPS 197) + modes of operation. *)

signature AES_BLOCK =
sig
  type key

  (* Raised by this library when an argument has the wrong length: which one
     ("key", "block", "iv" or "input") and its size in bytes. *)
  exception BadLength of string * int

  val keySize   : key -> int
  val expand128 : string -> key
  val expand192 : string -> key
  val expand256 : string -> key
  (* Picks the cipher by key length: 16, 24 or 32 bytes. *)
  val expand    : string -> key
  val encrypt   : key -> string -> string
  val decrypt   : key -> string -> string
end

(* encrypt key iv plaintext, decrypt key iv ciphertext. Raises
   AesBlock.BadLength unless the key is 16, 24 or 32 bytes, the IV is 16 bytes
   (ECB ignores its IV argument), and, for ECB and CBC, which do not pad, the
   input is a multiple of 16 bytes. *)
signature AES_MODE =
sig
  val encrypt : string -> string -> string -> string
  val decrypt : string -> string -> string -> string
end

(* seal key iv aad plaintext, open' key iv aad sealed. The IV may have any
   non-zero length; 12 bytes is the usual choice. Raises AesBlock.BadLength on
   an empty IV or a bad key length. *)
signature AES_GCM =
sig
  val seal  : string -> string -> string -> string -> string
  val open' : string -> string -> string -> string -> string option
end
