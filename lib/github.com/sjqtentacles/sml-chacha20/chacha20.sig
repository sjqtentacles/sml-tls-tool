(* chacha20.sig
   ChaCha20-Poly1305 authenticated encryption (RFC 8439).

   Every function raises `Length` when a key is not 32 bytes or a nonce is not
   12 bytes (24 for XChaCha20Poly1305, 16 for its `hchacha20`). It is the same
   exception in all four structures. `open'` returns NONE only when
   authentication fails. *)

signature CHACHA20 =
sig
  exception Length of string
  val block   : string -> string -> Word32.word -> string
  val encrypt : string -> string -> string -> string
  val decrypt : string -> string -> string -> string
end

signature POLY1305 =
sig
  exception Length of string
  val mac    : string -> string -> string
  val macHex : string -> string -> string
end

signature CHACHA20_POLY1305 =
sig
  exception Length of string
  val seal  : string -> string -> string -> string -> string
  val open' : string -> string -> string -> string -> string option
end
