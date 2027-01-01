(* base16.sig

   Lowercase/uppercase hexadecimal (RFC 4648 Base16) encoding and decoding
   of byte strings. Decoding is case-insensitive and rejects odd-length or
   non-hex input.

   RFC 4648 Base16 is uppercase: `encodeUpper` produces it. `encode` is the
   lowercase form that digests and checksums are usually printed in. *)

signature BASE16 =
sig
  (* Why a decoder rejected its input. Shared with Base64 (the same type).
     Offsets are byte offsets into the input, from 0.
       BadChar (i, c)  c, at offset i, is not in the alphabet
       BadLength n     an input of n characters cannot be a whole encoding
       BadPadding i    Base64 only: the '=' at offset i is misplaced, surplus
                       or not allowed (or the trailing run starting at i is)
       NonCanonical    Base64 strict decoders only: the unused low bits of
                       the last character are not zero *)
  datatype error =
      BadChar of int * char
    | BadLength of int
    | BadPadding of int
    | NonCanonical
  datatype 'a result = Ok of 'a | Err of error

  (* One line of English for an error, e.g. for a log or an exception. *)
  val errorMessage : error -> string

  (* Encode each byte as two lowercase hex digits. *)
  val encode  : string -> string
  (* Encode using uppercase hex digits. *)
  val encodeUpper : string -> string
  (* Decode hex text to bytes. NONE on odd length or a non-hex character. *)
  val decode  : string -> string option
  (* Same as `decode`, saying what was wrong: the first non-hex character
     if there is one (BadChar), otherwise the odd length (BadLength). *)
  val decodeResult : string -> string result

  (* `encode` and `decode` for byte vectors. *)
  val encodeBytes : Word8Vector.vector -> string
  val decodeBytes : string -> Word8Vector.vector option
end
