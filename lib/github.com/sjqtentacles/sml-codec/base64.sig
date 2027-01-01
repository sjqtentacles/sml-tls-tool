(* base64.sig

   RFC 4648 Base64 encoding/decoding of byte strings. Standard alphabet
   (`A-Za-z0-9+/`) with `=` padding by default; a URL-safe variant
   (`-` and `_`, no padding) is also provided. Decoding tolerates either
   alphabet and optional padding, and rejects other stray characters.

   Three decoders, from lenient to exact:

     decode        either alphabet (even mixed), padding optional, unused
                   bits ignored: one payload has many accepted spellings
     decodeStrict  accepts exactly the output of `encode`
     decodeUrl     accepts exactly the output of `encodeUrl`

   Use a strict one wherever the text itself is compared, signed or used as
   a key (tokens, signatures, cache keys). Each has a `...Result` form that
   says why the input was rejected. *)

signature BASE64 =
sig
  (* Why a decoder rejected its input; the same types as Base16.error and
     Base16.result, which document the constructors. *)
  datatype error = datatype Base16.error
  datatype result = datatype Base16.result

  (* Standard alphabet, with '=' padding. *)
  val encode    : string -> string
  (* URL-safe alphabet ('-' '_'), no padding. *)
  val encodeUrl : string -> string
  (* URL-safe alphabet with '=' padding (RFC 4648 section 5 as written). *)
  val encodeUrlPadded : string -> string
  (* MIME form (RFC 2045 section 6.8): `encode`, cut into lines of at most
     76 characters, every line including the last ended by CR LF. The empty
     string encodes to "". *)
  val encodeMime : string -> string

  (* Decode standard or URL-safe Base64 (padding optional). NONE on a stray
     character, a structurally invalid length, or misplaced padding: '=' may
     only be the one or two characters that complete the last group of four. *)
  val decode    : string -> string option
  (* Standard alphabet only, padding required (so the length is a multiple
     of 4), unused bits zero: `decodeStrict s = SOME b` exactly when
     `s = encode b`. *)
  val decodeStrict : string -> string option
  (* URL-safe alphabet only, no padding, unused bits zero:
     `decodeUrl s = SOME b` exactly when `s = encodeUrl b`. *)
  val decodeUrl : string -> string option
  (* MIME form: drops every CR, LF, space and tab, then `decodeStrict`.
     Line lengths are not checked. *)
  val decodeMime : string -> string option

  (* The decoders above, saying what was wrong. Checks run in this order and
     the first failure is reported:
       1. characters before the trailing '=' run, left to right:
          BadPadding i for a '=', BadChar (i, c) for anything else outside
          the decoder's alphabet;
       2. the trailing '=' run, starting at offset i: BadPadding i when it is
          longer than 2, or does not complete a group of four (`decode`), or
          is present at all (`decodeUrl`);
       3. BadLength n, n the input length: a single leftover character, or
          for `decodeStrict` any length that is not a multiple of 4;
       4. NonCanonical (strict decoders only). *)
  val decodeResult       : string -> string result
  val decodeStrictResult : string -> string result
  val decodeUrlResult    : string -> string result
  (* Same text as Base16.errorMessage. *)
  val errorMessage : error -> string

  (* Characters produced for n bytes: by `encode` and `encodeUrlPadded` when
     `padded` is true, by `encodeUrl` when false. Raises Domain if n < 0 and
     Overflow if the answer does not fit in an int. *)
  val encodedLength : {padded : bool} -> int -> int
  (* Bytes that `decode` would return, from the length of the input and the
     position of its '=' characters alone; no other character is examined.
     NONE exactly when the input has a '=' that `decode` cannot accept (one
     before the trailing run, or a trailing run that `decodeResult` would
     report as BadPadding) or a length it cannot accept (BadLength).
     So if `decode s = SOME b` then `decodedLength s = SOME (size b)`, and
     if `decodedLength s = SOME n` then `decode s` is either NONE, for a
     character outside both alphabets, or n bytes. *)
  val decodedLength : string -> int option

  (* `encode` and `decode` for byte vectors. *)
  val encodeBytes : Word8Vector.vector -> string
  val decodeBytes : string -> Word8Vector.vector option
end
