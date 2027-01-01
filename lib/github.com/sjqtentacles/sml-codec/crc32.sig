(* crc32.sig

   CRC-32 (ISO 3309 / used by zlib, gzip, PNG). Reflected polynomial
   0xEDB88320, initial value 0xFFFFFFFF, final XOR 0xFFFFFFFF.

   Data can be checksummed in one call (`crc`) or in pieces:

     finish (update (update (init, "1234"), "56789")) = crc "123456789"

   As in zlib, the running value is at every point the CRC-32 of the bytes
   fed so far, so it can be read, stored or passed to `combine` at any
   time. *)

signature CRC32 =
sig
  (* CRC-32 of a byte string as a 32-bit word. *)
  val crc     : string -> Word32.word
  (* Same, formatted as 8 lowercase hex digits. *)
  val crcHex  : string -> string
  (* Same as `crc`, for a byte vector. *)
  val crcBytes : Word8Vector.vector -> Word32.word

  (* The CRC-32 of no bytes, 0: the value to start `update` from. *)
  val init   : Word32.word
  (* `update (crc a, b) = crc (a ^ b)`. *)
  val update : Word32.word * string -> Word32.word
  (* Ends an init/update chain. The running value is already the CRC, so
     this returns its argument; it is here so that code reads the same as
     with other checksums. *)
  val finish : Word32.word -> Word32.word

  (* `combine (crc a, crc b, size b) = crc (a ^ b)`, without the bytes of
     either (zlib's crc32_combine), in time logarithmic in the length.
     Raises Domain if the length is negative. *)
  val combine : Word32.word * Word32.word * int -> Word32.word

  (* The 4 bytes of a CRC, most significant first (PNG) or least
     significant first (gzip, zip). *)
  val toBytesBE : Word32.word -> string
  val toBytesLE : Word32.word -> string
end
