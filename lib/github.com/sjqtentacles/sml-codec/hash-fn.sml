(* hash-fn.sml

   The part every Merkle-Damgard hash here shares: buffering input into
   blocks, the final padding (0x80, zeros, big-endian bit length) and the
   byte-vector and hex wrappers. A hash supplies its chaining state and its
   compression function, which reads one block straight out of a string.

   Internal to sml-codec: use the structures built from it (Sha1, Sha256,
   ...), not this functor. *)

functor CodecHashFn
  (H : sig
     type state
     val iv : state
     (* Bytes per block. *)
     val blockSize : int
     (* Bytes in the trailing length field: 8, or 16 for 128-byte blocks. *)
     val lengthSize : int
     val digestSize : int
     (* Absorb the block at s[off .. off + blockSize - 1]. *)
     val compress : state * string * int -> state
     (* The digest bytes, already truncated to digestSize. *)
     val output : state -> string
   end) :>
  sig
    include HASH
    (* The length field that `final` appends to an n-byte message: 8 * n as
       lengthSize big-endian bytes. Not part of HASH; Sha512.lengthField is
       built on it so that the tests can check lengths too long to hash. *)
    val lengthBytes : IntInf.int -> string
  end =
struct
  (* buf holds the bytes not yet compressed: always fewer than a block. *)
  type ctx = {st : H.state, buf : string, len : IntInf.int}

  val blockSize = H.blockSize
  val digestSize = H.digestSize

  val init : ctx = {st = H.iv, buf = "", len = 0}

  fun update (c as {st, buf, len} : ctx, s : string) : ctx =
    let
      val n = String.size s
      val bl = String.size buf
    in
      if n = 0 then c
      else if n < blockSize - bl then
        {st = st, buf = buf ^ s, len = len + IntInf.fromInt n}
      else
        let
          (* complete the pending block first, if there is one *)
          val (st, off) =
            if bl = 0 then (st, 0)
            else
              let val take = blockSize - bl
              in (H.compress (st, buf ^ String.substring (s, 0, take), 0), take) end
          fun blocks (st, off) =
            if n - off >= blockSize
            then blocks (H.compress (st, s, off), off + blockSize)
            else (st, off)
          val (st, off) = blocks (st, off)
        in
          {st = st, buf = String.extract (s, off, NONE),
           len = len + IntInf.fromInt n}
        end
    end

  fun updateBytes (c, sl) = update (c, Byte.unpackStringVec sl)

  fun lengthBytes (len : IntInf.int) : string =
    let
      val bitLen : IntInf.int = len * 8
      fun lenByte i =
        Char.chr (IntInf.toInt (IntInf.andb
          (IntInf.~>> (bitLen, Word.fromInt (8 * (H.lengthSize - 1 - i))), 0xFF)))
    in
      CharVector.tabulate (H.lengthSize, lenByte)
    end

  fun final ({st, buf, len} : ctx) : string =
    let
      val used = (String.size buf + 1 + H.lengthSize) mod blockSize
      val nzero = if used = 0 then 0 else blockSize - used
      val tail =
        String.concat
          [ buf, String.str (Char.chr 0x80)
          , CharVector.tabulate (nzero, fn _ => Char.chr 0)
          , lengthBytes len ]
      val st = H.compress (st, tail, 0)
      val st = if String.size tail > blockSize
               then H.compress (st, tail, blockSize) else st
    in
      H.output st
    end

  fun digest s = final (update (init, s))

  fun digestBytes v = Byte.stringToBytes (digest (Byte.bytesToString v))

  val hexDigits = "0123456789abcdef"
  fun hex s =
    CharVector.tabulate (2 * String.size s, fn i =>
      let val b = Char.ord (String.sub (s, i div 2))
      in String.sub (hexDigits, if i mod 2 = 0 then b div 16 else b mod 16) end)

  fun hexDigest s = hex (digest s)
end
