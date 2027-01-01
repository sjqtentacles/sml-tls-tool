(* crc32.sml *)

structure Crc32 :> CRC32 =
struct
  val andb = Word32.andb
  val xorb = Word32.xorb
  infix 5 andb
  infix 4 xorb
  fun >> (a, b) = Word32.>> (a, b)
  infix 6 >>

  val poly : Word32.word = 0wxEDB88320

  (* Precompute the 256-entry lookup table once. *)
  val table : Word32.word vector =
    Vector.tabulate (256, fn n =>
      let
        fun step (c, k : int) =
          if k = 0 then c
          else
            let
              val c' = if (c andb 0w1) <> 0w0
                       then poly xorb (c >> 0w1)
                       else c >> 0w1
            in step (c', k - 1) end
      in
        step (Word32.fromInt n, 8)
      end)

  val init : Word32.word = 0w0

  (* The running value is kept finalised (as zlib does): undo the final XOR,
     run the table over the new bytes, and redo it. *)
  fun update (c0 : Word32.word, s) =
    let
      fun upd (c, byte) =
        let
          val idx = Word32.toInt ((c xorb Word32.fromInt (Char.ord byte)) andb 0wxFF)
        in
          Vector.sub (table, idx) xorb (c >> 0w8)
        end
      val final = CharVector.foldl (fn (ch, acc) => upd (acc, ch)) (c0 xorb 0wxFFFFFFFF) s
    in
      final xorb 0wxFFFFFFFF
    end

  fun finish (c : Word32.word) = c

  fun crc s = update (init, s)

  fun crcBytes v = crc (Byte.bytesToString v)

  fun crcHex s =
    let val w = crc s
    in String.map Char.toLower (StringCvt.padLeft #"0" 8 (Word32.fmt StringCvt.HEX w)) end

  (* combine: appending n zero bytes to a message is a linear map on its CRC
     register over GF(2). A map is a 32-entry vector, entry i being the image
     of bit i; squaring a map doubles the number of zero bytes it stands
     for, so n zero bytes cost about 32 * log2 n word operations. *)
  fun times (m : Word32.word vector, v : Word32.word) : Word32.word =
    let
      fun go (i, v, acc) =
        if v = 0w0 then acc
        else go (i + 1, v >> 0w1,
                 if (v andb 0w1) <> 0w0 then acc xorb Vector.sub (m, i) else acc)
    in
      go (0, v, 0w0)
    end

  fun square (m : Word32.word vector) : Word32.word vector =
    Vector.map (fn col => times (m, col)) m

  (* one zero bit: shift right, folding the polynomial in for bit 0 *)
  val zeroBit : Word32.word vector =
    Vector.tabulate (32, fn i =>
      if i = 0 then poly else Word32.<< (0w1, Word.fromInt (i - 1)))
  val zeroByte = square (square (square zeroBit))

  fun combine (crc1 : Word32.word, crc2 : Word32.word, len2 : int) =
    if len2 < 0 then raise Domain
    else
      let
        fun go (n, m, c) =
          if n = 0 then c
          else go (n div 2, if n div 2 = 0 then m else square m,
                   if n mod 2 = 1 then times (m, c) else c)
      in
        go (len2, zeroByte, crc1) xorb crc2
      end

  fun byteAt (w : Word32.word, shift : int) =
    Char.chr (Word32.toInt ((w >> Word.fromInt shift) andb 0wxFF))
  fun toBytesBE w = String.implode (List.map (fn sh => byteAt (w, sh)) [24, 16, 8, 0])
  fun toBytesLE w = String.implode (List.map (fn sh => byteAt (w, sh)) [0, 8, 16, 24])
end
