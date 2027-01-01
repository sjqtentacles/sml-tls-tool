(* sha1.sml

   Straightforward SHA-1 over a byte string. All arithmetic is on
   Word32.word, which is exactly 32 bits, so the usual wrap-around is
   automatic. Buffering, padding and the incremental interface come from
   CodecHashFn (hash-fn.sml), which tracks the message length as an IntInf
   to support inputs beyond 2^29 bytes. *)

structure Sha1 :> SHA1 =
struct
  type w = Word32.word
  val andb = Word32.andb
  val orb  = Word32.orb
  val xorb = Word32.xorb
  infix andb orb xorb
  fun << (a, b) = Word32.<< (a, b)
  fun >> (a, b) = Word32.>> (a, b)
  infix << >>

  fun notb w = Word32.xorb (w, 0wxFFFFFFFF)

  fun rotl (w, n : int) =
    (w << Word.fromInt n) orb (w >> Word.fromInt (32 - n))

  (* Big-endian 32-bit word at byte offset i of s. *)
  fun word (s, i : int) =
    let fun b (k : int) = Word32.fromInt (Char.ord (String.sub (s, i + k)))
    in (b 0 << 0w24) orb (b 1 << 0w16) orb (b 2 << 0w8) orb (b 3) end

  (* Absorb the 64-byte block at s[off ..]. *)
  fun processBlock ((h0,h1,h2,h3,h4), s, off) =
    let
      val w = Array.array (80, 0w0 : Word32.word)
      fun load (i : int) =
        if i >= 16 then ()
        else (Array.update (w, i, word (s, off + 4 * i)); load (i + 1))
      val () = load 0
      fun extend (i : int) =
        if i >= 80 then ()
        else
          (Array.update (w, i,
             rotl (Array.sub (w, i-3) xorb Array.sub (w, i-8)
                   xorb Array.sub (w, i-14) xorb Array.sub (w, i-16), 1));
           extend (i + 1))
      val () = extend 16

      fun round (i : int, a, b, c, d, e) =
        if i >= 80 then (a, b, c, d, e)
        else
          let
            val (f, k) =
              if i < 20 then ((b andb c) orb ((notb b) andb d), 0wx5A827999)
              else if i < 40 then (b xorb c xorb d, 0wx6ED9EBA1)
              else if i < 60 then ((b andb c) orb (b andb d) orb (c andb d), 0wx8F1BBCDC)
              else (b xorb c xorb d, 0wxCA62C1D6)
            val tmp = Word32.+ (Word32.+ (Word32.+ (Word32.+ (rotl (a, 5), f), e), k), Array.sub (w, i))
          in
            round (i + 1, tmp, a, rotl (b, 30), c, d)
          end
      val (a, b, c, d, e) = round (0, h0, h1, h2, h3, h4)
    in
      (Word32.+ (h0, a), Word32.+ (h1, b), Word32.+ (h2, c), Word32.+ (h3, d), Word32.+ (h4, e))
    end

  fun wordBytes w =
    String.implode
      (List.map
        (fn (sh : int) => Char.chr (Word32.toInt ((w >> Word.fromInt sh) andb 0wxFF)))
        [24, 16, 8, 0])

  structure H = CodecHashFn
    (type state = w * w * w * w * w
     val iv : state =
       (0wx67452301, 0wxEFCDAB89, 0wx98BADCFE, 0wx10325476, 0wxC3D2E1F0)
     val blockSize = 64
     val lengthSize = 8
     val digestSize = 20
     val compress = processBlock
     fun output (h0,h1,h2,h3,h4) =
       String.concat (List.map wordBytes [h0,h1,h2,h3,h4]))
  open H
end
