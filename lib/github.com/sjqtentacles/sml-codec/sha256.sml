(* sha256.sml

   SHA-256 over a byte string, all arithmetic on Word32.word. Buffering,
   padding and the incremental interface come from CodecHashFn (hash-fn.sml).

   The compression function is a functor over the initial values and the
   digest length, because SHA-224 (sha224.sml) differs in nothing else. Use
   the structures Sha256 and Sha224; Sha256Fn is internal. *)

functor Sha256Fn
  (P : sig
     val iv : Word32.word * Word32.word * Word32.word * Word32.word
              * Word32.word * Word32.word * Word32.word * Word32.word
     (* 32, or 28 for the truncated variant *)
     val digestSize : int
   end) :> HASH =
struct
  val andb = Word32.andb
  val orb  = Word32.orb
  val xorb = Word32.xorb
  infix andb orb xorb
  fun << (a, b) = Word32.<< (a, b)
  fun >> (a, b) = Word32.>> (a, b)
  infix << >>
  val op ++ = Word32.+
  infix 6 ++

  fun notb w = Word32.xorb (w, 0wxFFFFFFFF)

  fun rotr (w, n : int) =
    (w >> Word.fromInt n) orb (w << Word.fromInt (32 - n))

  val k : Word32.word vector = Vector.fromList
    [0wx428a2f98,0wx71374491,0wxb5c0fbcf,0wxe9b5dba5,0wx3956c25b,0wx59f111f1,
     0wx923f82a4,0wxab1c5ed5,0wxd807aa98,0wx12835b01,0wx243185be,0wx550c7dc3,
     0wx72be5d74,0wx80deb1fe,0wx9bdc06a7,0wxc19bf174,0wxe49b69c1,0wxefbe4786,
     0wx0fc19dc6,0wx240ca1cc,0wx2de92c6f,0wx4a7484aa,0wx5cb0a9dc,0wx76f988da,
     0wx983e5152,0wxa831c66d,0wxb00327c8,0wxbf597fc7,0wxc6e00bf3,0wxd5a79147,
     0wx06ca6351,0wx14292967,0wx27b70a85,0wx2e1b2138,0wx4d2c6dfc,0wx53380d13,
     0wx650a7354,0wx766a0abb,0wx81c2c92e,0wx92722c85,0wxa2bfe8a1,0wxa81a664b,
     0wxc24b8b70,0wxc76c51a3,0wxd192e819,0wxd6990624,0wxf40e3585,0wx106aa070,
     0wx19a4c116,0wx1e376c08,0wx2748774c,0wx34b0bcb5,0wx391c0cb3,0wx4ed8aa4a,
     0wx5b9cca4f,0wx682e6ff3,0wx748f82ee,0wx78a5636f,0wx84c87814,0wx8cc70208,
     0wx90befffa,0wxa4506ceb,0wxbef9a3f7,0wxc67178f2]

  (* Big-endian 32-bit word at byte offset i of s. *)
  fun word (s, i : int) =
    let fun b (kk : int) = Word32.fromInt (Char.ord (String.sub (s, i + kk)))
    in (b 0 << 0w24) orb (b 1 << 0w16) orb (b 2 << 0w8) orb (b 3) end

  (* Absorb the 64-byte block at s[off ..]. *)
  fun processBlock ((h0,h1,h2,h3,h4,h5,h6,h7), s, off) =
    let
      val w = Array.array (64, 0w0 : Word32.word)
      fun load (i : int) =
        if i >= 16 then ()
        else (Array.update (w, i, word (s, off + 4 * i)); load (i + 1))
      val () = load 0
      fun extend (i : int) =
        if i >= 64 then ()
        else
          let
            val w15 = Array.sub (w, i-15)
            val w2  = Array.sub (w, i-2)
            val s0 = rotr (w15, 7) xorb rotr (w15, 18) xorb (w15 >> 0w3)
            val s1 = rotr (w2, 17) xorb rotr (w2, 19) xorb (w2 >> 0w10)
          in
            Array.update (w, i, Array.sub (w, i-16) ++ s0 ++ Array.sub (w, i-7) ++ s1);
            extend (i + 1)
          end
      val () = extend 16

      fun round (i : int, a, b, c, d, e, f, g, h) =
        if i >= 64 then (a,b,c,d,e,f,g,h)
        else
          let
            val s1 = rotr (e, 6) xorb rotr (e, 11) xorb rotr (e, 25)
            val ch = (e andb f) xorb ((notb e) andb g)
            val t1 = h ++ s1 ++ ch ++ Vector.sub (k, i) ++ Array.sub (w, i)
            val s0 = rotr (a, 2) xorb rotr (a, 13) xorb rotr (a, 22)
            val maj = (a andb b) xorb (a andb c) xorb (b andb c)
            val t2 = s0 ++ maj
          in
            round (i + 1, t1 ++ t2, a, b, c, d ++ t1, e, f, g)
          end
      val (a,b,c,d,e,f,g,h) = round (0, h0,h1,h2,h3,h4,h5,h6,h7)
    in
      (h0 ++ a, h1 ++ b, h2 ++ c, h3 ++ d, h4 ++ e, h5 ++ f, h6 ++ g, h7 ++ h)
    end

  fun wordBytes w =
    String.implode
      (List.map
        (fn (sh : int) => Char.chr (Word32.toInt ((w >> Word.fromInt sh) andb 0wxFF)))
        [24, 16, 8, 0])

  fun toList (a,b,c,d,e,f,g,h) = [a,b,c,d,e,f,g,h]

  type w = Word32.word
  structure H = CodecHashFn
    (type state = w * w * w * w * w * w * w * w
     val iv : state = P.iv
     val blockSize = 64
     val lengthSize = 8
     val digestSize = P.digestSize
     val compress = processBlock
     (* SHA-224 is SHA-256 with other initial values, cut to 28 bytes. *)
     fun output st =
       String.substring
         (String.concat (List.map wordBytes (toList st)), 0, P.digestSize))
  open H
end

structure Sha256 :> SHA256 = Sha256Fn
  (val iv : Word32.word * Word32.word * Word32.word * Word32.word
            * Word32.word * Word32.word * Word32.word * Word32.word =
     (0wx6a09e667,0wxbb67ae85,0wx3c6ef372,0wxa54ff53a,
      0wx510e527f,0wx9b05688c,0wx1f83d9ab,0wx5be0cd19)
   val digestSize = 32)
