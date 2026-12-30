(* aead.sml

   A thin, algorithm-agnostic AEAD facade. This repo deliberately implements NO
   new cryptography: it dispatches to the vendored primitives
     - ChaCha20Poly1305 (sml-chacha20, RFC 8439)
     - AesGcm           (sml-aes, NIST GCM)
   and re-exports the standalone Poly1305 one-time MAC. Its value is one unified
   interface plus the consolidated RFC/NIST vector vault in test/. *)

structure Aead :> AEAD =
struct
  datatype alg = ChaCha20Poly1305
               | AesGcm128
               | AesGcm256

  exception Aead of string

  val tagLen = 16

  fun keyLen ChaCha20Poly1305 = 32
    | keyLen AesGcm128         = 16
    | keyLen AesGcm256         = 32

  (* All three constructions take a 96-bit (12-byte) nonce / IV. *)
  fun nonceLen _ = 12

  fun checkLen what expected s =
    if String.size s <> expected then
      raise Aead (what ^ " must be " ^ Int.toString expected ^ " bytes, got "
                  ^ Int.toString (String.size s))
    else ()

  fun checkLens alg {key, nonce} =
    ( checkLen "key" (keyLen alg) key
    ; checkLen "nonce" (nonceLen alg) nonce )

  (* The underlying primitives share the curried shape
       seal  key nonce aad plaintext -> ciphertext||tag
       open' key nonce aad sealed     -> plaintext option *)
  fun primSeal ChaCha20Poly1305 = ChaCha20Poly1305.seal
    | primSeal AesGcm128         = AesGcm.seal
    | primSeal AesGcm256         = AesGcm.seal

  (* AesGcm.open' compares every tag byte. ChaCha20Poly1305.open' skips the
     rest once one differs, so for it the expected tag (RFC 8439 section 2.8)
     is recomputed here and compared with `sameTag`. *)
  fun sameTag (a, b) =
    let
      fun byte s i = Word8.fromInt (Char.ord (String.sub (s, i)))
      fun go (i, acc) =
        if i = tagLen then acc
        else go (i + 1, Word8.orb (acc, Word8.xorb (byte a i, byte b i)))
    in go (0, 0w0) = 0w0 end

  fun chachaTag key nonce aad ct =
    let
      fun zeros n = CharVector.tabulate (n, fn _ => #"\000")
      fun pad s = zeros ((16 - String.size s mod 16) mod 16)
      fun le64 s =
        let
          fun go (0, _) = []
            | go (i, n) =
                Char.chr (IntInf.toInt (IntInf.mod (n, 256)))
                :: go (i - 1, IntInf.div (n, 256))
        in String.implode (go (8, IntInf.fromInt (String.size s))) end
      val oneTimeKey = String.substring (ChaCha20.block key nonce 0w0, 0, 32)
    in
      Poly1305.mac oneTimeKey
        (String.concat [aad, pad aad, ct, pad ct, le64 aad, le64 ct])
    end

  fun chachaOpen key nonce aad sealed =
    let val n = String.size sealed - tagLen
    in
      if n < 0 then NONE
      else
        let
          val ct = String.substring (sealed, 0, n)
          val tag = String.extract (sealed, n, NONE)
        in
          if sameTag (chachaTag key nonce aad ct, tag)
          then SOME (ChaCha20.decrypt key nonce ct)
          else NONE
        end
    end

  fun primOpen ChaCha20Poly1305 = chachaOpen
    | primOpen AesGcm128         = AesGcm.open'
    | primOpen AesGcm256         = AesGcm.open'

  fun seal alg {key, nonce, aad, plaintext} =
    ( checkLens alg {key = key, nonce = nonce}
    ; primSeal alg key nonce aad plaintext )

  fun open' alg {key, nonce, aad, ciphertext} =
    ( checkLens alg {key = key, nonce = nonce}
    ; primOpen alg key nonce aad ciphertext )

  structure Poly1305 =
  struct
    fun mac key msg    = (checkLen "key" 32 key; Poly1305.mac key msg)
    fun macHex key msg = (checkLen "key" 32 key; Poly1305.macHex key msg)
  end
end
