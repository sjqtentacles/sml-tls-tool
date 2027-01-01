(* hmac.sml

   HmacCommon, the HmacFn functor, its three instances, and Hmac. One file on
   purpose: see hmac.sig. *)

(* What every HmacFn instance shares. *)
structure HmacCommon :>
sig
  exception InvalidLength of string
  (* See HMAC.constantEq. *)
  val constantEq : string -> string -> bool
end =
struct
  exception InvalidLength of string

  fun constantEq a b =
    if String.size a <> String.size b then false
    else
      let
        val n = String.size a
        fun loop i acc =
          if i >= n then acc
          else
            loop (i + 1)
              (Word.orb (acc,
                 Word.xorb (Word.fromInt (Char.ord (String.sub (a, i))),
                            Word.fromInt (Char.ord (String.sub (b, i))))))
      in
        Word.toInt (loop 0 0w0) = 0
      end
end

functor HmacFn (H : HMAC_HASH) :> HMAC_FN =
struct
  exception InvalidLength = HmacCommon.InvalidLength

  val blockSize = H.blockSize
  val digestSize = H.digestSize

  fun xorByte (pad : int) (c : char) =
    Char.chr (Word.toInt (Word.xorb (Word.fromInt (Char.ord c), Word.fromInt pad)))

  fun xorConst (pad : int) (s : string) = String.map (xorByte pad) s

  (* RFC 2104 section 2: H(K xor opad, H(K xor ipad, text)), where K is the
     key zero-padded to one block, or its hash if it is longer than a block.
     The two pad blocks depend only on the key. *)
  fun keyed key =
    let
      val k0 = if String.size key > blockSize then H.digest key else key
      val k0 = k0 ^ String.implode (List.tabulate (blockSize - String.size k0, fn _ => Char.chr 0))
      val ipad = xorConst 0x36 k0
      val opad = xorConst 0x5c k0
    in
      fn message => H.digest (opad ^ H.digest (ipad ^ message))
    end

  fun mac key message = keyed key message
  fun macHex key message = Base16.encode (mac key message)

  fun truncated n key message =
    if n < 1 orelse n > digestSize
    then raise InvalidLength
           ("truncated: length must be between 1 and " ^ Int.toString digestSize)
    else String.substring (mac key message, 0, n)

  fun verify {key, message, tag} = HmacCommon.constantEq tag (mac key message)
end

(* The three instances `Hmac` is built from. *)
structure HmacSha1 = HmacFn (struct
  val digest = Sha1.digest
  val blockSize = 64
  val digestSize = 20
end)

structure HmacSha256 = HmacFn (struct
  val digest = Sha256.digest
  val blockSize = 64
  val digestSize = 32
end)

structure HmacSha512 = HmacFn (struct
  val digest = Sha512.digest
  val blockSize = 128
  val digestSize = 64
end)

structure Hmac :> HMAC =
struct
  fun hmacSha1 key message = HmacSha1.mac key message
  fun hmacSha1Hex key message = HmacSha1.macHex key message

  fun hmacSha256 key message = HmacSha256.mac key message
  fun hmacSha256Hex key message = HmacSha256.macHex key message

  fun hmacSha512 key message = HmacSha512.mac key message
  fun hmacSha512Hex key message = HmacSha512.macHex key message

  val keyedSha1 = HmacSha1.keyed
  val keyedSha256 = HmacSha256.keyed
  val keyedSha512 = HmacSha512.keyed

  val verifySha1 = HmacSha1.verify
  val verifySha256 = HmacSha256.verify
  val verifySha512 = HmacSha512.verify

  val constantEq = HmacCommon.constantEq
end
