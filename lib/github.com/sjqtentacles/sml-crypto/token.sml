(* token.sml *)

structure Token :> TOKEN =
struct
  fun sign key payload =
    let
      val mac = Hmac.hmacSha256 key payload
    in
      Base64.encodeUrl payload ^ "." ^ Base64.encodeUrl mac
    end

  (* Base64.decode is lenient (padding anywhere, either alphabet, stray low
     bits in the last character), so one signed payload has many spellings
     that decode alike. Only the spelling `sign` emits is accepted. *)
  fun verify key token =
    case String.fields (fn c => c = #".") token of
        [encPayload, encMac] =>
          (case (Base64.decode encPayload, Base64.decode encMac) of
               (SOME payload, SOME mac) =>
                 let val expected = Hmac.hmacSha256 key payload
                 in
                   if Hmac.constantEq mac expected
                      andalso encPayload = Base64.encodeUrl payload
                      andalso encMac = Base64.encodeUrl mac
                   then SOME payload
                   else NONE
                 end
             | _ => NONE)
      | _ => NONE

  datatype error = Malformed | BadSignature | Expired
  datatype ('a, 'e) result = Ok of 'a | Error of 'e

  fun errorToString Malformed = "malformed"
    | errorToString BadSignature = "bad signature"
    | errorToString Expired = "expired"

  (* The new token kinds are never MACed under the caller's key itself. Each
     kind has its own subkey, HMAC-SHA512 (key, label). `sign` only ever
     computes HMAC-SHA256 under the caller's key, so nothing `sign` or
     `verify` does with that key produces or checks a MAC under a subkey, and
     no `sign` output is a subkey (a different hash derives them). The two
     labels differ, so the two new kinds have unrelated subkeys as well. *)
  val withLabel = "sml-crypto Token.signWith v1"
  val expiringLabel = "sml-crypto Token.signExpiring v1"
  fun subkey label key = Hmac.hmacSha512 key label

  (* The MAC inputs. The context goes first with its length in front, so
     where it ends never depends on its bytes: any string is a valid context.
     The expiry is digits and "-", so the ":" after it ends it. Distinct
     (context, payload) or (context, expiry, payload) give distinct inputs. *)
  fun framed context = Int.toString (String.size context) ^ ":" ^ context
  fun plainInput context payload = framed context ^ payload
  fun expiringInput context expText payload =
    framed context ^ expText ^ ":" ^ payload

  fun expiryToString (n : IntInf.int) =
    if n < 0 then "-" ^ IntInf.toString (~n) else IntInf.toString n

  (* Exactly what expiryToString emits: no "+", no "~", no leading zero,
     no "-0", no empty string. *)
  fun canonicalExpiry s =
    let
      val digits = if String.isPrefix "-" s then String.extract (s, 1, NONE) else s
    in
      String.size digits > 0
      andalso CharVector.all Char.isDigit digits
      andalso (String.sub (digits, 0) <> #"0" orelse s = "0")
    end

  (* Strict URL-safe Base64: only the spelling Base64.encodeUrl emits. *)
  fun decodeStrict enc =
    case Base64.decode enc of
        SOME raw => if Base64.encodeUrl raw = enc then SOME raw else NONE
      | NONE => NONE

  (* Every key is tried, with no early exit on the first match. *)
  fun anyKey label keys input mac =
    List.foldl
      (fn (key, found) =>
         Hmac.constantEq mac (Hmac.hmacSha256 (subkey label key) input) orelse found)
      false keys

  fun signWith {key, context} payload =
    Base64.encodeUrl payload ^ "."
    ^ Base64.encodeUrl
        (Hmac.hmacSha256 (subkey withLabel key) (plainInput context payload))

  fun verifyWith {keys, context} token =
    case String.fields (fn c => c = #".") token of
        [encPayload, encMac] =>
          (case (decodeStrict encPayload, decodeStrict encMac) of
               (SOME payload, SOME mac) =>
                 if anyKey withLabel keys (plainInput context payload) mac
                 then Ok payload
                 else Error BadSignature
             | _ => Error Malformed)
      | _ => Error Malformed

  fun signExpiring {key, context, expires} payload =
    let
      val expText = expiryToString expires
    in
      Base64.encodeUrl payload ^ "." ^ expText ^ "."
      ^ Base64.encodeUrl
          (Hmac.hmacSha256 (subkey expiringLabel key)
             (expiringInput context expText payload))
    end

  fun verifyAt {keys, context, now : IntInf.int} token =
    case String.fields (fn c => c = #".") token of
        [encPayload, expText, encMac] =>
          (case (decodeStrict encPayload, canonicalExpiry expText, decodeStrict encMac) of
               (SOME payload, true, SOME mac) =>
                 if not (anyKey expiringLabel keys
                           (expiringInput context expText payload) mac)
                 then Error BadSignature
                 else
                   (* Parsed only now, on an authenticated field. *)
                   let
                     val neg = String.isPrefix "-" expText
                     val digits = if neg then String.extract (expText, 1, NONE) else expText
                     val mag = valOf (IntInf.fromString digits)
                     val expires = if neg then ~mag else mag
                   in
                     if now >= expires then Error Expired else Ok payload
                   end
             | _ => Error Malformed)
      | _ => Error Malformed
end
