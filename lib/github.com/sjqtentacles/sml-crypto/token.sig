(* token.sig

   Signed tokens for cookies and CSRF. A payload string is signed with an
   HMAC-SHA256 keyed MAC and serialized as `payload.signature`, where both
   parts are URL-safe Base64. `verify` recomputes the MAC, compares it with
   `Hmac.constantEq` (best-effort constant time) and returns the payload only
   if it matches, so tampered tokens are rejected. This provides
   integrity/authenticity, not confidentiality -- the payload is readable
   (Base64), just not forgeable without the key.

   Three token kinds share that shape. They differ in the key and the bytes
   the MAC is computed over:

     sign          b64url(payload) "." b64url(mac)
                   mac = HMAC-SHA256 (key, payload)
     signWith      b64url(payload) "." b64url(mac)
                   mac = HMAC-SHA256 (kW, len ":" context payload)
                   kW  = HMAC-SHA512 (key, "sml-crypto Token.signWith v1")
     signExpiring  b64url(payload) "." expires "." b64url(mac)
                   mac = HMAC-SHA256 (kE, len ":" context expires ":" payload)
                   kE  = HMAC-SHA512 (key, "sml-crypto Token.signExpiring v1")

   `len` is the byte length of the context in decimal, and `expires` is Unix
   seconds in decimal: digits with no leading zero, with a leading "-" for a
   negative value. Any string, the empty one included, is a valid context.

   The kinds are separate even under one key. `signWith` and `signExpiring`
   each MAC under their own 64-byte subkey, derived from the caller's key
   with a different hash from the one `sign` uses, so:
     - no token of one kind verifies as another kind, however its fields
       are rearranged or re-encoded;
     - a MAC obtained from one kind is not a valid MAC for another;
     - nothing `sign` returns is a subkey.
   A token made for one context never verifies for another.

   Use a Token key for tokens only. The subkeys are HMAC-SHA512 of fixed
   labels under the key, so a key that is also used for HMAC-SHA512 over
   data someone else chooses could be made to give a subkey away. The
   Base64 in every token is URL-safe and unpadded. *)

signature TOKEN =
sig
  (* sign key payload -> "b64url(payload).b64url(mac)" *)
  val sign   : string -> string -> string
  (* verify key token -> SOME payload if the signature is valid, else NONE.
     Each payload has exactly one valid token per key, the string `sign`
     returns: padded, standard-alphabet or otherwise re-encoded variants of it
     are rejected. *)
  val verify : string -> string -> string option

  (* Why a token was refused. `Malformed`: the wrong number of fields, a
     field that is not canonical URL-safe Base64, or a non-canonical expiry.
     `BadSignature`: the fields parse, but the MAC field (whatever its
     length, even empty) matches under none of the keys for this context;
     so "." is a bad signature for `verifyWith`, not malformed. `Expired`:
     the signature is good and `now >= expires`. Checked in that order, so
     `Expired` is only ever reported for an authentic token. *)
  datatype error = Malformed | BadSignature | Expired
  datatype ('a, 'e) result = Ok of 'a | Error of 'e

  (* "malformed", "bad signature" or "expired". *)
  val errorToString : error -> string

  (* signWith {key, context} payload -> a token bound to `context`, a fixed
     string naming what the token is for ("session", "csrf", "reset:v1").
     Any string is allowed, the empty one included. *)
  val signWith   : {key : string, context : string} -> string -> string

  (* verifyWith {keys, context} token -> Ok payload if the token is the exact
     string `signWith` returns for that context under any one of `keys`.
     To rotate keys, sign with the newest and list the older ones after it.
     With no keys every well-formed token is `Error BadSignature`. Tokens
     from `sign` and `signExpiring` are refused. *)
  val verifyWith : {keys : string list, context : string}
                   -> string -> (string, error) result

  (* signExpiring {key, context, expires} payload -> a token bound to
     `context` that is valid while the clock is before `expires` (Unix
     seconds). The expiry is authenticated and readable in the token. *)
  val signExpiring : {key : string, context : string, expires : IntInf.int}
                     -> string -> string

  (* verifyAt {keys, context, now} token -> Ok payload if the token is the
     exact string `signExpiring` returns for that context under one of `keys`
     and `now < expires`. The clock is an argument: pass the current Unix
     time in seconds. Tokens without an expiry field are `Error Malformed`. *)
  val verifyAt : {keys : string list, context : string, now : IntInf.int}
                 -> string -> (string, error) result
end
