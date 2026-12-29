(* asn1.sml

   ASN.1 DER (X.690) encoder/decoder for the common subset.

   Encoding is the canonical TLV form: an identifier octet (class /
   constructed bit / tag number), a DEFINITE length (short form < 128,
   otherwise long form with a minimal big-endian count), and the contents.
   INTEGER uses minimal two's-complement octets, OBJECT IDENTIFIER combines
   the first two arcs and base-128 encodes each subidentifier, and the
   arbitrary-precision INTEGER values are carried by the vendored BigInt.

   Decoding is strict: it rejects indefinite lengths, non-minimal lengths,
   non-minimal INTEGER / OID encodings, primitive types carrying the
   constructed bit, high-tag-number form, nonzero BIT STRING padding, SET
   elements out of order, ill-formed string contents, and any trailing bytes. *)

structure Asn1 :> ASN1 =
struct
  structure B = BigInt

  datatype der =
      Bool of bool
    | Int of B.int
    | Bytes of string
    | BitString of string
    | BitStringPartial of {unused : int, bytes : string}
    | Null
    | Oid of int list
    | Utf8 of string
    | PrintableString of string
    | Seq of der list
    | Set of der list
    | Context of int * der

  exception Asn1 of string

  (* ---- universal tag numbers ---- *)
  val tBool   = 0x01
  val tInt    = 0x02
  val tBits   = 0x03
  val tOctet  = 0x04
  val tNull   = 0x05
  val tOid    = 0x06
  val tUtf8   = 0x0C
  val tSeq    = 0x10   (* encoded constructed: 0x30 *)
  val tSet    = 0x11   (* encoded constructed: 0x31 *)
  val tPrint  = 0x13

  val constructedBit = 0x20
  val contextClass   = 0x80

  (* one byte (codepoint 0..255) as a 1-char string *)
  fun chr n = String.str (Char.chr n)
  fun byteAt (s, i) = Char.ord (String.sub (s, i))

  (* ---- content rules shared by both directions ---- *)

  (* the PrintableString alphabet (X.680) *)
  fun checkPrintable s =
    if CharVector.all (fn c => Char.isAlphaNum c
                               orelse Char.contains " '()+,-./:=?" c) s
    then s else raise Asn1 "PrintableString: character not allowed"

  (* well-formed UTF-8: no overlong forms, no surrogates, at most U+10FFFF *)
  fun checkUtf8 s =
    let
      val size = String.size s
      fun bad () = raise Asn1 "UTF8String: malformed UTF-8"
      fun within (i, lo, hi) =
        i < size andalso byteAt (s, i) >= lo andalso byteAt (s, i) <= hi
      (* the first continuation byte lies in lo..hi, [more] others follow it *)
      fun multi (i, lo, hi, more) =
        if within (i + 1, lo, hi)
           andalso List.all (fn k => within (i + 1 + k, 0x80, 0xBF))
                            (List.tabulate (more, fn k => k + 1))
        then loop (i + 2 + more)
        else bad ()
      and loop i =
        if i >= size then s
        else
          let val b = byteAt (s, i)
          in
            if b < 0x80 then loop (i + 1)
            else if b < 0xC2 then bad ()
            else if b < 0xE0 then multi (i, 0x80, 0xBF, 0)
            else if b = 0xE0 then multi (i, 0xA0, 0xBF, 1)
            else if b = 0xED then multi (i, 0x80, 0x9F, 1)
            else if b < 0xF0 then multi (i, 0x80, 0xBF, 1)
            else if b = 0xF0 then multi (i, 0x90, 0xBF, 2)
            else if b < 0xF4 then multi (i, 0x80, 0xBF, 2)
            else if b = 0xF4 then multi (i, 0x80, 0x8F, 2)
            else bad ()
          end
    in loop 0 end

  (* 1..7 unused bits at the end of a nonempty [bytes], all of them zero *)
  fun checkPartial (unused, bytes) =
    let val n = String.size bytes
    in
      if unused < 1 orelse unused > 7 then raise Asn1 "BIT STRING: bad unused-bit count"
      else if n = 0 then raise Asn1 "BIT STRING: unused bits in an empty string"
      else if byteAt (bytes, n - 1) mod Word.toInt (Word.<< (0w1, Word.fromInt unused)) <> 0
      then raise Asn1 "BIT STRING: nonzero padding bits"
      else ()
    end

  (* The largest OID subidentifier handled, 2^31-1: the same on every compiler,
     whatever the size of the host int. *)
  val maxSub = 2147483647

  (* Sort key of an identifier octet: class, then tag number. *)
  fun tagKey id = id div 64 * 32 + id mod 32

  (* ================= ENCODE ================= *)

  (* big-endian base-256 digits of a non-negative host int (>= 0) *)
  fun lenDigits n = if n = 0 then [] else lenDigits (n div 256) @ [n mod 256]

  fun encodeLen len =
    if len < 128 then chr len
    else
      let val ds = lenDigits len
      in chr (0x80 + List.length ds) ^ String.concat (List.map chr ds) end

  fun tlv (idByte, content) =
    chr idByte ^ encodeLen (String.size content) ^ content

  (* ---- INTEGER: minimal two's complement ---- *)
  val zero  = B.fromInt 0
  val two   = B.fromInt 2
  val b256  = B.fromInt 256

  (* little-endian base-256 digits of n >= 0 ([] for 0) *)
  fun digitsLE n =
    if B.compare (n, zero) = EQUAL then []
    else
      let val (q, r) = B.divMod (n, b256)
      in valOf (B.toInt r) :: digitsLE q end

  fun pow2 k = B.pow (two, B.fromInt k)

  fun encodeIntContent n =
    case B.compare (n, zero) of
      EQUAL => chr 0
    | GREATER =>
        let
          val be = List.rev (digitsLE n)
          val bytes = case be of
                        (hd :: _) => if hd >= 0x80 then 0 :: be else be
                      | [] => [0]
        in String.concat (List.map chr bytes) end
    | LESS =>
        let
          (* smallest k >= 1 with n >= ~(2^(8k-1)) *)
          fun findK k =
            if B.compare (n, B.~ (pow2 (8 * k - 1))) <> LESS then k
            else findK (k + 1)
          val k = findK 1
          val twos = B.add (pow2 (8 * k), n)        (* in [0, 2^(8k)) *)
          val be = List.rev (digitsLE twos)
          val pad = List.tabulate (k - List.length be, fn _ => 0)
        in String.concat (List.map chr (pad @ be)) end

  (* ---- OBJECT IDENTIFIER ---- *)

  (* base-128, big-endian, continuation bit on every byte but the last *)
  fun base128 v =
    let
      fun groupsLE n = if n < 128 then [n] else (n mod 128) :: groupsLE (n div 128)
      val be = List.rev (groupsLE v)
      val n = List.length be
      fun mark (_, []) = []
        | mark (i, x :: xs) = (if i < n - 1 then x + 0x80 else x) :: mark (i + 1, xs)
    in mark (0, be) end

  fun encodeOidContent arcs =
    case arcs of
      (a0 :: a1 :: rest) =>
        if a0 < 0 orelse a0 > 2 then raise Asn1 "OID: first arc must be 0, 1 or 2"
        else if a1 < 0 then raise Asn1 "OID: negative arc"
        else if a0 < 2 andalso a1 >= 40 then raise Asn1 "OID: second arc out of range"
        else if List.exists (fn x => x < 0) rest then raise Asn1 "OID: negative arc"
        else if a1 > maxSub - 40 * a0 orelse List.exists (fn x => x > maxSub) rest
        then raise Asn1 "OID: arc too large"
        else
          let val subs = (40 * a0 + a1) :: rest
          in String.concat (List.map chr (List.concat (List.map base128 subs))) end
    | _ => raise Asn1 "OID: needs at least two arcs"

  fun encode der =
    case der of
      Bool b => tlv (tBool, if b then chr 0xFF else chr 0x00)
    | Int n => tlv (tInt, encodeIntContent n)
    | Bytes s => tlv (tOctet, s)
    | BitString s => tlv (tBits, chr 0 ^ s)
    | BitStringPartial {unused, bytes} =>
        (checkPartial (unused, bytes); tlv (tBits, chr unused ^ bytes))
    | Null => tlv (tNull, "")
    | Oid arcs => tlv (tOid, encodeOidContent arcs)
    | Utf8 s => tlv (tUtf8, checkUtf8 s)
    | PrintableString s => tlv (tPrint, checkPrintable s)
    | Seq ds => tlv (tSeq + constructedBit, String.concat (List.map encode ds))
    | Set ds => tlv (tSet + constructedBit, String.concat (List.map encode ds))
    | Context (n, d) =>
        if n < 0 orelse n > 30 then raise Asn1 "Context: tag out of range (0..30)"
        else tlv (contextClass + constructedBit + n, encode d)

  (* stable insertion sort of (key, value) pairs *)
  fun sortBy cmp ds =
    let
      fun ins (x, []) = [x]
        | ins (x, y :: ys) =
            if cmp (#1 x, #1 y) = LESS then x :: y :: ys else y :: ins (x, ys)
    in List.map #2 (List.foldl ins [] ds) end

  fun setOf ds =
    Set (sortBy String.compare (List.map (fn d => (encode d, d)) ds))

  fun setByTag ds =
    Set (sortBy Int.compare (List.map (fn d => (tagKey (byteAt (encode d, 0)), d)) ds))

  (* ================= DECODE ================= *)

  (* read a DEFINITE length starting at [pos]; returns (length, posAfterLen) *)
  fun readLen (s, pos) =
    let
      val size = String.size s
      val () = if pos >= size then raise Asn1 "truncated length" else ()
      val b0 = byteAt (s, pos)
    in
      if b0 < 0x80 then (b0, pos + 1)
      else
        let val n = b0 - 0x80
        in
          if n = 0 then raise Asn1 "indefinite length not allowed in DER"
          else if pos + n >= size then raise Asn1 "truncated long-form length"
          else if byteAt (s, pos + 1) = 0 then raise Asn1 "non-minimal length (leading zero)"
          else
            let
              val limit = size - (pos + 1 + n)       (* bytes left for contents *)
              (* compared before multiplying, so acc never overflows *)
              fun loop (i, acc) =
                if i = n then acc
                else
                  let val b = byteAt (s, pos + 1 + i)
                  in
                    if b > limit orelse acc > (limit - b) div 256
                    then raise Asn1 "length exceeds input"
                    else loop (i + 1, acc * 256 + b)
                  end
              val len = loop (0, 0)
            in
              if len < 128 then raise Asn1 "non-minimal length (should be short form)"
              else (len, pos + 1 + n)
            end
        end
    end

  (* ---- INTEGER ---- *)
  fun decodeIntContent s =
    let
      val len = String.size s
      val () = if len = 0 then raise Asn1 "empty INTEGER" else ()
      val b0 = byteAt (s, 0)
      val () =
        if len > 1 then
          let val b1 = byteAt (s, 1)
          in
            if (b0 = 0x00 andalso b1 < 0x80) orelse (b0 = 0xFF andalso b1 >= 0x80)
            then raise Asn1 "non-minimal INTEGER" else ()
          end
        else ()
      fun fold (i, acc) =
        if i = len then acc
        else fold (i + 1, B.add (B.mul (acc, b256), B.fromInt (byteAt (s, i))))
      val mag = fold (0, zero)
    in
      if b0 >= 0x80 then B.sub (mag, pow2 (8 * len)) else mag
    end

  (* ---- OBJECT IDENTIFIER ---- *)
  fun decodeOidContent s =
    let
      val len = String.size s
      val () = if len = 0 then raise Asn1 "empty OID" else ()
      fun readSub (j, v, first) =
        if j = len then raise Asn1 "truncated OID subidentifier"
        else
          let
            val b = byteAt (s, j)
            val () = if first andalso b = 0x80 then raise Asn1 "non-minimal OID subidentifier" else ()
            val low = b mod 128
            val () = if v > (maxSub - low) div 128 then raise Asn1 "OID: arc too large" else ()
            val v' = v * 128 + low
          in
            if b < 0x80 then (v', j + 1) else readSub (j + 1, v', false)
          end
      fun loop (i, acc) =
        if i = len then List.rev acc
        else let val (v, next) = readSub (i, 0, true) in loop (next, v :: acc) end
      val subs = loop (0, [])
    in
      case subs of
        (first :: rest) =>
          let
            val (a0, a1) =
              if first < 40 then (0, first)
              else if first < 80 then (1, first - 40)
              else (2, first - 80)
          in a0 :: a1 :: rest end
      | [] => raise Asn1 "empty OID"
    end

  (* ---- BIT STRING ---- *)
  fun decodeBitString s =
    let
      val len = String.size s
      val () = if len = 0 then raise Asn1 "empty BIT STRING" else ()
      val unused = byteAt (s, 0)
      val bytes = String.extract (s, 1, NONE)
    in
      if unused = 0 then BitString bytes
      else ( checkPartial (unused, bytes)
           ; BitStringPartial {unused = unused, bytes = bytes} )
    end

  (* ---- SET ordering ----
     DER sorts a SET by tag and a SET OF by encoding (X.690 10.3, 11.6).  The
     two look alike on the wire, so either order is accepted, but the elements
     of [s] between [pos] and [stop], already parsed, must follow one of them
     throughout. *)
  fun checkSetOrder (s, pos, stop) =
    let
      fun elements p =
        if p = stop then []
        else
          let val (len, cstart) = readLen (s, p + 1)
          in Substring.substring (s, p, cstart + len - p) :: elements (cstart + len) end
      val elems = elements pos
      fun ascending ok (x :: (rest as y :: _)) = ok (x, y) andalso ascending ok rest
        | ascending _ _ = true
      fun tag e = tagKey (Char.ord (Substring.sub (e, 0)))
    in
      if ascending (fn (x, y) => Substring.compare (x, y) <> GREATER) elems
         orelse ascending (fn (x, y) => tag x < tag y) elems
      then () else raise Asn1 "SET elements out of order"
    end

  (* recursive descent over [s]; returns (value, posAfterValue) *)
  fun parseTLV (s, pos) =
    let
      val size = String.size s
      val () = if pos >= size then raise Asn1 "truncated identifier" else ()
      val id = byteAt (s, pos)
      val cls = id div 64                 (* top two bits: 0=universal, 2=context *)
      val constructed = (id div 32) mod 2 = 1
      val tagnum = id mod 32
      val () = if tagnum = 31 then raise Asn1 "high-tag-number form unsupported" else ()
      val (len, cstart) = readLen (s, pos + 1)
      val cend = cstart + len
      val () = if cend > size then raise Asn1 "length exceeds input" else ()
      val content = String.substring (s, cstart, len)
      fun prim () = if constructed then raise Asn1 "primitive type must not be constructed" else ()
    in
      case cls of
        0 (* universal *) =>
          if tagnum = tBool then
            ( prim ()
            ; if len <> 1 then raise Asn1 "BOOLEAN length"
              else case byteAt (content, 0) of
                     0x00 => (Bool false, cend)
                   | 0xFF => (Bool true, cend)
                   | _ => raise Asn1 "BOOLEAN value not 0x00/0xFF" )
          else if tagnum = tInt then (prim (); (Int (decodeIntContent content), cend))
          else if tagnum = tBits then (prim (); (decodeBitString content, cend))
          else if tagnum = tOctet then (prim (); (Bytes content, cend))
          else if tagnum = tNull then
            (prim (); if len <> 0 then raise Asn1 "NULL length" else (Null, cend))
          else if tagnum = tOid then (prim (); (Oid (decodeOidContent content), cend))
          else if tagnum = tUtf8 then (prim (); (Utf8 (checkUtf8 content), cend))
          else if tagnum = tPrint then (prim (); (PrintableString (checkPrintable content), cend))
          else if tagnum = tSeq then
            if not constructed then raise Asn1 "SEQUENCE must be constructed"
            else (Seq (parseMany (s, cstart, cend)), cend)
          else if tagnum = tSet then
            if not constructed then raise Asn1 "SET must be constructed"
            else
              let val ds = parseMany (s, cstart, cend)
              in checkSetOrder (s, cstart, cend); (Set ds, cend) end
          else raise Asn1 "unsupported universal tag"
      | 2 (* context-specific *) =>
          if not constructed then raise Asn1 "context tag must be constructed (explicit)"
          else
            let val (inner, ipos) = parseTLV (s, cstart)
            in
              if ipos <> cend then raise Asn1 "context content is not a single TLV"
              else (Context (tagnum, inner), cend)
            end
      | _ => raise Asn1 "unsupported tag class"
    end
  and parseMany (s, pos, stop) =
    if pos = stop then []
    else if pos > stop then raise Asn1 "element overruns its container"
    else let val (d, pos') = parseTLV (s, pos) in d :: parseMany (s, pos', stop) end

  fun decode s =
    let val (d, pos) = parseTLV (s, 0)
    in if pos <> String.size s then raise Asn1 "trailing bytes after value" else d end

  fun decodeOpt s = SOME (decode s) handle _ => NONE
end
