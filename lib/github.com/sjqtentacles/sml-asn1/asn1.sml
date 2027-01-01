(* asn1.sml

   ASN.1 DER (ITU-T X.690) encoder/decoder.

   Encoding is the canonical TLV form: identifier octets (class / constructed
   bit / tag number, with the high-tag-number form for tags of 31 and above),
   a DEFINITE length (short form < 128, otherwise long form with a minimal
   big-endian count), and the contents.  INTEGER uses minimal two's-complement
   octets, OBJECT IDENTIFIER combines the first two arcs and base-128 encodes
   each subidentifier, and the arbitrary-precision INTEGER values are carried
   by the vendored BigInt.

   There are two decoders.

   The STRICT decoder ([decode], [decodeOpt]) accepts exactly the grammar of
   the first release of this library and reports exactly the same errors: the
   twelve original constructors, low tag numbers, explicit context tags
   around one element, nothing else.  It is written to mirror the original
   code check for check ([oldParse] below); test/old_reference.sml holds that
   original code and the suite compares the two.

   The WIDE decoder (everything else: [decodeAny], [decodeResult],
   [decodeWith], [decodePrefix], [decodeMany], [decodeTlv], ...) accepts all
   of DER, keeps what the [der] type has no constructor for as [Raw] nodes,
   reports a byte offset and a kind with each error, and limits nesting.

   Both work on offsets into the input and copy contents out of it at most
   once per octet (a primitive value copies its own contents, and a [Raw]
   node copies its contents only when it is not itself inside a [Raw] node),
   so decoding takes time linear in the size of the input however deeply it
   is nested.  Two steps are not strictly linear: checking the order of a
   SET compares neighbouring elements (n log n in the worst case, for SETs
   nested in SETs), and an INTEGER of n octets is converted in n log n.
   [encode], [size] and [toString] build their result in one pass.

   Clause numbers in comments refer to X.690 unless X.680 is named. *)

structure Asn1 :> ASN1 =
struct
  structure B = BigInt

  datatype class = Universal | Application | ContextSpecific | Private

  type time = {year : int, month : int, day : int,
               hour : int, minute : int, second : int, fraction : string}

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
    | UtcTime of time
    | GeneralizedTime of time
    | Ia5 of string
    | Numeric of string
    | Visible of string
    | T61 of string
    | Bmp of string
    | UniversalStr of string
    | Enumerated of B.int
    | RelativeOid of int list
    | Raw of {class : class, constructed : bool, tag : int, content : string}

  exception Asn1 of string

  datatype kind =
      Truncated | NonMinimal | Indefinite | BadValue
    | Unsupported | TrailingBytes | TooDeep | OutOfRange

  type error = {offset : int, kind : kind, message : string}
  datatype 'a result = Ok of 'a | Err of error

  type tlv = {class : class, constructed : bool, tag : int,
              start : int, contentStart : int, stop : int}

  (* Internal failures.  [V] is a fault in a value's contents, raised by the
     checks both directions share and not yet tied to an input position; [E]
     is a decoding fault at a known offset.  Neither escapes the structure:
     every exported function turns them into [Asn1] or an [Err]. *)
  exception V of kind * string
  exception E of error

  fun bad (k, m) = raise V (k, m)
  fun err (off, k, m) = raise E {offset = off, kind = k, message = m}

  (* run [f x], reporting internal failures as [Asn1] *)
  fun lift f x =
    f x handle V (_, m) => raise Asn1 m
             | E {message, ...} => raise Asn1 message

  (* ---- universal tag numbers (X.680 table 1) ---- *)
  val tBool      = 1
  val tInt       = 2
  val tBits      = 3
  val tOctet     = 4
  val tNull      = 5
  val tOid       = 6
  val tEnum      = 10
  val tUtf8      = 12
  val tRelOid    = 13
  val tSeq       = 16   (* encoded constructed: 0x30 *)
  val tSet       = 17   (* encoded constructed: 0x31 *)
  val tNumeric   = 18
  val tPrint     = 19
  val tT61       = 20
  val tIa5       = 22
  val tUtc       = 23
  val tGenTime   = 24
  val tVisible   = 26
  val tUniversal = 28
  val tBmp       = 30

  val constructedBit = 0x20
  val contextClass   = 0x80

  fun classNum Universal = 0
    | classNum Application = 1
    | classNum ContextSpecific = 2
    | classNum Private = 3

  fun classOf 0 = Universal
    | classOf 1 = Application
    | classOf 2 = ContextSpecific
    | classOf _ = Private

  (* one byte (codepoint 0..255) as a 1-char string *)
  fun chr n = String.str (Char.chr n)
  fun byteAt (s, i) = Char.ord (String.sub (s, i))

  (* ---- content rules shared by both directions ---- *)

  (* the PrintableString alphabet (X.680 41.4, table 10) *)
  fun checkPrintable s =
    if CharVector.all (fn c => Char.isAlphaNum c
                               orelse Char.contains " '()+,-./:=?" c) s
    then s else bad (BadValue, "PrintableString: character not allowed")

  (* NumericString: digits and space (X.680 41.2, table 9) *)
  fun checkNumeric s =
    if CharVector.all (fn c => Char.isDigit c orelse c = #" ") s
    then s else bad (BadValue, "NumericString: character not allowed")

  (* IA5String: the 128 characters of the International Reference Version *)
  fun checkIa5 s =
    if CharVector.all (fn c => Char.ord c < 128) s
    then s else bad (BadValue, "IA5String: byte above 127")

  (* VisibleString: the graphic characters of IA5 and space *)
  fun checkVisible s =
    if CharVector.all (fn c => Char.ord c >= 32 andalso Char.ord c <= 126) s
    then s else bad (BadValue, "VisibleString: character not allowed")

  (* BMPString is two octets per character, UniversalString four (8.23.7).
     A BMPString holds characters of the Basic Multilingual Plane only, so
     the surrogate code units D800..DFFF are not allowed (X.680 41, ISO/IEC
     10646); a UniversalString character is at most U+10FFFF and not a
     surrogate either. *)
  fun checkBmp s =
    let
      val n = String.size s
      fun loop i =
        if i >= n then s
        else
          let val hi = Char.ord (String.sub (s, i))
          in if hi >= 0xD8 andalso hi <= 0xDF
             then bad (BadValue, "BMPString: surrogate code unit")
             else loop (i + 2)
          end
    in
      if n mod 2 = 0 then loop 0
      else bad (BadValue, "BMPString: odd number of octets")
    end

  fun checkUniversal s =
    let
      val n = String.size s
      fun at i = Char.ord (String.sub (s, i))
      fun loop i =
        if i >= n then s
        else if at i <> 0 orelse at (i + 1) > 0x10
        then bad (BadValue, "UniversalString: character above U+10FFFF")
        else if at (i + 1) = 0 andalso at (i + 2) >= 0xD8 andalso at (i + 2) <= 0xDF
        then bad (BadValue, "UniversalString: surrogate code point")
        else loop (i + 4)
    in
      if n mod 4 = 0 then loop 0
      else bad (BadValue, "UniversalString: length not a multiple of 4")
    end

  (* well-formed UTF-8: no overlong forms, no surrogates, at most U+10FFFF *)
  fun checkUtf8 s =
    let
      val size = String.size s
      fun ill () = bad (BadValue, "UTF8String: malformed UTF-8")
      fun within (i, lo, hi) =
        i < size andalso byteAt (s, i) >= lo andalso byteAt (s, i) <= hi
      (* the first continuation byte lies in lo..hi, [more] others follow it *)
      fun multi (i, lo, hi, more) =
        if within (i + 1, lo, hi)
           andalso List.all (fn k => within (i + 1 + k, 0x80, 0xBF))
                            (List.tabulate (more, fn k => k + 1))
        then loop (i + 2 + more)
        else ill ()
      and loop i =
        if i >= size then s
        else
          let val b = byteAt (s, i)
          in
            if b < 0x80 then loop (i + 1)
            else if b < 0xC2 then ill ()
            else if b < 0xE0 then multi (i, 0x80, 0xBF, 0)
            else if b = 0xE0 then multi (i, 0xA0, 0xBF, 1)
            else if b = 0xED then multi (i, 0x80, 0x9F, 1)
            else if b < 0xF0 then multi (i, 0x80, 0xBF, 1)
            else if b = 0xF0 then multi (i, 0x90, 0xBF, 2)
            else if b < 0xF4 then multi (i, 0x80, 0xBF, 2)
            else if b = 0xF4 then multi (i, 0x80, 0x8F, 2)
            else ill ()
          end
    in loop 0 end

  (* 1..7 unused bits at the end of a nonempty [bytes], all of them zero *)
  fun checkPartial (unused, bytes) =
    let val n = String.size bytes
    in
      if unused < 1 orelse unused > 7 then bad (BadValue, "BIT STRING: bad unused-bit count")
      else if n = 0 then bad (BadValue, "BIT STRING: unused bits in an empty string")
      else if byteAt (bytes, n - 1) mod Word.toInt (Word.<< (0w1, Word.fromInt unused)) <> 0
      then bad (BadValue, "BIT STRING: nonzero padding bits")
      else ()
    end

  (* The largest OID subidentifier and tag number handled, 2^31-1: the same
     on every compiler, whatever the size of the host int. *)
  val maxSub = 2147483647

  (* ---- dates and times ----

     DER allows one form of each time type (11.7, 11.8): UTC with a final
     "Z", seconds always present, and in GeneralizedTime a fraction only when
     nonzero, with "." and no trailing zeros. *)

  fun isLeap y = y mod 4 = 0 andalso (y mod 100 <> 0 orelse y mod 400 = 0)

  fun daysIn (y, m) =
    if m = 2 then (if isLeap y then 29 else 28)
    else if m = 4 orelse m = 6 orelse m = 9 orelse m = 11 then 30
    else 31

  fun checkFields (what, {year, month, day, hour, minute, second, fraction} : time) =
    let fun range (name, v, lo, hi) =
          if v < lo orelse v > hi
          then bad (OutOfRange, what ^ ": " ^ name ^ " out of range") else ()
    in
      range ("month", month, 1, 12);
      range ("day", day, 1, daysIn (year, month));
      range ("hour", hour, 0, 23);
      range ("minute", minute, 0, 59);
      range ("second", second, 0, 59)
    end

  fun checkFraction f =
    if not (CharVector.all Char.isDigit f)
    then bad (BadValue, "GeneralizedTime: fraction must be digits")
    else if f <> "" andalso String.sub (f, String.size f - 1) = #"0"
    then bad (NonMinimal, "GeneralizedTime: trailing zero in the fraction")
    else ()

  fun pad (width, v) = StringCvt.padLeft #"0" width (Int.toString v)

  (* the value of the [n] decimal digits of [s] starting at [i] *)
  fun digitsAt what s (i, n) =
    let fun go (j, v) =
          if j = i + n then v
          else
            let val c = String.sub (s, j)
            in if Char.isDigit c then go (j + 1, v * 10 + (Char.ord c - 48))
               else bad (BadValue, what ^ ": digit expected")
            end
    in go (i, 0) end

  (* UTCTime carries a two-digit year; RFC 5280 4.1.2.5.1 reads 50..99 as
     19YY and 00..49 as 20YY. *)
  fun encodeUtc (t as {year, month, day, hour, minute, second, fraction} : time) =
    if year < 1950 orelse year > 2049
    then bad (OutOfRange, "UTCTime: year outside 1950..2049")
    else if fraction <> "" then bad (BadValue, "UTCTime: no fraction allowed")
    else
      ( checkFields ("UTCTime", t)
      ; String.concat [pad (2, year mod 100), pad (2, month), pad (2, day),
                       pad (2, hour), pad (2, minute), pad (2, second), "Z"] )

  fun decodeUtc s : time =
    if String.size s <> 13 orelse String.sub (s, 12) <> #"Z"
    then bad (BadValue, "UTCTime: not of the form YYMMDDHHMMSSZ")
    else
      let
        val num = digitsAt "UTCTime" s
        val yy = num (0, 2)
        val t = {year = if yy >= 50 then 1900 + yy else 2000 + yy,
                 month = num (2, 2), day = num (4, 2), hour = num (6, 2),
                 minute = num (8, 2), second = num (10, 2), fraction = ""}
      in checkFields ("UTCTime", t); t end

  fun encodeGenTime (t as {year, month, day, hour, minute, second, fraction} : time) =
    if year < 0 orelse year > 9999
    then bad (OutOfRange, "GeneralizedTime: year outside 0..9999")
    else
      ( checkFields ("GeneralizedTime", t)
      ; checkFraction fraction
      ; String.concat [pad (4, year), pad (2, month), pad (2, day),
                       pad (2, hour), pad (2, minute), pad (2, second),
                       if fraction = "" then "" else "." ^ fraction, "Z"] )

  fun decodeGenTime s : time =
    let
      val n = String.size s
      fun form () = bad (BadValue, "GeneralizedTime: not of the form YYYYMMDDHHMMSS[.f]Z")
      val () = if n < 15 orelse String.sub (s, n - 1) <> #"Z" then form () else ()
      val num = digitsAt "GeneralizedTime" s
      val fraction =
        if n = 15 then ""
        else if String.sub (s, 14) <> #"." orelse n = 16 then form ()
        else String.substring (s, 15, n - 16)
      val t = {year = num (0, 4), month = num (4, 2), day = num (6, 2),
               hour = num (8, 2), minute = num (10, 2), second = num (12, 2),
               fraction = fraction}
    in checkFields ("GeneralizedTime", t); checkFraction fraction; t end

  fun compareTime (a : time, b : time) =
    let
      fun ints (t : time) =
        [#year t, #month t, #day t, #hour t, #minute t, #second t]
      (* ".5" and ".50" are the same instant *)
      fun trim f =
        let fun go n = if n > 0 andalso String.sub (f, n - 1) = #"0" then go (n - 1) else n
        in String.substring (f, 0, go (String.size f)) end
    in
      case List.collate Int.compare (ints a, ints b) of
        EQUAL => String.compare (trim (#fraction a), trim (#fraction b))
      | other => other
    end

  fun timeToString ({year, month, day, hour, minute, second, fraction} : time) =
    String.concat [pad (4, year), "-", pad (2, month), "-", pad (2, day), "T",
                   pad (2, hour), ":", pad (2, minute), ":", pad (2, second),
                   if fraction = "" then "" else "." ^ fraction, "Z"]

  (* ================= ENCODE ================= *)

  (* big-endian base-256 digits of a non-negative host int (>= 0) *)
  fun lenDigits n = if n = 0 then [] else lenDigits (n div 256) @ [n mod 256]

  fun encodeLen len =
    if len < 128 then chr len
    else
      let val ds = lenDigits len
      in chr (0x80 + List.length ds) ^ String.concat (List.map chr ds) end

  (* the number of octets [encodeLen len] takes *)
  fun lenSize len =
    if len < 128 then 1 else 1 + List.length (lenDigits len)


  (* ---- INTEGER: minimal two's complement (8.3) ----

     For n >= 0 take v = n, for n < 0 take v = -n - 1; the two's-complement
     octets of n are then the big-endian octets of v, padded to
     bitLength v div 8 + 1 octets so the top bit is clear, and inverted when n
     is negative.  Linear in the size of n. *)
  val zero = B.fromInt 0
  val one  = B.fromInt 1

  val invert = String.map (fn c => Char.chr (255 - Char.ord c))

  fun encodeIntContent n =
    let
      val neg = B.compare (n, zero) = LESS
      val v = if neg then B.sub (B.~ n, one) else n
      val mag = Byte.bytesToString (B.toBytes v)
      val octets = B.bitLength v div 8 + 1
      val padded = if String.size mag < octets then "\000" ^ mag else mag
    in if neg then invert padded else padded end

  (* ---- OBJECT IDENTIFIER (8.19) and RELATIVE-OID (8.20) ---- *)

  (* base-128, big-endian, continuation bit on every byte but the last *)
  fun base128 v =
    let
      fun groupsLE n = if n < 128 then [n] else (n mod 128) :: groupsLE (n div 128)
      val be = List.rev (groupsLE v)
      val n = List.length be
      fun mark (_, []) = []
        | mark (i, x :: xs) = (if i < n - 1 then x + 0x80 else x) :: mark (i + 1, xs)
    in mark (0, be) end

  fun subsToString subs =
    String.concat (List.map chr (List.concat (List.map base128 subs)))

  fun encodeOidContent arcs =
    case arcs of
      (a0 :: a1 :: rest) =>
        if a0 < 0 orelse a0 > 2 then bad (BadValue, "OID: first arc must be 0, 1 or 2")
        else if a1 < 0 then bad (BadValue, "OID: negative arc")
        else if a0 < 2 andalso a1 >= 40 then bad (BadValue, "OID: second arc out of range")
        else if List.exists (fn x => x < 0) rest then bad (BadValue, "OID: negative arc")
        else if a1 > maxSub - 40 * a0 orelse List.exists (fn x => x > maxSub) rest
        then bad (OutOfRange, "OID: arc too large")
        else subsToString ((40 * a0 + a1) :: rest)
    | _ => bad (BadValue, "OID: needs at least two arcs")

  fun encodeRelOidContent arcs =
    if List.null arcs then bad (BadValue, "RELATIVE-OID: needs at least one arc")
    else if List.exists (fn x => x < 0) arcs then bad (BadValue, "RELATIVE-OID: negative arc")
    else if List.exists (fn x => x > maxSub) arcs then bad (OutOfRange, "RELATIVE-OID: arc too large")
    else subsToString arcs

  (* ---- identifier octets (8.1.2) ---- *)

  fun checkTag tag =
    if tag < 0 then bad (BadValue, "tag number must not be negative")
    else if tag > maxSub then bad (OutOfRange, "tag number too large")
    else ()

  fun identOctets (class, constructed, tag) =
    let val lead = classNum class * 64 + (if constructed then constructedBit else 0)
    in
      checkTag tag;
      if tag < 31 then chr (lead + tag)
      else chr (lead + 31) ^ String.concat (List.map chr (base128 tag))
    end

  fun identSize tag = if tag < 31 then 1 else 1 + List.length (base128 tag)

  fun checkContext n =
    if n < 0 orelse n > 30 then bad (BadValue, "Context: tag out of range (0..30)") else ()


  (* ---- building an encoding in one pass ----

     [build] turns a value into a tree of pieces, checking it on the way in
     the order the octets are written (so the first fault in the value is the
     one reported), and returns the size of the encoding with it.  A piece
     refers to the strings of the value; nothing is copied until [flat] lists
     the pieces and one [String.concat] joins them.  Encoding therefore takes
     time linear in the size of the result however deeply the value is
     nested. *)
  datatype piece =
      Leaf of string * string        (* header octets, contents *)
    | Node of string * piece list    (* header octets, elements in reverse *)

  (* the size does not fit the fixed bound of [size] *)
  exception TooBig

  (* [plus] adds two sizes; [size] passes one that stops at 2^31-1 *)
  fun build plus der =
    let
      fun prim (id, lead, contents) =
        let
          val n = plus (String.size lead, String.size contents)
          val h = String.concat [id, encodeLen n, lead]
        in (Leaf (h, contents), plus (String.size h, String.size contents)) end
      fun cons (id, ds) =
        let
          fun loop ([], acc, n) = (acc, n)
            | loop (d :: rest, acc, n) =
                let val (p, m) = build plus d in loop (rest, p :: acc, plus (n, m)) end
          val (kids, n) = loop (ds, [], 0)
          val h = id ^ encodeLen n
        in (Node (h, kids), plus (String.size h, n)) end
      fun simple (tag, contents) = prim (chr tag, "", contents)
    in
      case der of
        Bool b => simple (tBool, if b then chr 0xFF else chr 0x00)
      | Int n => simple (tInt, encodeIntContent n)
      | Bytes s => simple (tOctet, s)
      | BitString s => prim (chr tBits, chr 0, s)
      | BitStringPartial {unused, bytes} =>
          (checkPartial (unused, bytes); prim (chr tBits, chr unused, bytes))
      | Null => simple (tNull, "")
      | Oid arcs => simple (tOid, encodeOidContent arcs)
      | Utf8 s => simple (tUtf8, checkUtf8 s)
      | PrintableString s => simple (tPrint, checkPrintable s)
      | Seq ds => cons (chr (tSeq + constructedBit), ds)
      | Set ds => cons (chr (tSet + constructedBit), ds)
      | Context (n, d) =>
          (checkContext n; cons (chr (contextClass + constructedBit + n), [d]))
      | UtcTime t => simple (tUtc, encodeUtc t)
      | GeneralizedTime t => simple (tGenTime, encodeGenTime t)
      | Ia5 s => simple (tIa5, checkIa5 s)
      | Numeric s => simple (tNumeric, checkNumeric s)
      | Visible s => simple (tVisible, checkVisible s)
      | T61 s => simple (tT61, s)
      | Bmp s => simple (tBmp, checkBmp s)
      | UniversalStr s => simple (tUniversal, checkUniversal s)
      | Enumerated n => simple (tEnum, encodeIntContent n)
      | RelativeOid arcs => simple (tRelOid, encodeRelOidContent arcs)
      | Raw {class, constructed, tag, content} =>
          prim (identOctets (class, constructed, tag), "", content)
    end

  (* the strings of a piece, in order, in front of [tail] *)
  fun flat (Leaf (h, c), tail) = h :: c :: tail
    | flat (Node (h, kids), tail) = h :: List.foldl flat tail kids

  fun enc der = String.concat (flat (#1 (build (op +) der), []))

  (* A result too large for a host int is reported as [Size], as joining the
     strings would. *)
  fun encode der = lift enc der handle Overflow => raise Size

  (* the largest size [size] reports, 2^31-1 *)
  fun cappedPlus (a, b) = if a > maxSub - b then raise TooBig else a + b

  fun size der =
    #2 (lift (build cappedPlus) der)
    handle TooBig => raise Asn1 "size: encoding larger than 2^31-1 octets"

  (* Stable merge sort of (key, value) pairs by key: n log n comparisons.
     The order of equal keys is the order given. *)
  fun sortBy cmp ds =
    let
      fun merge (xs, [], acc) = List.revAppend (acc, xs)
        | merge ([], ys, acc) = List.revAppend (acc, ys)
        | merge (xs as x :: xt, ys as y :: yt, acc) =
            if cmp (#1 y, #1 x) = LESS then merge (xs, yt, y :: acc)
            else merge (xt, ys, x :: acc)
      fun sort (xs, n) =
        if n <= 1 then xs
        else
          let val h = n div 2
          in merge (sort (List.take (xs, h), h), sort (List.drop (xs, h), n - h), []) end
    in List.map #2 (sort (ds, List.length ds)) end

  (* the encoding of each element, in the order given; the first element that
     cannot be encoded raises *)
  fun keyed key ds =
    let fun loop ([], acc) = List.rev acc
          | loop (d :: rest, acc) = loop (rest, (key d, d) :: acc)
    in loop (ds, []) end

  fun setOf ds = Set (sortBy String.compare (keyed encode ds))

  (* ================= DECODE ================= *)

  (* Where an element is being read: at the top of the input, where running
     out of bytes means the input is truncated; inside a container, where it
     means the element overruns it; or for [frameLength], where the contents
     need not be present at all. *)
  datatype mode = Top | Inner | Frame

  (* the largest element size [frameLength] reports, 2^30-1 *)
  val frameCap = 1073741823

  fun short (mode, p, m) =
    case mode of
      Inner => err (p, BadValue, "element overruns its container")
    | _ => err (p, Truncated, m)

  (* Read a DEFINITE length at [pos], with [stop] the end of the enclosing
     element; returns (length, posAfterLen).  In the long form the length is
     compared with the room left before each multiply, so it cannot overflow
     a host int of any width (10.1: definite, and in the fewest octets). *)
  fun readLen (s, pos, stop, mode) =
    let
      val () = if pos >= stop then short (mode, pos, "truncated length") else ()
      val b0 = byteAt (s, pos)
    in
      if b0 < 0x80 then (b0, pos + 1)
      else if b0 = 0x80 then err (pos, Indefinite, "indefinite length not allowed in DER")
      else if b0 = 0xFF then err (pos, Unsupported, "reserved length octet 0xFF")
      else
        let val n = b0 - 0x80
        in
          if pos + 1 < stop andalso byteAt (s, pos + 1) = 0
          then err (pos + 1, NonMinimal, "non-minimal length (leading zero)")
          else if mode = Frame andalso n > 4
          then err (pos, OutOfRange, "length too large")
          else if pos + n >= stop then short (mode, stop, "truncated long-form length")
          else
            let
              (* bytes left for contents ([Frame] reads from offset 0, so
                 pos + 1 + n is the size of the header) *)
              val limit = (if mode = Frame then frameCap else stop) - (pos + 1 + n)
              fun over () =
                if mode = Frame then err (pos, OutOfRange, "length too large")
                else short (mode, pos, "length exceeds input")
              fun loop (i, acc) =
                if i = n then acc
                else
                  let val b = byteAt (s, pos + 1 + i)
                  in
                    if b > limit orelse acc > (limit - b) div 256
                    then over ()
                    else loop (i + 1, acc * 256 + b)
                  end
              val len = loop (0, 0)
            in
              if len < 128
              then err (pos, NonMinimal, "non-minimal length (should be short form)")
              else (len, pos + 1 + n)
            end
        end
    end

  (* Read the identifier and length octets of the element at [pos], which
     must end at or before [stop] (except in [Frame] mode). *)
  fun header (s, pos, stop, mode) =
    let
      val () = if pos >= stop then short (mode, pos, "truncated identifier") else ()
      val id = byteAt (s, pos)
      val low = id mod 32
      val (tag, lpos) =
        if low < 31 then (low, pos + 1)
        else
          (* high-tag-number form (8.1.2.4): base 128, fewest octets, and
             only for tag numbers the low form cannot hold *)
          let
            fun loop (i, v) =
              if i >= stop then short (mode, i, "truncated tag number")
              else
                let
                  val b = byteAt (s, i)
                  val () = if i = pos + 1 andalso b = 0x80
                           then err (i, NonMinimal, "non-minimal tag number") else ()
                  val lo = b mod 128
                  val () = if v > (maxSub - lo) div 128
                           then err (i, OutOfRange, "tag number too large") else ()
                  val v' = v * 128 + lo
                in
                  if b < 0x80 then (v', i + 1) else loop (i + 1, v')
                end
            val (t, next) = loop (pos + 1, 0)
          in
            if t < 31
            then err (pos, NonMinimal, "high-tag-number form used for a tag below 31")
            else (t, next)
          end
      val (len, cstart) = readLen (s, lpos, stop, mode)
      val () = if mode <> Frame andalso len > stop - cstart
               then short (mode, pos, "length exceeds input") else ()
    in
      {cls = id div 64, constructed = (id div 32) mod 2 = 1, tag = tag,
       cstart = cstart, cend = cstart + len}
    end

  (* ---- INTEGER ---- *)
  fun decodeIntContent s =
    let
      val len = String.size s
      val () = if len = 0 then bad (BadValue, "empty INTEGER") else ()
      val b0 = byteAt (s, 0)
      val () =
        if len > 1 then
          let val b1 = byteAt (s, 1)
          in
            if (b0 = 0x00 andalso b1 < 0x80) orelse (b0 = 0xFF andalso b1 >= 0x80)
            then bad (NonMinimal, "non-minimal INTEGER") else ()
          end
        else ()
      (* [B.fromBytes] shifts its whole accumulator once per octet, so long
         inputs are split in half and joined with a single shift *)
      fun magnitude t =
        let val n = String.size t
        in
          if n <= 64 then B.fromBytes (Byte.stringToBytes t)
          else
            let val h = n div 2
            in B.add (B.shl (magnitude (String.substring (t, 0, n - h)), 8 * h),
                      magnitude (String.substring (t, n - h, h)))
            end
        end
    in
      if b0 >= 0x80 then B.~ (B.add (magnitude (invert s), one)) else magnitude s
    end

  (* ---- OBJECT IDENTIFIER / RELATIVE-OID subidentifiers ---- *)
  fun decodeSubs s =
    let
      val len = String.size s
      fun readSub (j, v, first) =
        if j = len then bad (Truncated, "truncated OID subidentifier")
        else
          let
            val b = byteAt (s, j)
            val () = if first andalso b = 0x80
                     then bad (NonMinimal, "non-minimal OID subidentifier") else ()
            val low = b mod 128
            val () = if v > (maxSub - low) div 128
                     then bad (OutOfRange, "OID: arc too large") else ()
            val v' = v * 128 + low
          in
            if b < 0x80 then (v', j + 1) else readSub (j + 1, v', false)
          end
      fun loop (i, acc) =
        if i = len then List.rev acc
        else let val (v, next) = readSub (i, 0, true) in loop (next, v :: acc) end
    in loop (0, []) end

  fun decodeOidContent s =
    case decodeSubs s of
      (first :: rest) =>
        let
          val (a0, a1) =
            if first < 40 then (0, first)
            else if first < 80 then (1, first - 40)
            else (2, first - 80)
        in a0 :: a1 :: rest end
    | [] => bad (BadValue, "empty OID")

  fun decodeRelOidContent s =
    case decodeSubs s of
      [] => bad (BadValue, "empty RELATIVE-OID")
    | subs => subs

  (* ---- BIT STRING ---- *)
  fun decodeBitString s =
    let
      val len = String.size s
      val () = if len = 0 then bad (BadValue, "empty BIT STRING") else ()
      val unused = byteAt (s, 0)
      val bytes = String.extract (s, 1, NONE)
    in
      if unused = 0 then BitString bytes
      else ( checkPartial (unused, bytes)
           ; BitStringPartial {unused = unused, bytes = bytes} )
    end

  fun decodeBool s =
    if String.size s <> 1 then bad (BadValue, "BOOLEAN length")
    else case byteAt (s, 0) of
           0x00 => Bool false
         | 0xFF => Bool true
         | _ => bad (BadValue, "BOOLEAN value not 0x00/0xFF")

  fun decodeNull s = if s = "" then Null else bad (BadValue, "NULL length")

  (* ---- SET ordering ----
     DER sorts a SET by tag and a SET OF by encoding (X.690 10.3, 11.6).  The
     two look alike on the wire, so either order is accepted, but the elements
     of [s] between [pos] and [stop], already parsed, must follow one of them
     throughout.  [at] is the offset reported on failure. *)
  fun checkSetOrder (s, pos, stop, at) =
    let
      fun elements (p, acc) =
        if p = stop then List.rev acc
        else
          let val {cls, tag, cend, ...} = header (s, p, stop, Inner)
          in elements (cend, ((cls, tag), Substring.substring (s, p, cend - p)) :: acc) end
      val elems = elements (pos, [])
      fun ascending ok (x :: (rest as y :: _)) = ok (x, y) andalso ascending ok rest
        | ascending _ _ = true
      fun tagLess (((c1, t1), _), ((c2, t2), _)) =
        c1 < c2 orelse (c1 = c2 andalso t1 < t2)
    in
      if ascending (fn ((_, x), (_, y)) => Substring.compare (x, y) <> GREATER) elems
         orelse ascending tagLess elems
      then () else err (at, BadValue, "SET elements out of order")
    end

  (* ---- REAL (8.5, 11.3) ----

     The [der] type has no constructor for REAL, so a REAL stays a [Raw]
     node, but its contents must be one of the forms DER allows:
       - no octets at all: plus zero (8.5.2);
       - one octet 40, 41, 42 or 43: PLUS-INFINITY, MINUS-INFINITY,
         NOT-A-NUMBER, minus zero (8.5.9);
       - binary (first octet 1S00 00EE): base 2, scaling factor 0, the
         exponent in the fewest octets and the mantissa odd and without a
         leading zero octet (11.3.1, 8.5.7);
       - decimal (first octet 03, ISO 6093 NR3): [-]digits ".E" exponent,
         the mantissa neither starting nor ending with 0, the exponent "+0"
         or [-] followed by digits not starting with 0 (11.3.2). *)
  val tReal = 9

  fun checkReal s =
    let
      val n = String.size s
      fun at i = byteAt (s, i)
      fun binary b0 =
        let
          val () = if (b0 div 16) mod 4 <> 0
                   then bad (BadValue, "REAL: base must be 2 in DER") else ()
          val () = if (b0 div 4) mod 4 <> 0
                   then bad (BadValue, "REAL: scaling factor must be zero in DER") else ()
          val form = b0 mod 4
          val (estart, elen) =
            if form < 3 then (1, form + 1)
            else if n < 2 then bad (Truncated, "REAL: truncated exponent")
            else (2, at 1)
          val () = if form = 3 andalso elen < 4
                   then bad (NonMinimal, "REAL: exponent length not in the shortest form")
                   else ()
          val mstart = estart + elen
          val () = if mstart >= n
                   then bad (Truncated, "REAL: truncated exponent or missing mantissa") else ()
          val () =
            if elen > 1
               andalso ((at estart = 0x00 andalso at (estart + 1) < 0x80)
                        orelse (at estart = 0xFF andalso at (estart + 1) >= 0x80))
            then bad (NonMinimal, "REAL: non-minimal exponent") else ()
          val () = if at mstart = 0
                   then bad (NonMinimal, "REAL: mantissa is zero or has a leading zero octet")
                   else ()
        in
          if at (n - 1) mod 2 = 0
          then bad (NonMinimal, "REAL: mantissa must be odd in DER") else ()
        end
      fun decimal () =
        let
          fun ill () = bad (BadValue, "REAL: not the decimal form DER allows")
          fun digit i = i < n andalso Char.isDigit (String.sub (s, i))
          fun digits i = if digit i then digits (i + 1) else i
          val m0 = if n > 1 andalso at 1 = 0x2D then 2 else 1      (* "-" *)
          val m1 = digits m0
          val () = if m1 = m0 orelse at m0 = 0x30 orelse at (m1 - 1) = 0x30
                   then ill () else ()
          val () = if m1 + 1 < n andalso at m1 = 0x2E andalso at (m1 + 1) = 0x45
                   then () else ill ()                               (* ".E" *)
          val e0 = m1 + 2
        in
          if e0 + 2 = n andalso at e0 = 0x2B andalso at (e0 + 1) = 0x30 then ()  (* "+0" *)
          else
            let
              val e1 = if e0 < n andalso at e0 = 0x2D then e0 + 1 else e0
              val e2 = digits e1
            in
              if e2 = e1 orelse e2 <> n orelse at e1 = 0x30 then ill () else ()
            end
        end
    in
      if n = 0 then s
      else
        let val b0 = at 0
        in
          ( if b0 >= 0x80 then binary b0
            else if b0 >= 0x40 then
              (if n = 1 andalso b0 <= 0x43 then ()
               else bad (BadValue, "REAL: unknown special value"))
            else if b0 = 0x03 then decimal ()
            else bad (BadValue, "REAL: decimal form must be ISO 6093 NR3 in DER")
          ; s )
        end
    end

  (* ---- the forms of the universal types the [der] type has no constructor
     for (X.680 table 1; X.690 8.18, 8.21, 8.25, 8.26, 10.2) ---- *)
  datatype form = PrimitiveOnly | ConstructedOnly | Reserved | EitherForm

  fun universalForm tag =
    if tag = 0 orelse tag = 15 then Reserved
    (* ObjectDescriptor, TIME, VideotexString, GraphicString, GeneralString,
       DATE, TIME-OF-DAY, DATE-TIME, DURATION, OID-IRI, RELATIVE-OID-IRI: in
       DER a string type is never constructed (10.2) *)
    else if tag = 7 orelse tag = 14 orelse tag = 21 orelse tag = 25 orelse tag = 27
            orelse (tag >= 31 andalso tag <= 36)
    then PrimitiveOnly
    (* EXTERNAL, EMBEDDED PDV, CHARACTER STRING *)
    else if tag = 8 orelse tag = 11 orelse tag = 29 then ConstructedOnly
    (* 37 and above are not assigned *)
    else EitherForm

  (* the nesting limit of the wide decoders unless [decodeWith] gives one *)
  val defaultMaxDepth = 128

  (* ================= THE WIDE DECODER =================

     Recursive descent over [s] from [pos], within an element ending at
     [stop]; returns (value, posAfterValue).  [depth] is the nesting level of
     this element and [maxDepth] the deepest level allowed.

     [keep] is false inside a [Raw] node: there the elements are only being
     checked, and a [Raw] node found among them does not copy its contents
     (the result is thrown away).  So an octet of the input is copied at most
     twice, once by the outermost [Raw] node around it and once by the
     primitive value it belongs to, whatever the nesting. *)
  fun parse (s, pos, stop, depth, maxDepth, keep) =
    let
      val {cls, constructed, tag, cstart, cend} =
        header (s, pos, stop, if depth = 0 then Top else Inner)
      fun content () = String.substring (s, cstart, cend - cstart)
      fun notConstructed () =
        if constructed
        then err (pos, BadValue, "primitive type must not be constructed") else ()
      fun prim f =
        ( notConstructed ()
        ; ((f (content ()) handle V (k, m) => err (cstart, k, m)), cend) )
      fun kids keep' =
        if cstart = cend then []
        else if depth >= maxDepth
        then err (pos, TooDeep, "nesting deeper than the limit")
        else many (s, cstart, cend, depth + 1, maxDepth, keep', [])
      (* kept byte for byte, but a constructed element must still hold a
         series of well-formed elements *)
      fun rawNode () =
        ( if constructed then ignore (kids false) else ()
        ; (Raw {class = classOf cls, constructed = constructed, tag = tag,
                content = if keep then content () else ""}, cend) )
      fun rawChecked check =
        ( notConstructed ()
        ; ignore (check (content ()) handle V (k, m) => err (cstart, k, m))
        ; rawNode () )
    in
      case cls of
        0 (* universal *) =>
          if tag = tBool then prim decodeBool
          else if tag = tInt then prim (Int o decodeIntContent)
          else if tag = tBits then prim decodeBitString
          else if tag = tOctet then prim Bytes
          else if tag = tNull then prim decodeNull
          else if tag = tOid then prim (Oid o decodeOidContent)
          else if tag = tEnum then prim (Enumerated o decodeIntContent)
          else if tag = tUtf8 then prim (Utf8 o checkUtf8)
          else if tag = tRelOid then prim (RelativeOid o decodeRelOidContent)
          else if tag = tNumeric then prim (Numeric o checkNumeric)
          else if tag = tPrint then prim (PrintableString o checkPrintable)
          else if tag = tT61 then prim T61
          else if tag = tIa5 then prim (Ia5 o checkIa5)
          else if tag = tUtc then prim (UtcTime o decodeUtc)
          else if tag = tGenTime then prim (GeneralizedTime o decodeGenTime)
          else if tag = tVisible then prim (Visible o checkVisible)
          else if tag = tUniversal then prim (UniversalStr o checkUniversal)
          else if tag = tBmp then prim (Bmp o checkBmp)
          else if tag = tSeq then
            if not constructed then err (pos, BadValue, "SEQUENCE must be constructed")
            else (Seq (kids keep), cend)
          else if tag = tSet then
            if not constructed then err (pos, BadValue, "SET must be constructed")
            else
              let val ds = kids keep
              in checkSetOrder (s, cstart, cend, pos); (Set ds, cend) end
          else if tag = tReal then rawChecked checkReal
          else
            (case universalForm tag of
               Reserved =>
                 err (pos, Unsupported, "reserved universal tag " ^ Int.toString tag)
             | PrimitiveOnly => (notConstructed (); rawNode ())
             | ConstructedOnly =>
                 if constructed then rawNode ()
                 else err (pos, BadValue, "constructed type must not be primitive")
             | EitherForm => rawNode ())
      (* APPLICATION, context-specific and PRIVATE tags: the schema decides
         what they hold, so every one of them is a [Raw] node, whatever the
         number of elements inside *)
      | _ => rawNode ()
    end
  and many (s, pos, stop, depth, maxDepth, keep, acc) =
    if pos = stop then List.rev acc
    else
      let val (d, pos') = parse (s, pos, stop, depth, maxDepth, keep)
      in many (s, pos', stop, depth, maxDepth, keep, d :: acc) end

  fun decodeAll maxDepth s =
    let val (d, pos) = parse (s, 0, String.size s, 0, maxDepth, true)
    in
      if pos <> String.size s then err (pos, TrailingBytes, "trailing bytes after value")
      else d
    end

  fun decodeAny s = lift (decodeAll defaultMaxDepth) s

  fun decodeAnyOpt s = SOME (decodeAll defaultMaxDepth s) handle V _ => NONE | E _ => NONE

  fun decodeResult s = Ok (decodeAll defaultMaxDepth s) handle E e => Err e

  fun decodeWith {maxDepth} s =
    if maxDepth < 0 then raise Asn1 "decodeWith: maxDepth must not be negative"
    else lift (decodeAll maxDepth) s

  fun decodePrefix (s, pos) =
    if pos < 0 orelse pos > String.size s
    then raise Asn1 "decodePrefix: offset outside the input"
    else lift parse (s, pos, String.size s, 0, defaultMaxDepth, true)

  fun decodeMany s = lift many (s, 0, String.size s, 0, defaultMaxDepth, true, [])

  (* ================= THE STRICT DECODER =================

     [decode] and [decodeOpt] keep the grammar and the error messages of the
     first release of this library, because callers match on the values they
     return and rely on everything else being refused: only the twelve
     original constructors come back, and for every input the result (the
     value, or the message of the [Asn1] raised) is the one the original code
     gave.  The functions below are that code, check for check and in the
     same order, with two changes that cannot be observed in the result: the
     contents of an element are copied out only for a primitive type (the
     original copied them at every level, which made nested input quadratic),
     and a series of elements is gathered by a loop, not by recursion.

     Things the original did that look odd and are kept on purpose:
       - a length is checked against the end of the whole input, not of the
         enclosing element; an element that runs past its container is read
         to its end and the fault reported afterwards;
       - the element under a context tag is read before its size is compared
         with the tag's length;
       - the identifier octet is one octet (tag 31 is refused), and a length
         octet of FF is a truncated or oversized length like any other. *)

  (* Sort key of an identifier octet: class, then tag number. *)
  fun oldTagKey id = id div 64 * 32 + id mod 32

  (* read a DEFINITE length starting at [pos]; returns (length, posAfterLen) *)
  fun oldReadLen (s, pos) =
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

  (* the elements of [s] between [pos] and [stop], already parsed, must be in
     SET OF order (by encoding) or in SET order (by tag) throughout *)
  fun oldCheckSetOrder (s, pos, stop) =
    let
      fun elements (p, acc) =
        if p = stop then List.rev acc
        else
          let val (len, cstart) = oldReadLen (s, p + 1)
          in elements (cstart + len, Substring.substring (s, p, cstart + len - p) :: acc) end
      val elems = elements (pos, [])
      fun ascending ok (x :: (rest as y :: _)) = ok (x, y) andalso ascending ok rest
        | ascending _ _ = true
      fun tag e = oldTagKey (Char.ord (Substring.sub (e, 0)))
    in
      if ascending (fn (x, y) => Substring.compare (x, y) <> GREATER) elems
         orelse ascending (fn (x, y) => tag x < tag y) elems
      then () else raise Asn1 "SET elements out of order"
    end

  (* recursive descent over [s]; returns (value, posAfterValue) *)
  fun oldParse (s, pos) =
    let
      val size = String.size s
      val () = if pos >= size then raise Asn1 "truncated identifier" else ()
      val id = byteAt (s, pos)
      val cls = id div 64                 (* top two bits: 0=universal, 2=context *)
      val constructed = (id div 32) mod 2 = 1
      val tagnum = id mod 32
      val () = if tagnum = 31 then raise Asn1 "high-tag-number form unsupported" else ()
      val (len, cstart) = oldReadLen (s, pos + 1)
      val cend = cstart + len
      val () = if cend > size then raise Asn1 "length exceeds input" else ()
      (* the contents checks raise [V]; [lift] reports them as [Asn1] *)
      fun prim f =
        if constructed then raise Asn1 "primitive type must not be constructed"
        else (lift f (String.substring (s, cstart, len)), cend)
    in
      case cls of
        0 (* universal *) =>
          if tagnum = tBool then prim decodeBool
          else if tagnum = tInt then prim (Int o decodeIntContent)
          else if tagnum = tBits then prim decodeBitString
          else if tagnum = tOctet then prim Bytes
          else if tagnum = tNull then prim decodeNull
          else if tagnum = tOid then prim (Oid o decodeOidContent)
          else if tagnum = tUtf8 then prim (Utf8 o checkUtf8)
          else if tagnum = tPrint then prim (PrintableString o checkPrintable)
          else if tagnum = tSeq then
            if not constructed then raise Asn1 "SEQUENCE must be constructed"
            else (Seq (oldParseMany (s, cstart, cend, [])), cend)
          else if tagnum = tSet then
            if not constructed then raise Asn1 "SET must be constructed"
            else
              let val ds = oldParseMany (s, cstart, cend, [])
              in oldCheckSetOrder (s, cstart, cend); (Set ds, cend) end
          else raise Asn1 "unsupported universal tag"
      | 2 (* context-specific *) =>
          if not constructed then raise Asn1 "context tag must be constructed (explicit)"
          else
            let val (inner, ipos) = oldParse (s, cstart)
            in
              if ipos <> cend then raise Asn1 "context content is not a single TLV"
              else (Context (tagnum, inner), cend)
            end
      | _ => raise Asn1 "unsupported tag class"
    end
  and oldParseMany (s, pos, stop, acc) =
    if pos = stop then List.rev acc
    else if pos > stop then raise Asn1 "element overruns its container"
    else let val (d, pos') = oldParse (s, pos) in oldParseMany (s, pos', stop, d :: acc) end

  fun decode s =
    let val (d, pos) = oldParse (s, 0)
    in if pos <> String.size s then raise Asn1 "trailing bytes after value" else d end

  fun decodeOpt s = SOME (decode s) handle _ => NONE

  fun kindToString k =
    case k of
      Truncated => "Truncated"
    | NonMinimal => "NonMinimal"
    | Indefinite => "Indefinite"
    | BadValue => "BadValue"
    | Unsupported => "Unsupported"
    | TrailingBytes => "TrailingBytes"
    | TooDeep => "TooDeep"
    | OutOfRange => "OutOfRange"

  fun errorToString ({offset, message, ...} : error) =
    "byte " ^ Int.toString offset ^ ": " ^ message


  (* ================= TLV READER ================= *)

  fun toTlv (start, {cls, constructed, tag, cstart, cend}) : tlv =
    {class = classOf cls, constructed = constructed, tag = tag,
     start = start, contentStart = cstart, stop = cend}

  fun readTlv (s, pos) =
    if pos < 0 orelse pos > String.size s
    then raise Asn1 "readTlv: offset outside the input"
    else toTlv (pos, lift header (s, pos, String.size s, Top))

  (* a [tlv] is only a record of offsets, so check it fits the string *)
  fun checkTlv (s, {start, contentStart, stop, ...} : tlv) =
    if 0 <= start andalso start < contentStart andalso contentStart <= stop
       andalso stop <= String.size s
    then () else raise Asn1 "tlv does not fit the given string"

  fun children (s, t as {constructed, contentStart, stop, ...} : tlv) =
    let
      val () = checkTlv (s, t)
      val () = if constructed then () else raise Asn1 "children: element is primitive"
      fun loop (p, acc) =
        if p = stop then List.rev acc
        else
          let val h = header (s, p, stop, Inner)
          in loop (#cend h, toTlv (p, h) :: acc) end
    in lift loop (contentStart, []) end

  fun content (s, t as {contentStart, stop, ...} : tlv) =
    (checkTlv (s, t); String.substring (s, contentStart, stop - contentStart))

  fun raw (s, t as {start, stop, ...} : tlv) =
    (checkTlv (s, t); String.substring (s, start, stop - start))

  fun decodeTlv (s, t as {start, stop, ...} : tlv) =
    let
      val () = checkTlv (s, t)
      val (d, pos) = lift parse (s, start, stop, 0, defaultMaxDepth, true)
    in
      if pos = stop then d else raise Asn1 "tlv does not fit the given string"
    end

  fun frameLength s =
    SOME (#cend (header (s, 0, String.size s, Frame)))
    handle E {kind = Truncated, ...} => NONE
         | E {message, ...} => raise Asn1 message

  (* ================= TAGGING HELPERS ================= *)

  (* the header of an encoding this structure has just produced *)
  fun ownHeader e = header (e, 0, String.size e, Top)

  fun setByTag ds =
    let
      fun key d = let val {cls, tag, ...} = ownHeader (encode d) in (cls, tag) end
      fun cmp ((c1, t1), (c2, t2)) =
        if c1 <> c2 then Int.compare (c1, c2) else Int.compare (t1, t2)
    in Set (sortBy cmp (keyed key ds)) end

  fun implicit (class, tag) d =
    let
      val () = lift checkTag tag
      val e = encode d
      val {constructed, cstart, cend, ...} = ownHeader e
    in
      Raw {class = class, constructed = constructed, tag = tag,
           content = String.substring (e, cstart, cend - cstart)}
    end

  fun explicit (class, tag) d =
    ( lift checkTag tag
    ; Raw {class = class, constructed = true, tag = tag, content = encode d} )

  fun asUniversal n d =
    let
      val e = encode d
      val {constructed, cstart, cend, ...} = ownHeader e
      val body = String.substring (e, cstart, cend - cstart)
    in
      decodeAny (encode (Raw {class = Universal, constructed = constructed,
                              tag = n, content = body}))
    end

  fun elements d =
    case d of
      Seq ds => ds
    | Set ds => ds
    | Context (_, inner) => [inner]
    | Raw {constructed = true, content, ...} => decodeMany content
    | _ => raise Asn1 "elements: value is primitive"

  (* ================= COMPARISON AND DISPLAY ================= *)

  fun equal (a, b) =
    case (a, b) of
      (Bool x, Bool y) => x = y
    | (Int x, Int y) => B.compare (x, y) = EQUAL
    | (Bytes x, Bytes y) => x = y
    | (BitString x, BitString y) => x = y
    | (BitStringPartial x, BitStringPartial y) => x = y
    | (Null, Null) => true
    | (Oid x, Oid y) => x = y
    | (Utf8 x, Utf8 y) => x = y
    | (PrintableString x, PrintableString y) => x = y
    | (Seq x, Seq y) => allEqual (x, y)
    | (Set x, Set y) => allEqual (x, y)
    | (Context (tx, dx), Context (ty, dy)) => tx = ty andalso equal (dx, dy)
    | (UtcTime x, UtcTime y) => x = y
    | (GeneralizedTime x, GeneralizedTime y) => x = y
    | (Ia5 x, Ia5 y) => x = y
    | (Numeric x, Numeric y) => x = y
    | (Visible x, Visible y) => x = y
    | (T61 x, T61 y) => x = y
    | (Bmp x, Bmp y) => x = y
    | (UniversalStr x, UniversalStr y) => x = y
    | (Enumerated x, Enumerated y) => B.compare (x, y) = EQUAL
    | (RelativeOid x, RelativeOid y) => x = y
    | (Raw x, Raw y) => x = y
    | _ => false
  and allEqual ([], []) = true
    | allEqual (x :: xs, y :: ys) = equal (x, y) andalso allEqual (xs, ys)
    | allEqual _ = false


  fun compare (a, b) = String.compare (encode a, encode b)

  val hexDigits = "0123456789ABCDEF"

  fun hex s =
    "0x" ^ CharVector.tabulate (2 * String.size s, fn i =>
             let val n = Char.ord (String.sub (s, i div 2))
             in String.sub (hexDigits, if i mod 2 = 0 then n div 16 else n mod 16) end)

  fun quote s = "\"" ^ String.toString s ^ "\""

  fun oidToString arcs = String.concatWith "." (List.map Int.toString arcs)

  fun classToString Universal = "Universal"
    | classToString Application = "Application"
    | classToString ContextSpecific = "ContextSpecific"
    | classToString Private = "Private"

  (* The pieces of the rendering are gathered in reverse and joined once, so
     a deeply nested value costs no more than a flat one of the same size. *)
  fun toString der =
    let
      fun go (der, acc) =
        case der of
          Bool b => Bool.toString b :: "Bool " :: acc
        | Int n => B.toString n :: "Int " :: acc
        | Bytes s => hex s :: "Bytes " :: acc
        | BitString s => hex s :: "BitString " :: acc
        | BitStringPartial {unused, bytes} =>
            "}" :: hex bytes :: ", bytes = " :: Int.toString unused
            :: "BitStringPartial {unused = " :: acc
        | Null => "Null" :: acc
        | Oid arcs => oidToString arcs :: "Oid " :: acc
        | Utf8 s => quote s :: "Utf8 " :: acc
        | PrintableString s => quote s :: "PrintableString " :: acc
        | Seq ds => list (ds, "Seq [" :: acc)
        | Set ds => list (ds, "Set [" :: acc)
        | Context (n, d) => ")" :: go (d, ", " :: Int.toString n :: "Context (" :: acc)
        | UtcTime t => timeToString t :: "UtcTime " :: acc
        | GeneralizedTime t => timeToString t :: "GeneralizedTime " :: acc
        | Ia5 s => quote s :: "Ia5 " :: acc
        | Numeric s => quote s :: "Numeric " :: acc
        | Visible s => quote s :: "Visible " :: acc
        | T61 s => quote s :: "T61 " :: acc
        | Bmp s => hex s :: "Bmp " :: acc
        | UniversalStr s => hex s :: "UniversalStr " :: acc
        | Enumerated n => B.toString n :: "Enumerated " :: acc
        | RelativeOid arcs => oidToString arcs :: "RelativeOid " :: acc
        | Raw {class, constructed, tag, content} =>
            "}" :: hex content :: ", content = " :: Int.toString tag :: ", tag = "
            :: Bool.toString constructed :: ", constructed = " :: classToString class
            :: "Raw {class = " :: acc
      and list (ds, acc) =
        let
          fun loop ([], acc) = acc
            | loop ([d], acc) = go (d, acc)
            | loop (d :: rest, acc) = loop (rest, ", " :: go (d, acc))
        in "]" :: loop (ds, acc) end
    in String.concat (List.rev (go (der, []))) end

  (* ================= NAMED BITS ================= *)

  (* The index is compared octet by octet, never multiplied, so no string is
     long enough to overflow a host int. *)
  fun bitAt (der, i) =
    let
      (* [last] is the number of bits used in the final octet *)
      fun test (bytes, last) =
        let
          val n = String.size bytes
          val octet = if i < 0 then ~1 else i div 8
        in
          i >= 0 andalso octet < n
          andalso (octet < n - 1 orelse i mod 8 < last)
          andalso Word.andb (Word.fromInt (byteAt (bytes, octet)),
                             Word.>> (0wx80, Word.fromInt (i mod 8))) <> 0w0
        end
    in
      case der of
        BitString bytes => test (bytes, 8)
      | BitStringPartial {unused, bytes} =>
          (lift checkPartial (unused, bytes); test (bytes, 8 - unused))
      | _ => raise Asn1 "bitAt: not a BIT STRING"
    end

  (* ================= OID TEXT FORM ================= *)

  fun oidFromString s =
    let
      fun arc f =
        let
          val n = String.size f
          fun go (i, v) =
            if i = n then SOME v
            else
              let val d = Char.ord (String.sub (f, i)) - 48
              in if v > (maxSub - d) div 10 then NONE else go (i + 1, v * 10 + d) end
        in
          if n = 0 orelse not (CharVector.all Char.isDigit f)
             orelse (n > 1 andalso String.sub (f, 0) = #"0")
          then NONE else go (0, 0)
        end
      fun all ([], acc) = SOME (List.rev acc)
        | all (f :: fs, acc) =
            (case arc f of NONE => NONE | SOME v => all (fs, v :: acc))
    in
      case all (String.fields (fn c => c = #".") s, []) of
        SOME (arcs as a0 :: a1 :: _) =>
          if a0 > 2 orelse (a0 < 2 andalso a1 >= 40) orelse a1 > maxSub - 40 * a0
          then NONE else SOME arcs
      | _ => NONE
    end

  val oidCompare = List.collate Int.compare

  fun oidIsPrefix ([], _) = true
    | oidIsPrefix (_, []) = false
    | oidIsPrefix (p :: ps, x :: xs : int list) = p = x andalso oidIsPrefix (ps, xs)
end
