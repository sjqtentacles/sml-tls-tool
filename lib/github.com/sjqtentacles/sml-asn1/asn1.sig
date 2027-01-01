(* asn1.sig

   ASN.1 DER (Distinguished Encoding Rules) in pure Standard ML.

   DER is the canonical, length-prefixed binary form used by X.509
   certificates, PKCS, and most cryptographic on-the-wire formats.  Every
   value has exactly one valid encoding, so [encode] is a function and the
   decoders are strict: they reject anything that is not minimally encoded
   (redundant INTEGER leading bytes, long-form lengths that should be short,
   indefinite lengths, SET elements out of order, trailing garbage, ...).

   There are TWO decoders, and which one a function uses matters:

     - the STRICT decoder, [decode] and [decodeOpt].  It accepts the common
       subset this library started with (the first twelve constructors of
       [der], BOOLEAN to explicit context tags) and refuses everything else.
       Its grammar and its error messages are frozen: code that matches on
       its result can rely on never meeting another constructor, and on
       input outside the subset being refused.  No depth limit.

     - the WIDE decoder, [decodeAny], [decodeAnyOpt], [decodeResult],
       [decodeWith], [decodePrefix], [decodeMany], [decodeTlv] (and
       [asUniversal], [elements], which use it).  It accepts all of DER:
       the other universal types, APPLICATION, context-specific and PRIVATE
       tags, tag numbers above 30.  What [der] has no constructor for is
       kept as a lossless [Raw] node.  Nesting is limited to
       [defaultMaxDepth] levels unless [decodeWith] says otherwise.

   Besides the [der] tree there is an offset-aware TLV reader ([readTlv],
   [children], [raw], ...), for callers that need the exact bytes of an
   element (a signature covers the bytes as sent, not a re-encoding), and
   structured errors ([decodeResult]) carrying a byte offset and a kind.

   All decoders take time linear in the size of the input, however deeply
   it is nested (up to a factor log n for the order check of SETs nested in
   SETs and for the conversion of a very long INTEGER).

   Arbitrary-precision INTEGER values are carried by the vendored
   [BigInt] structure (sml-bigint), so values far beyond the host [Int]
   range round-trip exactly.  Encoded values are plain [string]s of bytes
   (one byte per [char], codepoints 0..255), which keeps the library pure
   and identical across MLton and Poly/ML.

   References: ITU-T X.680 and X.690 (2021), RFC 5280 (UTCTime pivot). *)

signature ASN1 =
sig
  (* The four tag classes of an identifier octet (X.690 8.1.2.2). *)
  datatype class = Universal | Application | ContextSpecific | Private

  (* A UTC date and time.  [fraction] holds the digits after the decimal
     point of the seconds ("" for none, never ending in "0"); it is always ""
     in a [UtcTime]. *)
  type time = {year : int, month : int, day : int,
               hour : int, minute : int, second : int, fraction : string}

  (* ASN.1 values.  [Context (n, d)] is an explicit context-specific tag [n]
     (0..30) wrapping an inner value [d].

     [Context] is what the STRICT decoder returns for a context tag.  The
     WIDE decoder never returns [Context]: there every context-specific
     element, whether it holds no element, one or several, is a [Raw] node
     with [class = ContextSpecific] (the same bytes; [Context (n, d)] and
     [explicit (ContextSpecific, n) d] encode alike).  Use [elements] or
     [asUniversal] to look inside either form.

     The constructors from [UtcTime] on are returned by the WIDE decoder
     only. *)
  datatype der =
      Bool of bool
    | Int of BigInt.int
    | Bytes of string            (* OCTET STRING *)
    | BitString of string        (* whole-octet bit string, 0 unused bits *)
    | BitStringPartial of {unused : int, bytes : string}
                                 (* bit string whose last octet has 1..7 unused
                                    low bits, which must be zero *)
    | Null
    | Oid of int list            (* object identifier arcs, >= 2 arcs, each
                                    at most 2^31-1 (2^31-81 after a leading 2) *)
    | Utf8 of string             (* UTF8String; must be well-formed UTF-8 *)
    | PrintableString of string  (* letters, digits, space and '()+,-./:=? *)
    | Seq of der list            (* SEQUENCE *)
    | Set of der list            (* SET, encoded in the given order; see [setOf] *)
    | Context of int * der       (* explicit context-specific tag (see above) *)
    | UtcTime of time            (* YYMMDDHHMMSSZ, years 1950..2049 *)
    | GeneralizedTime of time    (* YYYYMMDDHHMMSS[.f]Z, years 0..9999 *)
    | Ia5 of string              (* IA5String: bytes 0..127 *)
    | Numeric of string          (* NumericString: digits and space *)
    | Visible of string          (* VisibleString: bytes 32..126 *)
    | T61 of string              (* TeletexString: any bytes, not interpreted *)
    | Bmp of string              (* BMPString: two octets per character, big
                                    endian; no surrogates (D800..DFFF) *)
    | UniversalStr of string     (* UniversalString: four octets per character,
                                    big endian, at most U+10FFFF, no surrogates *)
    | Enumerated of BigInt.int   (* ENUMERATED, encoded like INTEGER *)
    | RelativeOid of int list    (* RELATIVE-OID arcs, >= 1 arc, each at most 2^31-1 *)
    | Raw of {class : class, constructed : bool, tag : int, content : string}
                                 (* any other element, kept byte for byte:
                                    APPLICATION, context-specific and PRIVATE
                                    tags, tag numbers above 30 and universal
                                    types not listed above (REAL, ...) *)

  (* Raised by [encode] on an unrepresentable value (e.g. a bad OID or a
     character outside the PrintableString alphabet) and by
     the decoders on any malformed / non-DER input. *)
  exception Asn1 of string

  (* DER-encode a value to its byte string.  Total on representable values.
     A [Raw] node is written as given (tag numbers of 31 and above use the
     high-tag-number form); only its tag number is checked (0..2^31-1).
     Linear in the size of the result. *)
  val encode : der -> string

  (* DER fixes the order of SET elements, and the decoders reject any other.
     [setOf ds] is a [Set] ordered by encoding, as SET OF requires;
     [setByTag ds] is one ordered by tag, as SET (elements of distinct tags)
     requires.  Both raise [Asn1] if an element cannot be encoded.  Both
     sort with n log n comparisons and keep the given order of equal keys. *)
  val setOf    : der list -> der
  val setByTag : der list -> der

  (* ---- the STRICT decoder: the original subset, frozen ----

     Decode a complete DER byte string; raises [Asn1] on malformed input or
     trailing bytes.  Accepted: BOOLEAN, INTEGER, BIT STRING, OCTET STRING,
     NULL, OBJECT IDENTIFIER, UTF8String, PrintableString, SEQUENCE, SET and
     a constructed context tag 0..30 around exactly one element.  Refused
     with [Asn1]: every other universal type, APPLICATION and PRIVATE tags,
     primitive, empty or multi-element context tags, tag numbers above 30.
     The result never contains a constructor after [Context].

     For every input, the value returned or the message of the [Asn1] raised
     is the one the first release of this library gave; the test suite
     compares the two.  [encode (decode b) = b] for every [b] that decodes.
     No depth limit. *)
  val decode : string -> der

  (* As [decode], but returns NONE instead of raising. *)
  val decodeOpt : string -> der option

  (* ---- the WIDE decoder: all of DER ----

     Decode a complete DER byte string; raises [Asn1] on malformed input or
     trailing bytes.  An element the [der] type has no constructor for comes
     back as [Raw]; the contents of a constructed [Raw] are still checked to
     be a series of well-formed DER elements, to the same rules.  Every
     APPLICATION, context-specific and PRIVATE element is a [Raw] node,
     whatever it holds; [Context] is never returned.  Hence
       [encode (decodeAny b) = b] for every [b] that decodes, and
       [equal (decodeAny (encode v), v)] for every [v] [decodeAny] returns.

     Universal types are held to the form X.690 gives them: a type that is
     primitive in DER (every string and time type, REAL, ...) is refused
     when constructed, EXTERNAL, EMBEDDED PDV and CHARACTER STRING are
     refused when primitive, tags 0 and 15 are reserved, and the contents of
     a REAL must be one of the DER forms (X.690 11.3).  Universal tags 37
     and above are not assigned and are kept as [Raw] in either form.

     Nesting is limited to [defaultMaxDepth] levels (see [decodeWith]). *)
  val decodeAny : string -> der

  (* As [decodeAny], but returns NONE instead of raising. *)
  val decodeAnyOpt : string -> der option

  (* The nesting limit of [decodeAny], [decodeAnyOpt], [decodeResult],
     [decodePrefix], [decodeMany], [decodeTlv], [asUniversal] and
     [elements]: 128.  The outermost value is at level 0. *)
  val defaultMaxDepth : int

  (* ---- structured errors and bounded decoding ---- *)

  datatype kind =
      Truncated      (* the input ends inside an element *)
    | NonMinimal     (* a longer encoding than DER allows *)
    | Indefinite     (* indefinite length (BER only) *)
    | BadValue       (* contents not valid for the type, or bad structure *)
    | Unsupported    (* reserved identifier or length octets *)
    | TrailingBytes  (* bytes after the value *)
    | TooDeep        (* nesting beyond the requested limit *)
    | OutOfRange     (* a number too large for this library, or a date or
                        time field outside its range *)

  (* [offset] is the index of the byte where the problem was found. *)
  type error = {offset : int, kind : kind, message : string}
  datatype 'a result = Ok of 'a | Err of error

  (* As [decodeAny] (WIDE), reporting a failure as a value.  Never raises. *)
  val decodeResult  : string -> der result
  val kindToString  : kind -> string
  (* "byte 12: non-minimal INTEGER" *)
  val errorToString : error -> string

  (* [decodePrefix (s, pos)] decodes (WIDE) the one value starting at [pos]
     and returns it with the offset just past it; bytes after it are not
     looked at.  Raises [Asn1] on malformed input or if [pos] is outside [s]. *)
  val decodePrefix : string * int -> der * int

  (* [decodeMany s] decodes (WIDE) a series of values filling [s] exactly,
     such as the content of a constructed [Raw] node.  Each value of the
     series is at level 0 for the depth limit. *)
  val decodeMany : string -> der list

  (* As [decodeAny] (WIDE), with a nesting limit of the caller's choice in
     place of [defaultMaxDepth]: raises [Asn1] (kind [TooDeep]) when a value
     is nested more than [maxDepth] levels, the outermost value being at
     level 0, its elements at level 1, and so on.  An empty constructed
     element counts as a leaf.  The time taken stays linear in the input for
     any limit; a limit bounds the stack and the depth of the result. *)
  val decodeWith : {maxDepth : int} -> string -> der

  (* ---- offset-aware TLV reader ----

     A [tlv] describes one element of a byte string without copying it: the
     whole element is [start, stop), its contents [contentStart, stop).  Only
     the header is examined, with the full DER rules (minimal definite
     lengths, minimal high-tag-number form). *)
  type tlv = {class : class, constructed : bool, tag : int,
              start : int, contentStart : int, stop : int}

  (* The element starting at the given offset.  Raises [Asn1] if the header
     is malformed or the element runs past the end of the string. *)
  val readTlv  : string * int -> tlv
  (* The elements inside a constructed element; raises [Asn1] for a primitive
     one or if the contents are not a series of whole elements. *)
  val children : string * tlv -> tlv list
  (* The contents octets, and the whole element (header included). *)
  val content  : string * tlv -> string
  val raw      : string * tlv -> string
  (* Decode the element as [decodeAny] would (WIDE). *)
  val decodeTlv : string * tlv -> der

  (* For framing DER from a stream: the total size of the element whose
     header starts [s], once enough of it has arrived to tell; NONE if more
     bytes are needed.  Raises [Asn1] on a malformed header or a size above
     2^30-1. *)
  val frameLength : string -> int option

  (* ---- tagging helpers ---- *)

  (* [explicit (c, n) d] wraps [d] in a constructed tag: a constructed [Raw]
     node holding [encode d], the form the WIDE decoder returns for it.
     [explicit (ContextSpecific, n) d] and [Context (n, d)] encode alike. *)
  val explicit : class * int -> der -> der
  (* [implicit (c, n) d] replaces the tag of [d], keeping its contents and its
     constructed bit; the result is a [Raw] node. *)
  val implicit : class * int -> der -> der
  (* [asUniversal n d] reads the contents of [d] as the universal type with
     tag number [n], e.g. [asUniversal 22] turns the [2] IMPLICIT IA5String of
     a dNSName into an [Ia5], and [asUniversal 16] turns a [0] IMPLICIT
     SEQUENCE OF (a [Raw], or a [Context] from the strict decoder) into a
     [Seq].  The contents are decoded by the WIDE decoder.  Raises [Asn1] if
     the contents do not fit. *)
  val asUniversal : int -> der -> der
  (* The elements inside a constructed value, whatever its representation:
     the list of a [Seq] or [Set], [[d]] for [Context (n, d)], and the
     contents of a constructed [Raw] node decoded with [decodeMany] (WIDE).
     Raises [Asn1] for a primitive value or malformed [Raw] contents. *)
  val elements : der -> der list

  (* ---- comparison and display ---- *)

  (* Structural equality ([der] is not an equality type because [BigInt.int]
     is abstract).  Total; does not encode. *)
  val equal : der * der -> bool
  (* Order by encoded octets, the order DER uses for SET OF.  Raises [Asn1]
     if either value cannot be encoded.  EQUAL exactly when the encodings are
     the same, which is implied by [equal] but does not imply it (a [Raw]
     node and a typed value can share an encoding). *)
  val compare : der * der -> order
  (* [String.size (encode d)], without building the encoding.  Raises [Asn1]
     where [encode] would, and also when the size is above 2^31-1 (the same
     bound on every compiler). *)
  val size : der -> int
  (* A one-line rendering for diagnostics, e.g.
     "Seq [Int 5, Oid 1.2.840.113549, Bytes 0x0A0B, Utf8 \"hi\"]".  Total;
     linear in the size of the result. *)
  val toString : der -> string

  (* ---- BIT STRING as a list of named bits ---- *)

  (* [bitAt (d, i)] is bit [i] of a bit string, bit 0 being the most
     significant bit of the first octet (X.690 8.6.2); false beyond the end
     and for a negative [i].  Raises [Asn1] if [d] is not a [BitString] or
     [BitStringPartial], or is a [BitStringPartial] that [encode] refuses
     (unused count outside 1..7, empty, or nonzero padding bits). *)
  val bitAt : der * int -> bool

  (* ---- time ---- *)

  (* Chronological order. *)
  val compareTime  : time * time -> order
  (* "2004-04-30T14:25:34Z", with ".fraction" before the Z when present. *)
  val timeToString : time -> string

  (* ---- OBJECT IDENTIFIER text form ---- *)

  (* "1.2.840.113549.1.1.11" *)
  val oidToString   : int list -> string
  (* Digits and single dots only: no sign, no leading zeros, at least two
     arcs, and the arc limits [encode] applies.  NONE otherwise. *)
  val oidFromString : string -> int list option
  (* Arc by arc; a proper prefix sorts first. *)
  val oidCompare    : int list * int list -> order
  (* [oidIsPrefix (p, oid)]: [oid] starts with all the arcs of [p]. *)
  val oidIsPrefix   : int list * int list -> bool
end
