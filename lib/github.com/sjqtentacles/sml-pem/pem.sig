(* pem.sig

   PEM (RFC 7468) textual encoding of binary (DER) data over Base64.

   A PEM block is a Base64 body wrapped at 64 columns and framed by
   `-----BEGIN <label>-----` / `-----END <label>-----` lines, e.g.

     -----BEGIN CERTIFICATE-----
     MIICCjCCAXOgAwIBAgIUSLBZ...
     ...
     -----END CERTIFICATE-----

   Values (`der`) are raw byte strings: one byte per `char`, 0-255. The
   Base64 codec is supplied by the vendored `sml-codec`. Encoding is pure
   and deterministic, and byte-identical under MLton and Poly/ML.

   Conventions:
   - `encode` emits LF line endings, the Base64 body wrapped at exactly 64
     columns (the final line may be shorter), with a trailing newline after
     the END line.
   - The `label` is taken verbatim (it may contain spaces, e.g.
     "RSA PRIVATE KEY"). `encode` raises `Pem` if it contains anything but
     printable ASCII (0x20-0x7E), such as a line break.
   - `decode` extracts every well-formed block in document order. Explanatory
     text outside the BEGIN/END boundaries is ignored (per RFC 7468). CRLF,
     CR and LF line endings are accepted; spaces and tabs after a boundary and
     whitespace anywhere in the Base64 body are skipped.
   - `decode` raises `Pem` on a malformed block: a BEGIN with no matching END,
     a BEGIN/END label mismatch, a nested BEGIN, or a body that is not
     Base64 in the standard alphabet with at most two `=`, at the end.
   - `decodeResult` and `decodeLenient` report the same problems as values,
     with line numbers; `decodeWith` applies one of the three grammars of
     RFC 7468 section 3 (`decode` is the lax one).
   - RFC 7468 has no encapsulated headers (the `Proc-Type:` / `DEK-Info:`
     lines of RFC 1421 that OpenSSL writes for legacy encrypted keys). They
     are not parsed: such a block is reported as InvalidBody, at the line of
     its first header.
   - Where the decoders differ from the grammars of RFC 7468 section 3 is
     listed in full at `datatype mode` below.
   - Which functions raise: `encode*` (bad label), `decode`, `decodeWith`,
     `decodeBytes`, `decodeNext` and `decodeFirst` raise `Pem` and nothing
     else; an `option` or list result does not mean "total". `decodeResult*`,
     `decodeLenient*`, `isCanonical` and everything else never raise.
   - The signature has constructors with common names (`Ok`, `Error`,
     `Strict`, `Standard`, `Lax`, `Other`, `Certificate`, ...). Use qualified
     names (`Pem.Ok`); `open Pem` would shadow constructors of your own. *)

signature PEM =
sig
  exception Pem of string

  val encode : {label:string, der:string} -> string
  val decode : string -> {label:string, der:string} list

  (* ---- Blocks, errors, results ------------------------------------------ *)

  (* One PEM block: what `decode` returns and `encode` takes. *)
  type block = {label:string, der:string}

  (* Why a block was rejected. The string (or `label`) is the label of the
     BEGIN line of the offending block.

     UnterminatedBlock  the input ends before the block's END line
     LabelMismatch      the END line carries a different label
     NestedBegin        a second BEGIN line before the block's END line
     InvalidBody        the body is not Base64 even under the lax grammar: a
                        character outside A-Z a-z 0-9 + / = and whitespace,
                        a `=` that is not one of the last one or two
                        characters, or a count of characters and `=` that
                        Base64 cannot produce (`AAAAA`, `AAAAA=`)
     InvalidLabel       `encode`: the label has a character outside
                        0x20-0x7E; `Standard` and `Strict` decoding: the
                        label does not satisfy `validLabel`
     Layout             the block breaks a layout rule of the chosen mode
                        (`Standard` or `Strict` only); `reason` is one of
                        the fixed phrases listed below
     BadBoundary        `Strict` only: a line outside any block that contains
                        `-----BEGIN ` or `-----END ` but is not a BEGIN line,
                        such as a BEGIN line with a byte-order mark or other
                        text before it or anything but spaces and tabs after
                        it, or an END line that closes nothing. The string is
                        the line, without its line ending.

     `Layout.reason` is a plain string, so that a later rule does not change
     the type; these fourteen are all there are, and tests pin each one.
       Standard:
         "whitespace inside a Base64 line"
         "blank line between the padding characters"
         "text or blank line after the end of the Base64 body"
       Strict:
         "whitespace after the BEGIN boundary"
         "whitespace after the END boundary"
         "no line ending after the END boundary"
         "blank line in the Base64 body"
         "whitespace in the Base64 body"
         "Base64 line is not 64 characters"
         "padding before the last Base64 line"
         "Base64 line longer than 64 characters"
         "last Base64 line is not padded to a multiple of 4 characters"
         "non-zero unused bits before the padding"
         "empty Base64 body" *)
  datatype error =
      UnterminatedBlock of string
    | LabelMismatch of {beginLabel:string, endLabel:string}
    | NestedBegin of string
    | InvalidBody of string
    | InvalidLabel of string
    | Layout of {label:string, reason:string}
    | BadBoundary of string

  (* The text `decode` and `decodeWith` put in the `Pem` exception for that
     error. *)
  val errorToString : error -> string

  (* An error and the 1-based number of the line it was found on (lines end
     in CRLF, CR or LF; a CRLF is one line ending):
       UnterminatedBlock, InvalidLabel   the block's BEGIN line
       LabelMismatch                     the END line
       NestedBegin                       the second BEGIN line
       InvalidBody                       the first body line with an offending
                                         character, or the END line when only
                                         the total length is wrong
       Layout                            the line that breaks the rule
       BadBoundary                       the line itself

     A block that is wrong in several ways gives one error. Under `Lax`
     there is only one check inside a block (InvalidBody). Under `Standard`
     and `Strict` it is the fault on the earliest line; of two faults on the
     same line, the first in this order: InvalidLabel, whitespace after
     BEGIN, InvalidBody, the other Layout rules. So a block with a space in
     line 2 and a `!` in line 4 is InvalidBody at line 4 under `Lax` and
     Layout at line 2 under `Strict`. A rule about the shape of a line
     blames that line: a line that is too short to be followed by another
     one is blamed itself, not the line after it. *)
  type located = {line:int, error:error}

  datatype ('a, 'e) result = Ok of 'a | Error of 'e

  (* `decode`, returning the first error (in document order) instead of
     raising. `decode s` raises `Pem (errorToString e)` exactly when
     `decodeResult s = Error {error = e, ...}`. *)
  val decodeResult : string -> (block list, located) result

  (* `decode`, skipping bad blocks: every good block in document order, and
     one entry per rejected block. After a bad block, reading resumes on the
     line after its END line; after a NestedBegin it resumes at the second
     BEGIN line, which opens a block of its own. So one damaged entry in a
     certificate bundle does not lose the entries after it. Never raises. *)
  val decodeLenient : string -> block list * located list

  (* ---- Decoding modes (RFC 7468 section 3) ------------------------------ *)

  (* The three grammars of RFC 7468 section 3, from most to least exacting.
     All three work line by line (lines end in CRLF, CR or LF): a boundary
     is a whole line that starts with `-----BEGIN ` or `-----END ` in its
     first column and ends with `-----`, with nothing after it but spaces
     and tabs. Everything between the two markers is the label. Lines
     outside the blocks are explanatory text and are ignored (RFC 7468
     section 5.2), the BEGIN and END labels must be equal (section 2 lets a
     parser insist), and a body that Base64 cannot decode is an error in
     every mode.

     Lax (figure 2; this is `decode`)
       Spaces and tabs may follow a boundary. In the body, spaces, tabs,
       vertical tabs, form feeds and blank lines may appear anywhere; lines
       may have any length; the final `=` padding is optional; unused bits
       in the last character are ignored. Any label is taken.

     Standard (figure 1)
       As Lax, except that
       - the label must satisfy `validLabel` (the figure's `label`);
       - inside the body whitespace is allowed only (a) as blank or
         space/tab-only lines, and leading spaces or tabs, before the first
         Base64 character, (b) as spaces or tabs at the end of a line, and
         (c) as one blank line just before the END line when the body has
         no `=` padding (the figure's last-line rule can match an empty
         line). Vertical tabs and form feeds are rejected. If the padding
         is two `=` they may be split over two lines (`AA=` then `=`).

     Strict (figure 3; what `encode` writes for a non-empty `der`)
       No whitespace after a boundary or anywhere in the body; every body
       line but the last is exactly 64 Base64 characters; the last is 4 to
       64 characters, a multiple of 4, padded with `=`; the END line is
       followed by a line ending; the label must satisfy `validLabel`. An
       empty body is rejected, as the figure has no way to write one.

     Where the modes are not the figures. Nothing else is known to differ:
     every item was checked against the ABNF.

     Narrower than the figure:
     1. Lax. Figure 2 has no lines: it lets a boundary be followed, or the
        BEGIN boundary preceded, by any whitespace, and lets the body share
        a line with the boundaries. Here a boundary is a line of its own as
        described above. So `-----BEGIN X-----AAAA-----END X-----` on one
        line is not a block (it reads as a BEGIN line with a long label,
        and is reported as UnterminatedBlock); a BEGIN line with a leading
        space, or with a vertical tab or form feed after it, is explanatory
        text, and its block is not returned (`Standard` too; `Strict`
        reports BadBoundary); an END line followed by a vertical tab or
        form feed is not an END line, so the block is reported as
        InvalidBody or UnterminatedBlock.
     2. Lax and Standard. Figures 1 and 2 describe characters, not
        decodable Base64: they admit a body of one character (`A`), `=`
        alone, `AA=`, `AAAAA`, `AAAA=`. Here the Base64 characters must
        come in groups of four, the last of which may be two or three
        characters, and padding, when present, must complete that group
        exactly. Anything else is an error in every mode: InvalidBody,
        unless `Standard` or `Strict` finds a Layout fault on an earlier
        line.
     3. Strict. Beyond figure 3, the unused bits before the padding must be
        zero (RFC 4648 section 3.5: `AA==` is accepted, `AB==` is not).
     4. Strict. Figure 3 says nothing about text outside a block. Here such
        text is ignored, except that a line containing `-----BEGIN ` or
        `-----END ` that is not a BEGIN line is reported as BadBoundary
        instead of being skipped. A text with no trace of a boundary still
        gives `Ok []` in every mode: check for the empty list if a block is
        required.

     Wider than the figure:
     5. Lax. The label is not checked against the figure's `label`
        production: `A--B`, a label with leading or trailing space, control
        characters and bytes above 0x7E are all taken (as `decode` always
        did). `validLabel` tells which labels the RFC allows.
     6. Standard. A body of no lines at all (`END` right after `BEGIN`) is
        accepted as the empty payload, because `encode` writes that for an
        empty `der`; figure 1 needs at least one, possibly blank, line.

     Not RFC 7468 at all: the encapsulated headers of RFC 1421 (see the
     top of this file). *)
  datatype mode = Strict | Standard | Lax

  (* `decode`, `decodeResult` and `decodeLenient` under a chosen mode.
     `decodeWith Lax = decode`. Anything a stricter mode accepts, a laxer
     one accepts with the same result. (The errors may differ: see
     `located`.) `decodeLenientWith Strict` resumes on the line after a
     BadBoundary line. *)
  val decodeWith        : mode -> string -> block list
  val decodeResultWith  : mode -> string -> (block list, located) result
  val decodeLenientWith : mode -> string -> block list * located list

  (* The `label` production of RFC 7468 section 3: empty, or printable ASCII
     characters other than `-`, optionally separated by single spaces or
     single hyphens (no separator first, last, or next to another). `encode`
     does not require this (it takes any printable ASCII), nor does `Lax`
     decoding; `Standard` and `Strict` decoding do. *)
  val validLabel : string -> bool

  (* True when the text is exactly one block in the form `encode` writes:
     `isCanonical s` iff `decode s = [b]` and `encode b = s` for some `b`.
     Never raises. *)
  val isCanonical : string -> bool

  (* ---- Convenience ------------------------------------------------------ *)

  (* The first block and the text after its END line (after that line's
     line ending, if it has one); NONE when there is no BEGIN line. Only the
     first block is examined, with the rules of `decode`: raises `Pem` if it
     is malformed, whatever follows it.

     It works on substrings so that reading block after block costs time
     proportional to the document: the rest is a slice of the argument, not
     a copy.

       fun all (rest, acc) =
         case Pem.decodeNext rest of
             NONE => List.rev acc
           | SOME (b, rest') => all (rest', b :: acc)
       val blocks = all (Substring.full text, [])

     The end of the substring is the end of the input, wherever it falls in
     the underlying string. *)
  val decodeNext  : substring -> (block * substring) option
  (* The first block only: `Option.map #1 o decodeNext o Substring.full`.
     Raises `Pem` like `decodeNext`. *)
  val decodeFirst : string -> block option

  (* The first block, or every block, whose label is exactly the string. *)
  val find        : string -> block list -> block option
  val filterLabel : string -> block list -> block list

  (* The blocks one after another: `String.concat o List.map encode`. *)
  val encodeMany : block list -> string
  (* `encode` with CRLF line endings. *)
  val encodeCRLF : block -> string

  (* `encode` and `decode` with the payload as a byte vector. *)
  val encodeBytes : {label:string, der:Word8Vector.vector} -> string
  val decodeBytes : string -> {label:string, der:Word8Vector.vector} list

  (* ---- Labels as data (RFC 7468 section 4) ------------------------------ *)

  (* The nine labels of RFC 7468 figure 4, then five that the RFC does not
     define but that OpenSSL and OpenSSH write: RSA PRIVATE KEY (PKCS #1),
     RSA PUBLIC KEY (PKCS #1), EC PRIVATE KEY (SEC 1 / RFC 5915),
     DSA PRIVATE KEY and OPENSSH PRIVATE KEY. *)
  datatype kind =
      Certificate             (* CERTIFICATE *)
    | X509Crl                 (* X509 CRL *)
    | CertificateRequest      (* CERTIFICATE REQUEST *)
    | Pkcs7                   (* PKCS7 *)
    | Cms                     (* CMS *)
    | PrivateKey              (* PRIVATE KEY *)
    | EncryptedPrivateKey     (* ENCRYPTED PRIVATE KEY *)
    | AttributeCertificate    (* ATTRIBUTE CERTIFICATE *)
    | PublicKey               (* PUBLIC KEY *)
    | RsaPrivateKey           (* RSA PRIVATE KEY *)
    | RsaPublicKey            (* RSA PUBLIC KEY *)
    | EcPrivateKey            (* EC PRIVATE KEY *)
    | DsaPrivateKey           (* DSA PRIVATE KEY *)
    | OpensshPrivateKey       (* OPENSSH PRIVATE KEY *)
    | Other of string

  (* The label a generator must write for the kind; `Other s` gives `s`. *)
  val labelOfKind : kind -> string
  (* Exact, case-sensitive match on the labels above; anything else is
     `Other label`. `kindOfLabel (labelOfKind k) = k` unless `k` is `Other`
     of one of the fourteen labels. *)
  val kindOfLabel : string -> kind
  (* `kindOfLabel`, also taking four historical spellings: X509 CERTIFICATE
     and X.509 CERTIFICATE as Certificate (RFC 7468 section 5.1), CRL as
     X509Crl (section 6), NEW CERTIFICATE REQUEST as CertificateRequest
     (section 7). The RFC lets parsers accept the last one freely and the
     others only for backwards compatibility, so this is a separate
     function. *)
  val kindOfLabelLegacy : string -> kind
  (* The payloads of the blocks whose label is of that kind by `kindOfLabel`,
     in order. *)
  val ofKind : kind -> block list -> string list
end
